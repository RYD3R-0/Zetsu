"""Role-separated review panel: REPRODUCE, NOVELTY, CRITERION, IMPACT.

The existing Critic asks one question well: *is this finding internally coherent?*
It checks that a finding exists, that its Evidence is owned and readable, that a
verification exists, and that nothing refutes it. Four things it cannot see:

    REPRODUCE  could someone else reconstruct the claimed effect from the cited
               Evidence, without running a new target operation?
    NOVELTY    is this a duplicate of a finding already recorded?
    CRITERION  does it meet the acceptance criteria for its class?
    IMPACT     is the impact *demonstrated* by the Evidence, or only asserted?

One reviewer with one checklist systematically misses the case where the evidence
is real, the reasoning is sound, and the finding is still not worth reporting.
So each check is a separate component with its own explicit outcome, and all four
must pass before a finding may become REPORTABLE.

Three rules shape every check here:

1. **Insufficient information is its own outcome.** `INSUFFICIENT` is neither a
   pass nor a disproof. Collapsing "we could not tell" into either would be the
   same absence-satisfies-the-gate defect this project keeps closing.
2. **A check only sees what is stored.** None of these run a target operation or
   call a model. `REPRODUCE` in particular must not trigger new traffic.
3. **The panel complements the Critic.** The Critic's verdict is still required;
   the panel does not replace it, and a passing panel cannot rescue a finding the
   Critic objected to.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from research_core.store import Store


class PanelOutcome(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    INSUFFICIENT = "INSUFFICIENT"


class PanelRole(StrEnum):
    REPRODUCE = "REPRODUCE"
    NOVELTY = "NOVELTY"
    CRITERION = "CRITERION"
    IMPACT = "IMPACT"


PANEL_ROLES = tuple(role.value for role in PanelRole)

# Only PASS advances a finding. FAIL and INSUFFICIENT both block, for different
# reasons, and keeping them distinct is what lets an operator tell "this is wrong"
# from "this is not established".
_ADVANCING = frozenset({PanelOutcome.PASS.value})

# Impact language that asserts rather than demonstrates. A finding whose impact
# statement leans on these is not necessarily wrong, but it has not shown its
# work, which is what IMPACT exists to separate.
_ASSERTED_IMPACT = (
    "could",
    "may",
    "might",
    "potentially",
    "possibly",
    "would allow",
    "can be used",
    "an attacker could",
    "leads to",
    "results in",
)

# Language that ties a claim to something observed.
_DEMONSTRATED_IMPACT = (
    "observed",
    "returned",
    "received",
    "demonstrated",
    "confirmed by",
    "as shown",
    "exhibits",
    "disclosed",
)


@dataclass(frozen=True)
class PanelReview:
    role: PanelRole
    outcome: PanelOutcome
    rationale: str
    evidence: tuple[str, ...] = field(default_factory=tuple)
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def advances(self) -> bool:
        return self.outcome in _ADVANCING

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role.value,
            "outcome": self.outcome.value,
            "rationale": self.rationale,
            "evidence": list(self.evidence),
            "details": self.details,
        }


class _PanelCheck:
    role: PanelRole

    def __init__(self, store: Store):
        self.store = store

    def review(self, finding_id: str) -> PanelReview:  # pragma: no cover - abstract
        raise NotImplementedError

    # -- shared helpers ----------------------------------------------------
    def _finding(self, finding_id: str) -> dict[str, Any]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        return finding

    def _latest_verification(self, finding_id: str) -> dict[str, Any] | None:
        verifications = self.store.list_verifications(finding_id)
        return verifications[-1] if verifications else None

    def _evidence_ids(self, verification: dict[str, Any]) -> list[str]:
        try:
            return [
                str(item)
                for item in json.loads(str(verification["evidence_ids_json"] or "[]"))
            ]
        except (TypeError, ValueError):
            return []

    def _evidence_records(self, evidence_ids: list[str]) -> list[dict[str, Any]]:
        records = []
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is not None:
                records.append(record)
        return records


class ReproduceCheck(_PanelCheck):
    """Can the claimed effect be reconstructed from the cited Evidence?

    Deliberately does not run a target operation. Reproduction here means the
    stored Evidence is present, intact, and carries enough observable detail to
    reconstruct what happened — not that the system re-performs the attack.
    """

    role = PanelRole.REPRODUCE

    def review(self, finding_id: str) -> PanelReview:
        finding = self._finding(finding_id)
        verification = self._latest_verification(finding_id)
        if verification is None:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "No verification record exists, so there is nothing from "
                    "which to reconstruct the effect."
                ),
            )
        if str(verification.get("outcome")) != "VERIFIED":
            # "A verification exists" is not "the claim is verified". Taking the
            # latest row and ignoring its outcome let an old VERIFIED row carry a
            # finding whose most recent verification was NOT_VERIFIED.
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "The latest verification outcome is "
                    f"{verification.get('outcome')}, not VERIFIED, so there is no "
                    "current basis for reconstruction."
                ),
            )
        evidence_ids = self._evidence_ids(verification)
        if not evidence_ids:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale="The latest verification cites no Evidence.",
            )
        records = self._evidence_records(evidence_ids)
        if len(records) != len(evidence_ids):
            missing = sorted(set(evidence_ids) - {str(r["evidence_id"]) for r in records})
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "Evidence cited by the verification no longer resolves: "
                    + ", ".join(missing)
                ),
                evidence=tuple(evidence_ids),
            )
        wrong_engagement = [
            str(record["evidence_id"])
            for record in records
            if str(record["engagement_id"]) != str(finding["engagement_id"])
        ]
        if wrong_engagement:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.FAIL,
                rationale=(
                    "Cited Evidence belongs to another engagement: "
                    + ", ".join(sorted(wrong_engagement))
                ),
                evidence=tuple(evidence_ids),
            )
        # A record with no byte length or digest cannot be reconstructed, even if
        # the row exists: it says nothing about what was observed.
        hollow = [
            str(record["evidence_id"])
            for record in records
            if not int(record.get("byte_length") or 0)
            or not str(record.get("sha256") or "").strip()
        ]
        if hollow:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "Evidence records carry no content digest or length, so the "
                    "observed effect cannot be reconstructed: "
                    + ", ".join(sorted(hollow))
                ),
                evidence=tuple(evidence_ids),
            )
        return PanelReview(
            role=self.role,
            outcome=PanelOutcome.PASS,
            rationale=(
                f"{len(records)} Evidence record(s) resolve, are content-addressed "
                "and belong to this engagement, so the effect can be reconstructed "
                "without a new target operation."
            ),
            evidence=tuple(sorted(evidence_ids)),
            details={"reviewed_multiverse": False},
        )


class NoveltyCheck(_PanelCheck):
    """Is this finding a duplicate of one already recorded?

    The comparison is deliberately narrow and its limits are reported with the
    verdict: same class and same normalized endpoint, compared only against
    findings that are themselves non-reportable-or-better. It does not attempt
    semantic similarity, and it says so rather than implying broader coverage.
    """

    role = PanelRole.NOVELTY

    def _identity(self, finding: dict[str, Any]) -> str:
        """The vulnerability identity used for duplicate comparison.

        When the finding is tied to a Hypothesis with a registered subclass id,
        compare subclass identity rather than only the parent vulnerability class.
        A reflected-XSS (INJ-01) finding and an HTML-injection (INJ-09) finding on
        the same endpoint are distinct claims under the same INJECTION family;
        treating them as duplicates silently blocks the second report.
        """
        hypothesis_id = str(finding.get("hypothesis_id") or "")
        if hypothesis_id:
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is not None:
                try:
                    scope = json.loads(
                        str(hypothesis.get("claim_scope_json") or "{}")
                    )
                except (TypeError, ValueError, json.JSONDecodeError):
                    scope = {}
                dimensions = (
                    scope.get("dimensions", {})
                    if isinstance(scope, dict)
                    else {}
                )
                if isinstance(dimensions, dict):
                    raw_ids = dimensions.get("subclass_ids")
                    ids = (
                        [str(item) for item in raw_ids if str(item)]
                        if isinstance(raw_ids, list)
                        else []
                    )
                    single = str(dimensions.get("subclass_id") or "").strip()
                    if single:
                        ids.append(single)
                    if ids:
                        return f"subclass:{ids[0].upper()}"
        return f"class:{str(finding['vulnerability_class'])}"

    def review(self, finding_id: str) -> PanelReview:
        finding = self._finding(finding_id)
        identity = self._identity(finding)
        endpoint = self._endpoint(finding)
        candidates = [
            item
            for item in self.store.list_findings(str(finding["engagement_id"]))
            if str(item["finding_id"]) != finding_id
            and self._identity(item) == identity
        ]
        duplicates = [
            item
            for item in candidates
            if self._endpoint(item) == endpoint and endpoint
        ]
        scope_note = (
            f"Compared {len(candidates)} finding(s) of identity "
            f"{identity} in this engagement; endpoint match "
            f"'{endpoint or 'unknown'}'. Cross-engagement and semantic "
            "similarity were not compared."
        )
        if duplicates:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.FAIL,
                rationale=(
                    "Duplicate of an existing finding on the same class and "
                    "endpoint: "
                    + ", ".join(str(item["finding_id"]) for item in duplicates)
                    + ". "
                    + scope_note
                ),
                details={"duplicates": [str(i["finding_id"]) for i in duplicates],
                         "scope": scope_note},
            )
        return PanelReview(
            role=self.role,
            outcome=PanelOutcome.PASS,
            rationale="No duplicate on the same class and endpoint. " + scope_note,
            details={"duplicates": [], "scope": scope_note},
        )

    @staticmethod
    def _endpoint(finding: dict[str, Any]) -> str:
        """A normalised endpoint, from the linked attempt's plan when available."""
        text = f"{finding.get('title', '')} {finding.get('impact', '')}"
        match = re.search(r"(/[A-Za-z0-9_\-{}/]+)", text)
        if match:
            return re.sub(r"\{[^}]*\}", "{}", match.group(1)).rstrip("/")
        return ""


class CriterionCheck(_PanelCheck):
    """Does the finding satisfy its class's acceptance criteria?

    Missing or unknown criteria are `INSUFFICIENT`, never PASS. A gate that treats
    "we have no criteria for this class" as "the criteria are met" is exactly the
    defect this project keeps finding.
    """

    role = PanelRole.CRITERION

    # Criteria per class: what must be present in the finding record and its
    # verified Evidence before the class claim is acceptable. Only classes with
    # explicit criteria can pass; the rest report INSUFFICIENT rather than assume.
    # `impact` where the class claim is inherently about consequence (you cannot
    # have established an access-control break without saying what was reached),
    # and no `impact` requirement where the class claim is the mechanism itself.
    # Every entry still requires a VERIFIED record and cited Evidence, so the
    # table cannot be used to pass a hollow finding.
    CRITERIA: dict[str, tuple[str, ...]] = {
        "ACCESS_CONTROL": ("verification", "evidence", "impact"),
        "AUTHENTICATION": ("verification", "evidence", "impact"),
        "BROKEN_ACCESS_CONTROL": ("verification", "impact", "evidence"),
        "BROWSER_SECURITY": ("verification", "evidence"),
        "BUSINESS_LOGIC": ("verification", "evidence", "impact"),
        "CACHE_POISONING": ("verification", "evidence"),
        "CSRF": ("verification", "evidence", "impact"),
        "DESERIALIZATION": ("verification", "evidence"),
        "FILE_HANDLING": ("verification", "evidence"),
        "INJECTION": ("verification", "evidence"),
        "MISCONFIGURATION": ("verification", "evidence"),
        "OPEN_REDIRECT": ("verification", "evidence"),
        "PATH_TRAVERSAL": ("verification", "evidence"),
        "SSRF": ("verification", "evidence", "impact"),
        "XXE": ("verification", "evidence"),
        "IDOR": ("verification", "impact", "evidence"),
        "XSS": ("verification", "evidence"),
        "SQLI": ("verification", "evidence", "impact"),
        "AUTH-01": ("verification", "impact", "evidence"),
    }

    def review(self, finding_id: str) -> PanelReview:
        finding = self._finding(finding_id)
        vulnerability_class = str(finding["vulnerability_class"])
        criteria = self.CRITERIA.get(vulnerability_class)
        verification = self._latest_verification(finding_id)
        evidence_ids = self._evidence_ids(verification) if verification else []
        observed = {
            "verification": verification is not None
            and str(verification["outcome"]) == "VERIFIED",
            "evidence": bool(evidence_ids),
            "impact": len(str(finding.get("impact") or "").strip()) >= 20,
        }
        if criteria is None:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    f"No acceptance criteria are defined for class "
                    f"{vulnerability_class}. Missing criteria are not satisfied "
                    "criteria."
                ),
                details={"observed": observed, "defined_criteria": []},
            )
        unmet = [name for name in criteria if not observed.get(name, False)]
        if unmet:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.FAIL,
                rationale=(
                    f"Class {vulnerability_class} criteria not met: "
                    + ", ".join(unmet)
                ),
                details={"observed": observed, "defined_criteria": list(criteria)},
            )
        return PanelReview(
            role=self.role,
            outcome=PanelOutcome.PASS,
            rationale=(
                f"All {len(criteria)} criteria for {vulnerability_class} are met."
            ),
            details={"observed": observed, "defined_criteria": list(criteria)},
        )


class ImpactCheck(_PanelCheck):
    """Is the impact demonstrated by the Evidence, or only asserted?

    Separates *demonstrated* impact from *theoretical* impact using the finding's
    own language and the Evidence it cites. A finding may be technically correct
    and still have an impact nobody showed, and treating those as the same is how
    a report overstates what was found.
    """

    role = PanelRole.IMPACT

    def review(self, finding_id: str) -> PanelReview:
        finding = self._finding(finding_id)
        impact = str(finding.get("impact") or "").strip()
        if len(impact) < 20:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "The impact statement is too short to distinguish demonstrated "
                    "from asserted impact."
                ),
            )
        lowered = impact.lower()
        asserted = [phrase for phrase in _ASSERTED_IMPACT if phrase in lowered]
        demonstrated = [
            phrase for phrase in _DEMONSTRATED_IMPACT if phrase in lowered
        ]
        verification = self._latest_verification(finding_id)
        evidence_ids = self._evidence_ids(verification) if verification else []
        if not evidence_ids:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "No Evidence is bound to the verification, so no impact is "
                    "demonstrated regardless of how it is described."
                ),
                details={"asserted_phrases": asserted,
                         "demonstrated_phrases": demonstrated},
            )
        if asserted and not demonstrated:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "The impact is stated in hypothetical terms ("
                    + ", ".join(sorted(set(asserted)))
                    + ") without any language tying it to an observation. "
                    "Researcher clarification or a demonstrated effect is needed."
                ),
                evidence=tuple(sorted(evidence_ids)),
                details={"asserted_phrases": asserted,
                         "demonstrated_phrases": demonstrated},
            )
        if not demonstrated:
            return PanelReview(
                role=self.role,
                outcome=PanelOutcome.INSUFFICIENT,
                rationale=(
                    "The impact statement neither asserts nor demonstrates an "
                    "effect that the Evidence establishes. Clarify what was "
                    "actually observed."
                ),
                evidence=tuple(sorted(evidence_ids)),
                details={"asserted_phrases": asserted,
                         "demonstrated_phrases": demonstrated},
            )
        return PanelReview(
            role=self.role,
            outcome=PanelOutcome.PASS,
            rationale=(
                "The impact statement is tied to an observation ("
                + ", ".join(sorted(set(demonstrated)))
                + ") and the verification cites Evidence."
            ),
            evidence=tuple(sorted(evidence_ids)),
            details={"asserted_phrases": asserted,
                     "demonstrated_phrases": demonstrated},
        )


class ReviewPanel:
    """Runs all four checks and aggregates them, fail-closed."""

    CHECKS = (ReproduceCheck, NoveltyCheck, CriterionCheck, ImpactCheck)

    def __init__(self, store: Store):
        self.store = store
        self._checks = [cls(store) for cls in self.CHECKS]

    def review(self, finding_id: str) -> dict[str, Any]:
        reviews = [check.review(finding_id) for check in self._checks]
        by_role = {review.role.value: review for review in reviews}
        missing = [role for role in PANEL_ROLES if role not in by_role]
        all_pass = not missing and all(review.advances for review in reviews)
        blocked_by = [
            review.role.value
            for review in reviews
            if not review.advances
        ]
        return {
            "finding_id": finding_id,
            "reviews": [review.to_dict() for review in reviews],
            "all_passed": all_pass,
            "blocked_by": blocked_by,
            "missing_checks": missing,
            "summary": (
                "All four panel checks passed."
                if all_pass
                else "Panel blocked by: " + ", ".join(blocked_by or missing)
            ),
        }

    def record(self, finding_id: str) -> dict[str, Any]:
        """Persist each review, bound to the finding content that was judged.

        The snapshot digest is what stops a stored PASS from outliving the thing
        it approved: readiness refuses a review whose digest no longer matches the
        finding, so editing `impact` (or anything else) after a panel run forces a
        fresh review instead of silently inheriting the earlier verdict.
        """
        result = self.review(finding_id)
        snapshot = self.snapshot_digest(finding_id)
        for review in result["reviews"]:
            self.store.record_panel_review(
                finding_id=finding_id,
                role=str(review["role"]),
                outcome=str(review["outcome"]),
                rationale=str(review["rationale"]),
                evidence_ids=[str(item) for item in review["evidence"]],
                details={**review["details"], "snapshot_digest": snapshot},
            )
        return result

    def snapshot_digest(self, finding_id: str) -> str:
        """A digest of the finding fields the panel's verdicts depend on."""
        import hashlib

        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        material = json.dumps(
            {
                "vulnerability_class": str(finding.get("vulnerability_class") or ""),
                "impact": str(finding.get("impact") or ""),
                "title": str(finding.get("title") or ""),
                # Qualification is lifecycle state, not judged content. Including
                # it made promotion stale the panel that was just run: the report
                # path had to promote first, so a failed panel left REPORTABLE.
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def current_pass(self, finding_id: str) -> dict[str, Any]:
        """The latest review per role, ignoring any stale snapshot.

        Used by readiness so a stored PASS for superseded content is treated as
        absent rather than trusted.
        """
        digest = self.snapshot_digest(finding_id)
        latest: dict[str, dict[str, Any]] = {}
        for role in PANEL_ROLES:
            record = self.store.latest_panel_review(finding_id, role)
            if record is None:
                continue
            if str(record.get("details", {}).get("snapshot_digest", "")) != digest:
                continue
            latest[role] = record
        missing = [role for role in PANEL_ROLES if role not in latest]
        blocked = [
            role
            for role, record in latest.items()
            if str(record["outcome"]) != PanelOutcome.PASS.value
        ]
        return {
            "finding_id": finding_id,
            "reviews": latest,
            "missing": missing,
            "blocked_by": sorted(blocked),
            "all_passed": not missing and not blocked,
            "snapshot_digest": digest,
        }


def request_impact_clarification(
    store: Store,
    *,
    finding_id: str,
    question: str,
    requested_by: str,
) -> dict[str, Any]:
    """Ask the researcher to clarify an impact the Evidence does not establish.

    The clarification is a *question*, not a verdict. A researcher's answer is
    recorded and then re-evaluated by IMPACT; it does not itself make the impact
    demonstrated, which is the boundary the decision draws.
    """
    if not str(question).strip() or not str(requested_by).strip():
        raise ValueError("A clarification needs a question and a requester")
    if store.get_finding(finding_id) is None:
        raise KeyError("Finding does not exist")
    return store.create_impact_clarification(
        finding_id=finding_id, question=question, requested_by=requested_by
    )


def answer_impact_clarification(
    store: Store,
    *,
    clarification_id: str,
    answer: str,
    answered_by: str,
) -> dict[str, Any]:
    if not str(answer).strip() or not str(answered_by).strip():
        raise ValueError("An answer needs content and an answerer")
    return store.answer_impact_clarification(
        clarification_id=clarification_id,
        answer=answer,
        answered_by=answered_by,
    )
