"""Deterministic, evidence-derived critic evaluation.

The critic must challenge a finding from stored state rather than trust a
verdict supplied by its caller. This module reads the finding, its Evidence
records, its latest independent verification, and any open critic objections,
then returns a structured review decision.

The evaluator owns no state of its own. The only writes it can trigger are the
audited access records ``EvidenceStore.read_verified`` already creates for every
verified Evidence read.
"""
from __future__ import annotations

import json

from research_core.store import EvidenceStore, Store

CRITIC_CHECKS = (
    "finding_exists",
    "evidence_present",
    "evidence_owned",
    "evidence_readable",
    "verification_present",
    "evidence_bound_to_verification",
    "no_open_objections",
    "finding_not_refuted",
)

_REFUTED_QUALIFICATIONS = {"NOT_EXPLOITABLE", "NOT_REPORTABLE"}


def derive_critic_review(
    store: Store,
    evidence_store: EvidenceStore,
    finding_id: str,
    evidence_ids: list[str],
) -> dict[str, object]:
    """Derive a critic verdict from stored finding/Evidence/verification state.

    Six of the seven checks are reads against the store (finding, Evidence
    records, Evidence integrity, the latest verification, open objections, and
    the finding's qualification). ``evidence_present`` is instead a check on the
    caller's cited list, because "nothing was cited" is not visible in the store.

    A finding that fails any check receives a material objection naming the
    failing check and the concrete observed value; a finding that passes all
    seven receives a no-objection verdict that states which checks were
    performed.
    """
    finding = store.get_finding(finding_id)
    checks: dict[str, bool] = {name: False for name in CRITIC_CHECKS}
    reasons: list[str] = []

    if finding is None:
        reasons.append(
            f"finding_exists: no finding record resolves for {finding_id}"
        )
        reasons.append(
            "finding_exists: remaining checks were not evaluated because the "
            "finding does not exist"
        )
        return _decision(checks, reasons, finding_id)

    checks["finding_exists"] = True
    engagement_id = str(finding["engagement_id"])

    ids = [str(item) for item in evidence_ids]
    if not ids:
        reasons.append("evidence_present: no evidence cited (0 evidence ids)")
        reasons.append(
            "evidence_owned: not evaluated because no evidence was cited"
        )
        reasons.append(
            "evidence_readable: not evaluated because no evidence was cited"
        )
    else:
        checks["evidence_present"] = True

        owned = True
        for evidence_id in ids:
            record = store.get_evidence(evidence_id)
            if record is None:
                owned = False
                reasons.append(
                    f"evidence_owned: evidence {evidence_id} does not resolve"
                )
                continue
            record_engagement = str(record["engagement_id"])
            if record_engagement != engagement_id:
                owned = False
                reasons.append(
                    f"evidence_owned: evidence {evidence_id} belongs to "
                    f"engagement {record_engagement}, not {engagement_id}"
                )
        checks["evidence_owned"] = owned

        if owned:
            readable = True
            for evidence_id in ids:
                try:
                    evidence_store.read_verified(
                        evidence_id,
                        accessor="critic-evidence-evaluator",
                        purpose="critic-review",
                    )
                except (KeyError, ValueError, FileNotFoundError) as exc:
                    readable = False
                    reasons.append(
                        f"evidence_readable: evidence {evidence_id} failed a "
                        f"verified read ({type(exc).__name__}: {exc})"
                    )
            checks["evidence_readable"] = readable
        else:
            reasons.append(
                "evidence_readable: not evaluated because Evidence ownership "
                "did not resolve for the finding Engagement"
            )

    verifications = store.list_verifications(finding_id)
    verified_evidence: list[str] = []
    if not verifications:
        reasons.append(
            f"verification_present: no verification record exists for {finding_id}"
        )
        reasons.append(
            "evidence_bound_to_verification: not evaluated because there is no "
            "verification record"
        )
    else:
        latest = verifications[-1]
        latest_outcome = str(latest["outcome"])
        if latest_outcome == "VERIFIED":
            checks["verification_present"] = True
            # `list_verifications` returns the stored row, so the ids are the
            # raw JSON column rather than a decoded list.
            try:
                verified_evidence = [
                    str(item)
                    for item in json.loads(
                        str(latest.get("evidence_ids_json") or "[]")
                    )
                ]
            except (TypeError, ValueError):
                verified_evidence = []
        else:
            reasons.append(
                "verification_present: latest verification outcome is "
                f"{latest_outcome}, expected VERIFIED"
            )
            reasons.append(
                "evidence_bound_to_verification: not evaluated because the "
                "latest verification is not VERIFIED"
            )

        # Verification is the act of establishing a claim; the critic is the act
        # of challenging it. If the two argue from different Evidence, passing
        # both checks says nothing: the critic could be reviewing Evidence the
        # verification never looked at, or the verification could rest on
        # Evidence the critic never opened. Requiring the cited Evidence to be a
        # subset of the verified Evidence makes the two judgements comparable.
        if checks["verification_present"]:
            if not ids:
                # An empty citation list would make this check trivially true and
                # add no assurance at all. `evidence_present` already objects to
                # it; saying so here as well keeps this check from passing when
                # there is nothing to bind.
                reasons.append(
                    "evidence_bound_to_verification: no Evidence cited, so there "
                    "is nothing to bind to the verification"
                )
            else:
                unbound = sorted(
                    {str(item) for item in ids} - set(verified_evidence)
                )
                if unbound:
                    reasons.append(
                        "evidence_bound_to_verification: cited Evidence is not "
                        "part of the latest verification: " + ", ".join(unbound)
                    )
                else:
                    checks["evidence_bound_to_verification"] = True

    # One read, one decision. Asking the store twice (once for the ids and once
    # for the boolean) lets a concurrent resolution change between calls, which
    # could report "0 open objections remain" while still objecting.
    open_objections = [
        str(item.get("objection_id"))
        for item in store.list_critic_objections(finding_id)
        if str(item.get("status")) == "OPEN"
    ]
    if open_objections:
        reasons.append(
            "no_open_objections: "
            f"{len(open_objections)} open critic objection(s) remain for "
            f"{finding_id}: {', '.join(open_objections)}"
        )
    else:
        checks["no_open_objections"] = True

    qualification = str(finding.get("qualification", ""))
    if qualification in _REFUTED_QUALIFICATIONS:
        reasons.append(f"finding_not_refuted: qualification is {qualification}")
    else:
        checks["finding_not_refuted"] = True

    return _decision(checks, reasons, finding_id)


def _decision(
    checks: dict[str, bool], reasons: list[str], finding_id: str
) -> dict[str, object]:
    # The objection is derived from the checks themselves, not from the presence
    # of explanation strings. If a future check is added without a matching
    # reason, `all(checks.values())` still fails closed instead of silently
    # approving the finding.
    failed = [name for name in CRITIC_CHECKS if not checks.get(name)]
    if failed and not reasons:
        reasons.append(
            "unevaluated: check(s) did not pass and no reason was recorded: "
            + ", ".join(failed)
        )
    if failed or reasons:
        objection = (
            f"Material objection for finding {finding_id}, derived from "
            "stored state: " + "; ".join(reasons)
        )
    else:
        passed = ", ".join(name for name in CRITIC_CHECKS if checks[name])
        objection = (
            f"All {len(CRITIC_CHECKS)} deterministic critic checks passed for "
            f"finding {finding_id}: {passed}"
        )
    return {
        "material_objection": bool(failed) or bool(reasons),
        "objection": objection,
        "checks": checks,
        "reasons": list(reasons),
    }
