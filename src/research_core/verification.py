"""Independent verification and adversarial critic for local mock findings."""
from __future__ import annotations

from research_core.entities import (
    ChainStepResult,
    CriticOutcome,
    FindingQualification,
    VerificationOutcome,
)
from research_core.verification_writer import (
    CHAIN_VERIFICATION_ENGINE,
    VERIFICATION_ENGINE,
    verification_writer,
)
from research_core.store import EvidenceStore, Store


class VerificationEngine:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        review_agent: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.review_agent = review_agent

    def verify(
        self,
        finding_id: str,
        *,
        evidence_ids: list[str],
        reproducible: bool,
        impact_demonstrated: bool,
        alternative_explanations_resolved: bool,
        rationale: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not evidence_ids:
            raise ValueError("Verification requires Evidence references")
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None:
                raise ValueError("Verification Evidence does not exist")
            if record["engagement_id"] != finding["engagement_id"]:
                raise ValueError("Verification Evidence must belong to the Engagement")
            self.evidence_store.read_verified(evidence_id)

        if not reproducible or not impact_demonstrated:
            outcome = VerificationOutcome.NOT_VERIFIED
        elif not alternative_explanations_resolved:
            outcome = VerificationOutcome.INCONCLUSIVE
        else:
            outcome = VerificationOutcome.VERIFIED

        # D07 keeps "confirmed", "disproven", and "unresolved" distinct. A
        # failed verification only means the impact could not be established; it
        # is not evidence that the condition is absent, so it must not write
        # NOT_EXPLOITABLE. The stored rationale states which of the two a record
        # represents instead of silently replacing the caller's text.
        outcome_note = {
            VerificationOutcome.VERIFIED: (
                "Claim verified present."
            ),
            VerificationOutcome.INCONCLUSIVE: (
                "Impact established, but alternative explanations remain "
                "unresolved."
            ),
            VerificationOutcome.NOT_VERIFIED: (
                "Claim could not be verified; this is not evidence that the "
                "condition is absent."
            ),
        }[outcome]
        with verification_writer(VERIFICATION_ENGINE):
            verification = self.store.create_verification(
                finding_id,
                outcome=outcome.value,
                rationale=f"{rationale} Verification outcome: {outcome_note}",
                evidence_ids=evidence_ids,
                verifier_kind="DETERMINISTIC_ENGINE",
                provider="local-verification-engine",
                guarantee="DETERMINISTIC_VALIDATION",
            )
        if outcome is VerificationOutcome.VERIFIED:
            self.store.set_finding_qualification(
                finding_id,
                FindingQualification.CONFIRMED.value,
            )
        elif outcome is VerificationOutcome.INCONCLUSIVE:
            self.store.set_finding_qualification(
                finding_id,
                FindingQualification.UNRESOLVED.value,
            )
        else:
            # NOT_VERIFIED means the impact was not established. That is not
            # evidence the condition is absent, so it stays UNRESOLVED (D07)
            # instead of claiming NOT_EXPLOITABLE.
            self.store.set_finding_qualification(
                finding_id,
                FindingQualification.UNRESOLVED.value,
            )
        if self.review_agent is not None:
            self.review_agent.review(
                engagement_id=str(finding["engagement_id"]),
                finding_id=finding_id,
                review_kind="VERIFICATION",
                prompt=(
                    "Review a verification decision for "
                    f"{finding['vulnerability_class']}. Deterministic outcome: "
                    f"{outcome.value}. Challenge whether the evidence proves impact."
                ),
                context={
                    "finding_summary": f"{finding['vulnerability_class']}",
                    "verification_rationale": rationale,
                },
                task_type="verification",
            )
        return verification


    def verify_with_evidence(
        self,
        finding_id: str,
        *,
        evidence_ids: list[str],
        rationale: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        baseline = None
        alternate = None
        control = None
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None or record["engagement_id"] != finding["engagement_id"]:
                continue
            try:
                payload = __import__("json").loads(
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor="verification-engine",
                        purpose="deep-evidence-verification",
                    )
                )
            except Exception:
                continue
            request = payload.get("request", {})
            response = payload.get("response", {})
            if not isinstance(request, dict) or not isinstance(response, dict):
                continue
            variation = str(request.get("variation", "baseline"))
            if variation == "alternate-account":
                alternate = (request, response)
            elif variation == "baseline":
                baseline = (request, response)
            elif variation == "secure-control":
                control = (request, response)

        checks = {
            "baseline_present": baseline is not None,
            "alternate_present": alternate is not None,
            "accounts_distinct": False,
            "baseline_status_ok": False,
            "alternate_status_ok": False,
            "baseline_boundary_ok": False,
            "alternate_boundary_failure": False,
            "owner_mismatch": False,
            "deterministic_fixture": False,
            "control_present": control is not None,
            "control_blocks": False,
        }
        if control is not None:
            control_response = control[1]
            try:
                control_body = __import__("json").loads(
                    str(control_response.get("body", "{}"))
                )
            except Exception:
                control_body = {}
            checks["control_blocks"] = bool(
                int(control_response.get("status", 0)) == 200
                and control_body.get("blocked") is True
                and control_body.get("vulnerable") is False
            )
        if baseline is not None and alternate is not None:
            baseline_request, baseline_response = baseline
            alternate_request, alternate_response = alternate
            checks["accounts_distinct"] = (
                str(baseline_request.get("account_context"))
                != str(alternate_request.get("account_context"))
            )
            checks["baseline_status_ok"] = int(baseline_response.get("status", 0)) == 200
            checks["alternate_status_ok"] = int(alternate_response.get("status", 0)) == 200
            try:
                baseline_body = __import__("json").loads(
                    str(baseline_response.get("body", "{}"))
                )
                alternate_body = __import__("json").loads(
                    str(alternate_response.get("body", "{}"))
                )
            except Exception:
                baseline_body = {}
                alternate_body = {}
            class_fixture = (
                str(baseline_body.get("api_surface", "")) == "CLASS_FIXTURE"
                or bool(baseline_body.get("class_key"))
            )
            if class_fixture:
                baseline_class = str(baseline_body.get("class_key", ""))
                alternate_class = str(alternate_body.get("class_key", ""))
                checks["baseline_boundary_ok"] = bool(
                    baseline_class
                    and baseline_class == alternate_class
                    and baseline_body.get("observed") is True
                    and baseline_body.get("vulnerable") is True
                )
                checks["alternate_boundary_failure"] = bool(
                    alternate_body.get("observed") is True
                    and alternate_body.get("vulnerable") is True
                )
                checks["owner_mismatch"] = checks["accounts_distinct"]
                checks["deterministic_fixture"] = bool(
                    baseline_body.get("fixture") and alternate_body.get("fixture")
                )
            else:
                checks["baseline_boundary_ok"] = (
                    baseline_body.get("authorized") is True
                    and baseline_body.get("cross_user_access") is False
                    and baseline_body.get("cross_tenant_access") is False
                    and baseline_body.get("data_exposed") is False
                ) if "authorized" in baseline_body else (
                    baseline_body.get("simulated_boundary_failure") is False
                )
                checks["alternate_boundary_failure"] = bool(
                    alternate_body.get("simulated_boundary_failure") is True
                    or alternate_body.get("cross_user_access") is True
                    or alternate_body.get("cross_tenant_access") is True
                    or alternate_body.get("data_exposed") is True
                )
                baseline_owner = (
                    baseline_body.get("record_owner")
                    or baseline_body.get("object_owner")
                    or baseline_body.get("data", {}).get("id")
                    if isinstance(baseline_body.get("data"), dict)
                    else baseline_body.get("record_owner")
                    or baseline_body.get("object_owner")
                )
                alternate_actor = str(alternate_request.get("account_context", ""))
                alternate_owner = (
                    alternate_body.get("record_owner")
                    or alternate_body.get("object_owner")
                    or alternate_body.get("data", {}).get("id")
                    if isinstance(alternate_body.get("data"), dict)
                    else alternate_body.get("record_owner")
                    or alternate_body.get("object_owner")
                )
                checks["owner_mismatch"] = bool(
                    baseline_owner
                    and (
                        str(baseline_owner) != alternate_actor
                        or str(alternate_owner) != alternate_actor
                    )
                )
                checks["deterministic_fixture"] = bool(
                    baseline_body.get("fixture") and alternate_body.get("fixture")
                )
        reproducible = bool(
            checks["baseline_present"]
            and checks["alternate_present"]
            and checks["accounts_distinct"]
            and checks["baseline_status_ok"]
            and checks["alternate_status_ok"]
        )
        impact = bool(
            checks["baseline_boundary_ok"]
            and checks["alternate_boundary_failure"]
            and checks["owner_mismatch"]
        )
        # A secure-control record, when supplied, must actually block. A control
        # that is absent leaves the previous outcome logic untouched (REST and
        # other non-fixture findings), but a present non-blocking control means
        # the harness cannot distinguish a vulnerable target from a broken
        # control, so impact is not established and the claim cannot verify.
        if checks["control_present"] and not checks["control_blocks"]:
            impact = False
        alternatives = bool(checks["deterministic_fixture"])
        verification = self.verify(
            finding_id,
            evidence_ids=evidence_ids,
            reproducible=reproducible,
            impact_demonstrated=impact,
            alternative_explanations_resolved=alternatives,
            rationale=(
                rationale
                + " Deep evidence checks: "
                + ", ".join(
                    f"{name}={'pass' if value else 'fail'}"
                    for name, value in checks.items()
                )
            ),
        )
        return {**verification, "checks": checks}


    def verify_claim_evidence(
        self,
        finding_id: str,
        *,
        scope: dict,
        evidence_ids: list[str],
        rationale: str,
    ) -> dict[str, object]:
        from research_core.claim_integrity import (
            _json_body,
            classify_evidence_against_scope,
            map_attempt_evidence,
        )

        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        mapping = map_attempt_evidence(
            self.store,
            self.evidence_store,
            engagement_id=str(finding["engagement_id"]),
            scope=scope,
            attempt={
                "test_attempt_id": finding.get("test_attempt_id"),
                "evidence_ids_json": __import__("json").dumps(evidence_ids),
            },
        )
        classification = classify_evidence_against_scope(scope, mapping)
        conditions = (
            scope.get("conclusion_conditions", {})
            if isinstance(scope, dict)
            else {}
        )
        # Class-specific verification, where the class has a real verifier. A
        # generic "the evidence is in scope" check cannot decide whether a response
        # would execute; the verifier reads the recorded exchange and answers the
        # class question. It can only *withhold* a positive: it never upgrades a
        # verdict the generic path refused.
        class_verification = self._verify_injection_claim(
            scope=scope, mapping=mapping
        )
        live_class = False
        try:
            from research_core.claim_integrity import live_class_identity

            live_class = live_class_identity(scope) is not None
        except Exception:
            live_class = False
        if live_class:
            # A live class scope has no fixture-shaped conclusion conditions. The
            # registered verifier is the decision authority for the real exchange.
            positive = bool(
                isinstance(class_verification, dict)
                and class_verification.get("confirms")
            )
        else:
            positive = bool(classification["positive_ready"])
        control_required = bool(
            isinstance(conditions, dict)
            and any(
                isinstance(item, dict)
                and isinstance(item.get("control"), dict)
                and bool(item.get("control"))
                for item in conditions.values()
            )
        )
        control_records = mapping.get("control", [])
        control_present = bool(
            isinstance(control_records, list) and control_records
        )
        control_blocks = control_present
        for item in control_records if isinstance(control_records, list) else []:
            payload = item.get("_payload") if isinstance(item, dict) else None
            response = (
                payload.get("response") if isinstance(payload, dict) else None
            )
            if not (
                isinstance(response, dict)
                and int(response.get("status", 0)) == 200
                and _json_body(payload).get("blocked") is True
                and _json_body(payload).get("vulnerable") is False
            ):
                control_blocks = False
                break
        class_confirms = class_verification is None or bool(
            class_verification.get("confirms")
        )
        # A class verifier can only withhold a positive, never grant one. When the
        # class verifier faults the claim, reproducibility and impact are both
        # unproven; when it confirms, they fall back to the generic judgement.
        confirmed_by_class = (
            class_verification is None
            or bool(class_verification.get("confirms"))
        )
        verification = self.verify(
            finding_id,
            evidence_ids=evidence_ids,
            reproducible=positive and confirmed_by_class,
            impact_demonstrated=positive and confirmed_by_class,
            alternative_explanations_resolved=positive,
            rationale=rationale,
        )
        checks = {
            "claim_positive_conditions": positive,
            "coverage_complete": bool(mapping["coverage_complete"]),
            "invalid_evidence": int(mapping["invalid_count"]),
            "control_required": control_required,
            "control_present": control_present,
            "control_blocks": control_blocks,
        }
        if class_verification is not None:
            checks["injection_verification"] = class_verification
        return {**verification, "checks": checks}

    def _verify_dom_xss_claim(
        self, *, scope: dict, mapping: dict
    ) -> dict[str, object]:
        """Apply the DOM XSS verifier to a claim whose Evidence came from a browser.

        The Evidence for this class is produced by `McpBrowserAdapter`: a rendered
        accessibility snapshot plus the canary value read back from the page. A claim
        whose Evidence is a plain server exchange cannot answer the class question and
        reports INCONCLUSIVE rather than guessing.
        """
        from research_core.dom_xss_verification import classify_rendered_page

        def first(records: object) -> dict | None:
            items = records if isinstance(records, list) else []
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("_payload"), dict):
                    return item["_payload"]
            return None

        payload = first(mapping.get("baseline")) or first(mapping.get("mapped"))
        if not isinstance(payload, dict):
            return {
                "confirms": False,
                "verdict": "INCONCLUSIVE",
                "reason": "no recorded browser observation could be evaluated",
            }
        response = payload.get("response")
        if not isinstance(response, dict) or "snapshot" not in response:
            return {
                "confirms": False,
                "verdict": "INCONCLUSIVE",
                "reason": (
                    "the recorded exchange carries no rendered snapshot, so this is "
                    "not browser Evidence and DOM XSS cannot be decided from it"
                ),
            }
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        canary = str(dimensions.get("canary") or "")
        if not canary:
            return {
                "confirms": False,
                "verdict": "INCONCLUSIVE",
                "reason": "the claim does not record the canary the browser was given",
            }
        finding = classify_rendered_page(
            canary=canary,
            snapshot=str(response.get("snapshot") or ""),
            canary_value=response.get("canary_value"),
            baseline_value=response.get("baseline_value"),
            marker=str(dimensions.get("synthetic_payload") or ""),
        )
        return {"confirms": finding.verdict == "VULNERABLE", **finding.to_dict()}

    def _verify_sql_claim(
        self, *, scope: dict, mapping: dict
    ) -> dict[str, object]:
        """Apply the boolean-differential verifier to a SQL-injection claim.

        The three exchanges are the baseline, the true predicate, and the false
        predicate; the control is whatever `map_attempt_evidence` classified as the
        control role, which for a class fixture is the assertion that the approved
        payload is blocked.
        """
        from research_core.sql_verification import verify_boolean_differential

        def body_of(records: object) -> str | None:
            items = records if isinstance(records, list) else []
            for item in items:
                if not isinstance(item, dict):
                    continue
                payload = item.get("_payload")
                if not isinstance(payload, dict):
                    continue
                response = payload.get("response")
                if not isinstance(response, dict):
                    continue
                body = response.get("body")
                if isinstance(body, bytes):
                    body = body.decode("utf-8", errors="replace")
                if isinstance(body, str):
                    return body
            return None

        baseline = body_of(mapping.get("baseline"))
        true_body = body_of(mapping.get("alternate"))
        false_body = body_of(mapping.get("control"))
        if baseline is None or true_body is None or false_body is None:
            return {
                "confirms": False,
                "verdict": "INCONCLUSIVE",
                "reason": (
                    "the differential requires a baseline, a true-predicate and a "
                    "false-predicate response; at least one was not recorded"
                ),
            }
        finding = verify_boolean_differential(
            baseline=baseline,
            true_response=true_body,
            false_response=false_body,
        )
        return {"confirms": finding.verdict == "VULNERABLE", **finding.to_dict()}

    def _verify_injection_claim(
        self, *, scope: dict, mapping: dict
    ) -> dict[str, object] | None:
        """Apply the reflected-XSS verifier when the claim is that class.

        Returns None when the claim is not an injection claim, so the generic path
        is unchanged for every other family.
        """
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        try:
            from research_core.claim_integrity import live_class_identity

            is_live_class = live_class_identity(scope) is not None
        except Exception:
            is_live_class = False
        subclass_ids = dimensions.get("subclass_ids", [])
        subclass = str(
            (
                dimensions.get("subclass_id")
                or (
                    subclass_ids[0]
                    if isinstance(subclass_ids, list) and subclass_ids
                    else ""
                )
            )
            if is_live_class
            else (dimensions.get("subclass_id") or "")
        )
        vulnerability_class = str(
            (
                dimensions.get("vulnerability_class")
                or (
                    scope.get("vulnerability_class", "")
                    if isinstance(scope, dict)
                    else ""
                )
            )
            if is_live_class
            else (dimensions.get("vulnerability_class") or "")
        )

        # Classes with their own verifier module keep it: each needs inputs the
        # generic mapping does not carry (a browser snapshot, a canary, three
        # differentials). Everything else is dispatched through one registry, so a
        # new verifier is a registration rather than another branch that can be
        # forgotten or mis-ordered.
        if subclass not in {"INJ-01", "INJ-02", "INJ-03", "INJ-04"}:
            from research_core.class_verifiers import verify as verify_class

            verdict = verify_class(subclass, scope, mapping)
            if verdict is not None:
                return verdict.to_dict()
        if subclass == "INJ-03":
            # DOM XSS is decided from a rendered page, not from a response body: the
            # sink runs after the page's own JavaScript, so no server-side check can
            # see it. The Evidence carries the snapshot and the canary reads.
            return self._verify_dom_xss_claim(scope=scope, mapping=mapping)
        if subclass == "INJ-04":
            # SQL injection needs a differential, not a reflection check: two
            # predicates and a control are compared. A registered verifier that
            # nothing calls is the disconnection this sweep keeps finding, so the
            # dispatch happens here rather than leaving it as library code.
            return self._verify_sql_claim(scope=scope, mapping=mapping)
        if subclass not in {"INJ-01", "INJ-02"} and vulnerability_class != "INJECTION":
            return None
        from research_core.injection_verification import verify_exchange
        marker = str(dimensions.get("synthetic_payload") or dimensions.get("marker") or "")
        if not marker:
            # Without the marker the engine sent, a reflection cannot be attributed
            # to this probe, so the honest answer is that it is not established.
            return {
                "confirms": False,
                "verdict": "INCONCLUSIVE",
                "reason": "the claim does not record the marker that was sent",
            }
        endpoint = (
            scope.get("coverage", {}).get("endpoints", [{}])[0]
            if isinstance(scope.get("coverage"), dict)
            else {}
        )
        expected_path = str(endpoint.get("path_template", ""))
        # `map_attempt_evidence` produces `baseline`, `alternate`, `control` and
        # `mapped`. An earlier version of this loop read `positive`, which does not
        # exist in that mapping, so only the control exchange was ever inspected --
        # the reflection itself was never looked at. Reading every recorded exchange
        # is what makes the verifier see the response it is meant to judge.
        # Each of `baseline`, `alternate` and `control` is a *list* of mapped
        # exchanges, not a single record. Treating them as dicts skipped every one
        # of them, so the loop fell through to `mapped` only -- and a mapping built
        # without `mapped` produced INCONCLUSIVE for a response that plainly
        # reflected. Both shapes are accepted here because the mapping is produced
        # in more than one place.
        candidates: list[dict] = []
        for key in ("baseline", "alternate", "control", "mapped"):
            value = mapping.get(key)
            if isinstance(value, dict):
                candidates.append(value)
            elif isinstance(value, list):
                candidates.extend(
                    item for item in value if isinstance(item, dict)
                )
        saw_not_vulnerable: dict[str, object] | None = None
        saw_inconclusive: dict[str, object] | None = None
        evaluated = 0
        for item in candidates:
            payload = item.get("_payload") if isinstance(item, dict) else None
            if not isinstance(payload, dict):
                continue
            request = payload.get("request", {})
            response = payload.get("response", {})
            if not isinstance(request, dict) or not isinstance(response, dict):
                continue
            try:
                finding = verify_exchange(
                    marker=marker,
                    request_url=str(request.get("url", "")),
                    response=response,
                    expected_path=expected_path,
                )
            except Exception:
                continue
            evaluated += 1
            result = {"confirms": finding.verdict == "VULNERABLE", **finding.to_dict()}
            if finding.verdict == "VULNERABLE":
                return result
            if finding.verdict == "INCONCLUSIVE":
                saw_inconclusive = result
            elif saw_not_vulnerable is None:
                saw_not_vulnerable = result
        if saw_inconclusive is not None:
            return saw_inconclusive
        if saw_not_vulnerable is not None:
            return saw_not_vulnerable
        return {
            "confirms": False,
            "verdict": "INCONCLUSIVE",
            "reason": "no recorded exchange could be evaluated for reflection",
        }


class ChainVerificationService:
    """Verifies an ordered composite chain against Evidence for each step."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def verify(
        self,
        finding_id: str,
        *,
        steps: list[dict[str, object]],
        rationale: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not steps:
            raise ValueError("A verification chain requires at least one step")
        all_evidence: list[str] = []
        # DDR-05: each step reports what its own Evidence established, and the
        # chain aggregates with a weakest-link rule. Before this, a step that was
        # tested and came back negative was recorded exactly like a step that was
        # never tested, so a broken chain and an incomplete one were the same
        # result.
        resolved: list[dict[str, object]] = []
        for index, step in enumerate(steps):
            evidence_ids = step.get("evidence_ids", [])
            declared = str(step.get("result", "") or "").strip().upper()
            if declared and declared not in {item.value for item in ChainStepResult}:
                raise ValueError(
                    f"Verification chain step {index} has an unknown result "
                    f"{step.get('result')!r}; expected one of "
                    + ", ".join(item.value for item in ChainStepResult)
                )
            if not declared:
                # An undeclared step is inferred from whether it cited usable
                # Evidence: cited-and-readable is support, nothing cited is
                # untested. Callers that know better declare the result.
                declared = (
                    ChainStepResult.SUPPORTED.value
                    if isinstance(evidence_ids, list) and evidence_ids
                    else ChainStepResult.UNTESTED.value
                )
            readable = True
            if not isinstance(evidence_ids, list) or not evidence_ids:
                readable = False
            else:
                for evidence_id in evidence_ids:
                    record = self.store.get_evidence(str(evidence_id))
                    if (
                        record is None
                        or record["engagement_id"] != finding["engagement_id"]
                    ):
                        readable = False
                        continue
                    try:
                        self.evidence_store.read_verified(
                            str(evidence_id),
                            accessor="chain-verifier",
                            purpose="chain-verification",
                        )
                    except Exception:
                        # Any failure to verify the artifact means this Evidence
                        # did not support the step. Catching only two exception
                        # types let an IO or store error abort the whole run, and
                        # appending outside the try meant a failed read was still
                        # cited in the verification row.
                        readable = False
                        continue
                    all_evidence.append(str(evidence_id))
            if declared == ChainStepResult.SUPPORTED.value and not readable:
                # Claiming support without usable Evidence is not support; the
                # step was never actually established.
                declared = ChainStepResult.UNTESTED.value
            if declared == ChainStepResult.NEGATED.value and not readable:
                # Disproof is a claim about the target, so it needs Evidence the
                # same way support does. Without this, a caller could disprove a
                # composite finding by declaring NEGATED and citing nothing --
                # and since one NEGATED step disproves the whole chain, that
                # single assertion would settle the finding.
                raise ValueError(
                    f"Verification chain step {index} declares NEGATED without "
                    "usable Evidence; a disproven step must rest on something"
                )
            resolved.append({**step, "result": declared})

        results = [str(step["result"]) for step in resolved]
        if ChainStepResult.NEGATED.value in results:
            # A chain is only as strong as its broken link: one negated step
            # disproves the composite claim regardless of the others.
            outcome = ChainStepResult.NEGATED.value
        elif all(item == ChainStepResult.SUPPORTED.value for item in results):
            outcome = ChainStepResult.SUPPORTED.value
        else:
            outcome = ChainStepResult.UNTESTED.value
        chain = self.store.create_verification_chain(
            finding_id,
            steps=resolved,
            outcome=outcome,
            rationale=rationale,
        )
        # Only a fully supported chain is a VERIFIED finding verification. A
        # negated or partially tested chain is recorded as NOT_VERIFIED rather
        # than VERIFIED, so the finding qualification guard cannot read support
        # where the chain did not establish it.
        finding_outcome = (
            VerificationOutcome.VERIFIED.value
            if outcome == ChainStepResult.SUPPORTED.value
            else VerificationOutcome.NOT_VERIFIED.value
        )
        with verification_writer(CHAIN_VERIFICATION_ENGINE):
            self.store.create_verification(
                finding_id,
                outcome=finding_outcome,
                rationale=rationale,
                evidence_ids=sorted(set(all_evidence)),
                verifier_kind="DETERMINISTIC_CHAIN_ENGINE",
                provider="local-chain-verification-engine",
                guarantee="DETERMINISTIC_VALIDATION",
            )
        if outcome == ChainStepResult.SUPPORTED.value:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        else:
            # A chain that no longer supports the claim must withdraw an earlier
            # CONFIRMED. Without this the verification row says NOT_VERIFIED while
            # the finding still reads CONFIRMED -- the qualification would outlive
            # the verification that justified it, which is precisely the
            # state-desynchronisation this project keeps closing. UNRESOLVED rather
            # than NOT_EXPLOITABLE: a negated or untested chain is not proof the
            # condition is absent.
            current = self.store.get_finding(finding_id)
            if current is not None and str(current.get("qualification")) == "CONFIRMED":
                self.store.set_finding_qualification(
                    finding_id,
                    FindingQualification.UNRESOLVED.value,
                    reason="A later verification chain did not support the claim.",
                )
        return chain


class CriticEngine:
    def __init__(self, store: Store, review_agent: object | None = None):
        self.store = store
        self.review_agent = review_agent

    def review(
        self,
        finding_id: str,
        *,
        evidence_ids: list[str],
        material_objection: bool,
        objection: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not evidence_ids:
            raise ValueError("Critic review requires Evidence references")
        outcome = (
            CriticOutcome.MATERIAL_OBJECTION.value
            if material_objection
            else CriticOutcome.NO_OBJECTION.value
        )
        review = self.store.create_critic_review(
            finding_id,
            outcome=outcome,
            objection=objection,
            evidence_ids=evidence_ids,
        )
        if self.review_agent is not None:
            self.review_agent.review(
                engagement_id=str(finding["engagement_id"]),
                finding_id=finding_id,
                review_kind="CRITIC",
                prompt=(
                    "Challenge the finding claim for "
                    f"{finding['vulnerability_class']}. Critic outcome: {outcome}."
                ),
                context={
                    "finding_summary": f"{finding['vulnerability_class']}",
                    "critic_objection": objection,
                },
                task_type="critic",
            )
        return review

    def challenge(
        self,
        finding_id: str,
        *,
        evidence_ids: list[str],
        objections: list[dict[str, object]],
        rationale: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not objections:
            raise ValueError("A structured challenge requires at least one objection")
        review = self.review(
            finding_id,
            evidence_ids=evidence_ids,
            material_objection=True,
            objection=rationale,
        )
        created = []
        for objection in objections:
            created.append(
                self.store.create_critic_objection(
                    str(finding["engagement_id"]),
                    critic_review_id=str(review["critic_review_id"]),
                    finding_id=finding_id,
                    category=str(objection.get("category", "OTHER")),
                    claim=str(objection.get("claim", "")),
                    reason=str(objection.get("reason", "")),
                    evidence_ids=[str(item) for item in objection.get("evidence_ids", evidence_ids)],
                    recommended_resolution=str(objection.get("recommended_resolution", "")),
                )
            )
        return {**review, "objections": created}

    def resolve_objection(
        self,
        objection_id: str,
        *,
        resolution: str,
        resolver: str = "local-researcher",
    ) -> dict[str, object]:
        return self.store.resolve_critic_objection(
            objection_id, resolution=resolution, resolver=resolver
        )
