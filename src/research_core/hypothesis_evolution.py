"""Structured, evidence-aware hypothesis evolution recommendations.

The advisor is deliberately proposal-only.  It never mutates a hypothesis and
it never reads Evidence on behalf of a caller without an explicit accessor and
purpose.  Every mutation still goes through
:class:`research_core.evidence_hypothesis.EvidenceDrivenHypothesisService`.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from research_core.store import EvidenceStore, Store

_TOKEN = re.compile(r"[a-z0-9]+")
_SCOPE_TERMS = {
    "account",
    "tenant",
    "organization",
    "organisation",
    "role",
    "admin",
    "member",
    "owner",
    "file",
    "attachment",
    "cross",
    "foreign",
    "shared",
    "public",
    "private",
    "user",
    "session",
    "workflow",
    "approval",
    "export",
    "import",
}
_CONFIDENCE_WEIGHT = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4}


class HypothesisEvolutionAdvisor:
    """Generate inspectable split/merge suggestions from local Evidence."""

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        *,
        max_evidence_age_days: int = 30,
        minimum_semantic_compatibility: float = 0.15,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.max_evidence_age_days = max_evidence_age_days
        self.minimum_semantic_compatibility = minimum_semantic_compatibility

    # Evidence and text helpers -------------------------------------------------
    @staticmethod
    def _tokens(text: str) -> set[str]:
        return set(_TOKEN.findall(str(text).lower()))

    @staticmethod
    def _scope_terms(text: str) -> set[str]:
        return HypothesisEvolutionAdvisor._tokens(text) & _SCOPE_TERMS

    def _read_payloads(
        self, evidence_ids: list[str], engagement_id: str
    ) -> tuple[dict[str, dict], list[str], list[str]]:
        payloads: dict[str, dict] = {}
        available: list[str] = []
        missing: list[str] = []
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None or record["engagement_id"] != engagement_id:
                missing.append(evidence_id)
                continue
            try:
                raw = self.evidence_store.read_verified(
                    evidence_id,
                    accessor="hypothesis-evolution",
                    purpose="evolution-evidence-quality",
                )
                payload = json.loads(raw)
            except (KeyError, ValueError, FileNotFoundError, json.JSONDecodeError):
                missing.append(evidence_id)
                continue
            payloads[evidence_id] = payload if isinstance(payload, dict) else {}
            available.append(evidence_id)
        return payloads, available, missing

    def _evidence_quality(
        self,
        evidence_ids: list[str],
        engagement_id: str,
        payloads: dict[str, dict] | None = None,
    ) -> dict[str, object]:
        if payloads is None:
            payloads, _, _ = self._read_payloads(evidence_ids, engagement_id)
        available: list[str] = []
        fresh: list[str] = []
        stale: list[str] = []
        missing: list[str] = []
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None or record["engagement_id"] != engagement_id:
                missing.append(evidence_id)
                continue
            if evidence_id not in payloads:
                missing.append(evidence_id)
                continue
            available.append(evidence_id)
            captured = datetime.fromisoformat(str(record["captured_at"]))
            if captured.tzinfo is None:
                captured = captured.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - captured).days
            if age_days <= self.max_evidence_age_days:
                fresh.append(evidence_id)
            else:
                stale.append(evidence_id)
        return {
            "total": len(evidence_ids),
            "available": available,
            "available_count": len(available),
            "fresh": fresh,
            "fresh_count": len(fresh),
            "stale": stale,
            "missing": missing,
            "complete": bool(evidence_ids) and len(available) == len(evidence_ids),
            "integrity_verified": len(available) == len(evidence_ids),
            "freshness_ok": bool(evidence_ids) and not stale,
            "max_age_days": self.max_evidence_age_days,
        }

    @staticmethod
    def _payload_facts(payload: dict) -> dict[str, object]:
        endpoints: list[dict[str, str]] = []
        classes: set[str] = set()
        assumptions: set[str] = set()
        for item in payload.get("endpoints", []) or []:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path_template") or item.get("path") or "").strip()
            methods = item.get("methods") or item.get("method") or []
            if isinstance(methods, str):
                methods = [methods]
            methods = [str(method).upper() for method in methods if str(method).strip()]
            function_class = str(item.get("function_class") or "").strip()
            if function_class:
                classes.add(function_class.upper())
            for endpoint_method in methods or [""]:
                key = f"{endpoint_method} {path}".strip()
                if key:
                    endpoints.append(
                        {
                            "key": key,
                            "path": path,
                            "method": endpoint_method,
                            "function_class": function_class.upper(),
                        }
                    )
        for assumption in payload.get("security_assumptions", []) or []:
            assumptions.add(str(assumption))
        return {
            "endpoints": endpoints,
            "endpoint_keys": {item["key"] for item in endpoints},
            "paths": {item["path"] for item in endpoints if item["path"]},
            "function_classes": classes,
            "assumptions": assumptions,
        }

    def _aggregate_facts(
        self, payloads: dict[str, dict]
    ) -> dict[str, object]:
        classes: set[str] = set()
        endpoints: set[str] = set()
        paths: set[str] = set()
        assumptions: set[str] = set()
        for payload in payloads.values():
            facts = self._payload_facts(payload)
            classes.update(facts["function_classes"])
            endpoints.update(facts["endpoint_keys"])
            paths.update(facts["paths"])
            assumptions.update(facts["assumptions"])
        return {
            "function_classes": sorted(classes),
            "endpoints": sorted(endpoints),
            "paths": sorted(paths),
            "assumptions": sorted(assumptions),
        }

    def _quality(self, hypothesis_id: str, engagement_id: str) -> dict | None:
        return next(
            (
                item
                for item in self.store.list_hypothesis_quality(engagement_id)
                if item["hypothesis_id"] == hypothesis_id
            ),
            None,
        )

    # Split suggestions ---------------------------------------------------------
    def split_suggestions(self, hypothesis_id: str) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        feature = self.store.get_feature(str(hypothesis["feature_id"]))
        if feature is None:
            raise ValueError("Hypothesis feature is missing")
        evidence_ids = json.loads(str(hypothesis["evidence_ids_json"]))
        payloads, _, _ = self._read_payloads(evidence_ids, engagement_id)
        quality = self._quality(hypothesis_id, engagement_id)
        aggregated = self._aggregate_facts(payloads)
        parent_scope = self._scope_terms(str(hypothesis["claim"]))
        parent_assumptions = (
            [quality["preconditions"]] if quality is not None else []
        ) + list(aggregated["assumptions"])

        class_evidence: dict[str, list[str]] = {}
        endpoint_evidence: dict[str, list[str]] = {}
        for evidence_id, payload in payloads.items():
            facts = self._payload_facts(payload)
            for function_class in facts["function_classes"]:
                class_evidence.setdefault(function_class, []).append(evidence_id)
            for endpoint in facts["endpoint_keys"]:
                endpoint_evidence.setdefault(endpoint, []).append(evidence_id)

        basis: list[dict[str, object]] = []
        if len(class_evidence) >= 2:
            basis = [
                {
                    "kind": "FUNCTION_CLASS",
                    "value": function_class,
                    "direct_evidence_ids": sorted(set(ids)),
                }
                for function_class, ids in sorted(class_evidence.items())
            ]
        elif len(endpoint_evidence) >= 2:
            basis = [
                {
                    "kind": "ENDPOINT",
                    "value": endpoint,
                    "direct_evidence_ids": sorted(set(ids)),
                }
                for endpoint, ids in sorted(endpoint_evidence.items())
            ]
        elif len(evidence_ids) >= 2 and (
            " and " in str(hypothesis["claim"]).lower()
            or "relationship" in str(hypothesis["claim"]).lower()
        ):
            basis = [
                {
                    "kind": "EVIDENCE",
                    "value": (
                        f"{str((self.store.get_evidence(evidence_id) or {}).get('evidence_type', 'EVIDENCE'))}"
                        f" {evidence_id[:8]}"
                    ),
                    "direct_evidence_ids": [evidence_id],
                }
                for evidence_id in evidence_ids
            ]
        if not basis:
            return {
                "hypothesis_id": hypothesis_id,
                "eligible": False,
                "reason": (
                    "Fewer than two distinct endpoint/function-class boundaries "
                    "with readable Evidence"
                ),
                "children": [],
                "evidence_quality": self._evidence_quality(
                    evidence_ids, engagement_id, payloads
                ),
            }

        children = []
        for item in basis[:4]:
            direct = [str(value) for value in item["direct_evidence_ids"]]
            mapping_kind = "DIRECT" if direct else "SHARED_CONTEXT"
            child_evidence = direct or evidence_ids
            support = len(direct) / max(1, len(evidence_ids)) if direct else 0.0
            confidence = str(hypothesis["confidence"])
            if mapping_kind == "SHARED_CONTEXT" and confidence == "HIGH":
                confidence = "MEDIUM"
            boundary = str(item["value"])
            if item["kind"] == "FUNCTION_CLASS":
                claim = (
                    f"For {feature['name']}, test the {boundary.lower()} authorization "
                    "boundary independently and compare owning versus alternate "
                    "account/tenant contexts."
                )
            else:
                claim = (
                    f"For {feature['name']}, test the authorization boundary for "
                    f"{boundary} independently and compare owning versus alternate "
                    "account/tenant contexts."
                )
            contradictions = []
            if mapping_kind == "SHARED_CONTEXT":
                contradictions.append(
                    "No direct Evidence for this boundary; child relies on the "
                    "parent Evidence set. Collect boundary-specific Evidence before "
                    "mutation."
                )
            children.append(
                {
                    "title": f"{hypothesis['title']} — {boundary}",
                    "claim": claim,
                    "evidence_ids": child_evidence,
                    "evidence_mapping": [
                        {
                            "evidence_id": evidence_id,
                            "match": (
                                "DIRECT"
                                if evidence_id in direct
                                else "SHARED_PARENT_CONTEXT"
                            ),
                        }
                        for evidence_id in child_evidence
                    ],
                    "evidence_support": round(support, 4),
                    "defensible": mapping_kind == "DIRECT",
                    "preconditions": (
                        quality["preconditions"]
                        if quality is not None
                        else "Authorized role and tenant contexts."
                    ),
                    "security_assumptions": sorted(
                        set(parent_assumptions)
                    ),
                    "expected_secure_behavior": (
                        quality["expected_secure_behavior"]
                        if quality is not None
                        else "The owning context is denied cross-boundary access."
                    ),
                    "confidence": confidence,
                    "contradictions": contradictions,
                    "lineage_expected": f"SPLIT_FROM:{hypothesis_id}",
                }
            )
        quality_summary = self._evidence_quality(
            evidence_ids, engagement_id, payloads
        )
        return {
            "hypothesis_id": hypothesis_id,
            "eligible": True,
            "feature_id": hypothesis["feature_id"],
            "feature_name": feature["name"],
            "semantic_basis": basis,
            "parent_scope_terms": sorted(parent_scope),
            "parent_assumptions": sorted(set(parent_assumptions)),
            "evidence_quality": quality_summary,
            "children": children,
            "quality_flags": [
                flag
                for flag, present in (
                    ("MISSING_EVIDENCE", bool(quality_summary["missing"])),
                    ("STALE_EVIDENCE", bool(quality_summary["stale"])),
                    (
                        "CHILD_WITHOUT_DIRECT_EVIDENCE",
                        any(not child["defensible"] for child in children),
                    ),
                )
                if present
            ],
            "review_note": (
                "Children are proposals. A researcher must confirm claim separation, "
                "Evidence mapping, and assumptions before the evidence-gated split."
            ),
        }

    # Merge suggestions ---------------------------------------------------------
    def merge_suggestion(self, hypothesis_ids: list[str]) -> dict[str, object]:
        if len(hypothesis_ids) < 2:
            raise ValueError("Merge suggestions require at least two hypotheses")
        hypotheses = [self.store.get_hypothesis(item) for item in hypothesis_ids]
        if any(item is None for item in hypotheses):
            raise KeyError("A merge hypothesis does not exist")
        engagement_ids = {str(item["engagement_id"]) for item in hypotheses}
        if len(engagement_ids) != 1:
            return {
                "eligible": False,
                "reason": "Hypotheses span multiple Engagements",
                "contradictions": ["Cross-Engagement merge is not permitted"],
            }
        engagement_id = engagement_ids.pop()
        investigations = {str(item["investigation_id"]) for item in hypotheses}
        if len(investigations) != 1:
            return {
                "eligible": False,
                "reason": "Hypotheses span multiple investigations",
                "contradictions": ["Merge requires the same investigation"],
            }
        features = {str(item["feature_id"]) for item in hypotheses}
        if len(features) != 1:
            return {
                "eligible": False,
                "reason": "Hypotheses span multiple Features",
                "contradictions": ["Unrelated Features must not be merged"],
            }
        evidence_sets = [
            set(json.loads(str(item["evidence_ids_json"]))) for item in hypotheses
        ]
        shared = sorted(set.intersection(*evidence_sets)) if evidence_sets else []
        union = sorted(set.union(*evidence_sets)) if evidence_sets else []
        payloads, _, _ = self._read_payloads(union, engagement_id)
        quality = self._evidence_quality(union, engagement_id, payloads)
        aggregate = self._aggregate_facts(payloads)
        claims = [str(item["claim"]) for item in hypotheses]
        claim_tokens = [self._tokens(claim) for claim in claims]
        common_tokens = set.intersection(*claim_tokens) if claim_tokens else set()
        union_tokens = set.union(*claim_tokens) if claim_tokens else set()
        token_score = (
            len(common_tokens) / len(union_tokens) if union_tokens else 0.0
        )
        scopes = [self._scope_terms(claim) for claim in claims]
        scope_union = set.union(*scopes) if scopes else set()
        scope_intersection = (
            set.intersection(*scopes) if scopes else set()
        )
        scope_score = (
            len(scope_intersection) / len(scope_union) if scope_union else 1.0
        )
        hypothesis_facts = []
        for item in hypotheses:
            own_ids = json.loads(str(item["evidence_ids_json"]))
            own_payloads = {
                evidence_id: payloads[evidence_id]
                for evidence_id in own_ids
                if evidence_id in payloads
            }
            hypothesis_facts.append(self._aggregate_facts(own_payloads))
        class_sets = [set(item["function_classes"]) for item in hypothesis_facts]
        endpoint_sets = [set(item["endpoints"]) for item in hypothesis_facts]
        combined_classes = set.union(*class_sets) if class_sets else set()
        combined_endpoints = set.union(*endpoint_sets) if endpoint_sets else set()
        shared_classes = (
            set.intersection(*class_sets) if class_sets else set()
        )
        shared_endpoints = (
            set.intersection(*endpoint_sets) if endpoint_sets else set()
        )
        if combined_classes:
            basis_score = len(shared_classes) / len(combined_classes)
        elif combined_endpoints:
            basis_score = len(shared_endpoints) / len(combined_endpoints)
        else:
            basis_score = 0.0
        semantic_score = round(
            token_score * 0.4 + scope_score * 0.3 + basis_score * 0.3, 4
        )
        independence = (
            round(len(set(union) - set(shared)) / len(union), 4) if union else 0.0
        )
        scope_conflict = bool(
            scope_union
            and all(scopes)
            and not scope_intersection
            and token_score < 0.1
        )
        contradictions: list[str] = []
        if not shared:
            contradictions.append(
                "No shared Evidence across the candidate hypotheses"
            )
        if not quality["complete"]:
            contradictions.append(
                "Not all Evidence is available and integrity-verified"
            )
        if quality["stale"]:
            contradictions.append("One or more Evidence records are stale")
        if semantic_score < self.minimum_semantic_compatibility:
            contradictions.append(
                "Claims and security boundaries are not sufficiently related"
            )
        if scope_conflict:
            contradictions.append(
                "Claim scopes appear unrelated; merging would combine distinct "
                "security boundaries"
            )
        if independence == 0.0 and union:
            contradictions.append(
                "Hypotheses rely on identical Evidence; merging adds no independent "
                "support"
            )
        blocking = [
            item
            for item in contradictions
            if item
            in {
                "No shared Evidence across the candidate hypotheses",
                "Not all Evidence is available and integrity-verified",
                "Claims and security boundaries are not sufficiently related",
                "Claim scopes appear unrelated; merging would combine distinct "
                "security boundaries",
            }
        ]
        eligible = not blocking and semantic_score >= self.minimum_semantic_compatibility
        preserved_assumptions = []
        for hypothesis, facts in zip(hypotheses, hypothesis_facts):
            quality_item = self._quality(
                str(hypothesis["hypothesis_id"]), engagement_id
            )
            for assumption in sorted(
                set(facts["assumptions"])
                | (
                    {str(quality_item["preconditions"])}
                    if quality_item is not None
                    else set()
                )
            ):
                if assumption not in preserved_assumptions:
                    preserved_assumptions.append(assumption)
        confidence = min(
            (str(item["confidence"]) for item in hypotheses),
            key=lambda value: _CONFIDENCE_WEIGHT.get(value, 0.0),
        )
        quality_score = round(
            semantic_score * 0.4
            + (1.0 if quality["complete"] else 0.0) * 0.2
            + independence * 0.2
            + _CONFIDENCE_WEIGHT.get(confidence, 0.0) * 0.2,
            4,
        )
        lineage_changes = [
            {
                "source": str(item["hypothesis_id"]),
                "target": "MERGED_HYPOTHESIS",
                "relationship": "MERGED_INTO",
            }
            for item in hypotheses
        ]
        return {
            "eligible": eligible,
            "reason": (
                "Sufficient semantic, scope, and Evidence compatibility"
                if eligible
                else (blocking[0] if blocking else "Compatibility threshold not met")
            ),
            "hypothesis_ids": hypothesis_ids,
            "feature_id": next(iter(features)),
            "shared_evidence_ids": shared,
            "evidence_ids": union,
            "evidence_quality": quality,
            "semantic_compatibility": semantic_score,
            "semantic_components": {
                "claim_token_overlap": round(token_score, 4),
                "scope_overlap": round(scope_score, 4),
                "basis_overlap": round(basis_score, 4),
            },
            "evidence_independence": independence,
            "shared_function_classes": sorted(shared_classes),
            "combined_function_classes": sorted(combined_classes),
            "shared_endpoints": sorted(shared_endpoints),
            "combined_endpoints": sorted(combined_endpoints),
            "affected_assumptions": sorted(set(aggregate["assumptions"])),
            "preserved_assumptions": preserved_assumptions,
            "source_scopes": [
                {
                    "hypothesis_id": str(hypothesis["hypothesis_id"]),
                    "scope_terms": sorted(scope),
                    "function_classes": facts["function_classes"],
                    "endpoints": facts["endpoints"],
                    "preconditions": (
                        self._quality(
                            str(hypothesis["hypothesis_id"]), engagement_id
                        )
                        or {}
                    ).get("preconditions", ""),
                }
                for hypothesis, scope, facts in zip(
                    hypotheses, scopes, hypothesis_facts
                )
            ],
            "merged_claim_suggestion": (
                " AND ".join(f"({claim})" for claim in claims)
                if eligible
                else ""
            ),
            "preconditions": (
                "Preserve the union of source preconditions; confirm no conflicting "
                "role/tenant assumptions before merge."
            ),
            "confidence": confidence,
            "contradictions": contradictions,
            "quality_score": quality_score,
            "quality_flags": [
                flag
                for flag, present in (
                    ("INCOMPLETE_EVIDENCE", not quality["complete"]),
                    ("STALE_EVIDENCE", bool(quality["stale"])),
                    ("LOW_SEMANTIC_COMPATIBILITY", semantic_score < 0.15),
                    ("SCOPE_CONFLICT", scope_conflict),
                    ("LOW_EVIDENCE_INDEPENDENCE", independence == 0.0),
                )
                if present
            ],
            "lineage_expected": "MERGED_INTO from every source hypothesis",
            "lineage_changes": lineage_changes,
            "review_note": (
                "A researcher must confirm preserved assumptions and Evidence "
                "independence before the evidence-gated merge."
            ),
        }
