"""Structured hypothesis split/merge recommendations with evidence-quality checks."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from research_core.store import EvidenceStore, Store

_TOKEN = re.compile(r"[a-z0-9]+")


class HypothesisEvolutionAdvisor:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    @staticmethod
    def _tokens(text: str) -> set[str]:
        return set(_TOKEN.findall(text.lower()))

    def _evidence_quality(self, evidence_ids: list[str], engagement_id: str) -> dict[str, object]:
        available = 0
        fresh = 0
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None or record["engagement_id"] != engagement_id:
                continue
            try:
                self.evidence_store.read_verified(
                    evidence_id,
                    accessor="hypothesis-evolution",
                    purpose="evolution-evidence-quality",
                )
            except (KeyError, ValueError, FileNotFoundError):
                continue
            available += 1
            captured = datetime.fromisoformat(str(record["captured_at"]))
            if captured.tzinfo is None:
                captured = captured.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - captured).days <= 30:
                fresh += 1
        return {
            "total": len(evidence_ids),
            "available": available,
            "fresh": fresh,
            "complete": available == len(evidence_ids) and bool(evidence_ids),
        }

    def split_suggestions(self, hypothesis_id: str) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        feature = self.store.get_feature(str(hypothesis["feature_id"]))
        if feature is None:
            raise ValueError("Hypothesis feature is missing")
        evidence_ids = json.loads(str(hypothesis["evidence_ids_json"]))
        quality = next(
            (
                item
                for item in self.store.list_hypothesis_quality(
                    str(hypothesis["engagement_id"])
                )
                if item["hypothesis_id"] == hypothesis_id
            ),
            None,
        )
        try:
            evidence = json.loads(
                self.evidence_store.read_verified(
                    str(feature["evidence_id"]),
                    accessor="hypothesis-evolution",
                    purpose="split-suggestion",
                )
            )
        except (KeyError, ValueError, json.JSONDecodeError):
            evidence = {}
        classes = sorted(
            {
                str(endpoint.get("function_class", ""))
                for endpoint in evidence.get("endpoints", [])
                if endpoint.get("function_class")
            }
        )
        endpoints = [
            str(endpoint.get("path_template", ""))
            for endpoint in evidence.get("endpoints", [])
            if endpoint.get("path_template")
        ]
        if len(classes) < 2 and len(endpoints) < 2:
            return {
                "hypothesis_id": hypothesis_id,
                "eligible": False,
                "reason": "Fewer than two distinct endpoint/function-class boundaries",
                "children": [],
            }
        children = []
        if len(classes) >= 2:
            for function_class in classes[:4]:
                children.append(
                    {
                        "title": f"{hypothesis['title']} — {function_class}",
                        "claim": (
                            f"For {feature['name']}, test the {function_class.lower()} "
                            "authorization boundary independently."
                        ),
                        "evidence_ids": evidence_ids,
                        "preconditions": (
                            quality["preconditions"]
                            if quality is not None
                            else "Authorized role/tenant contexts."
                        ),
                        "confidence": str(hypothesis["confidence"]),
                        "expected_secure_behavior": (
                            quality["expected_secure_behavior"]
                            if quality is not None
                            else "The owning context is denied cross-boundary access."
                        ),
                        "lineage_expected": f"SPLIT_FROM:{hypothesis_id}",
                    }
                )
        else:
            for endpoint in endpoints[:4]:
                children.append(
                    {
                        "title": f"{hypothesis['title']} — {endpoint}",
                        "claim": (
                            f"For {feature['name']}, test the authorization boundary "
                            f"for {endpoint} independently."
                        ),
                        "evidence_ids": evidence_ids,
                        "preconditions": (
                            quality["preconditions"]
                            if quality is not None
                            else "Authorized role/tenant contexts."
                        ),
                        "confidence": str(hypothesis["confidence"]),
                        "expected_secure_behavior": (
                            quality["expected_secure_behavior"]
                            if quality is not None
                            else "The owning context is denied cross-boundary access."
                        ),
                        "lineage_expected": f"SPLIT_FROM:{hypothesis_id}",
                    }
                )
        return {
            "hypothesis_id": hypothesis_id,
            "eligible": True,
            "semantic_basis": classes or endpoints,
            "evidence_quality": self._evidence_quality(
                evidence_ids, str(hypothesis["engagement_id"])
            ),
            "children": children,
        }

    def merge_suggestion(self, hypothesis_ids: list[str]) -> dict[str, object]:
        if len(hypothesis_ids) < 2:
            raise ValueError("Merge suggestions require at least two hypotheses")
        hypotheses = [self.store.get_hypothesis(item) for item in hypothesis_ids]
        if any(item is None for item in hypotheses):
            raise KeyError("A merge hypothesis does not exist")
        engagement_id = str(hypotheses[0]["engagement_id"])
        investigations = {str(item["investigation_id"]) for item in hypotheses}
        if any(item["engagement_id"] != engagement_id for item in hypotheses):
            return {
                "eligible": False,
                "reason": "Hypotheses span multiple Engagements",
            }
        if len(investigations) != 1:
            return {
                "eligible": False,
                "reason": "Hypotheses span multiple investigations",
            }
        evidence_sets = [
            set(json.loads(str(item["evidence_ids_json"]))) for item in hypotheses
        ]
        shared = sorted(set.intersection(*evidence_sets)) if evidence_sets else []
        union = sorted(set.union(*evidence_sets)) if evidence_sets else []
        claims = [str(item["claim"]) for item in hypotheses]
        common_tokens = set.intersection(*(self._tokens(claim) for claim in claims))
        union_tokens = set.union(*(self._tokens(claim) for claim in claims))
        semantic_score = round(
            len(common_tokens) / len(union_tokens) if union_tokens else 0.0, 4
        )
        quality = self._evidence_quality(union, engagement_id)
        contradictions = []
        if not shared:
            contradictions.append("No shared Evidence across the candidate hypotheses")
        if not quality["complete"]:
            contradictions.append("Not all Evidence is available and integrity-verified")
        return {
            "eligible": bool(shared) and quality["complete"],
            "hypothesis_ids": hypothesis_ids,
            "shared_evidence_ids": shared,
            "evidence_ids": union,
            "evidence_quality": quality,
            "semantic_compatibility": semantic_score,
            "merged_claim_suggestion": " AND ".join(claims),
            "preconditions": "Union of each hypothesis's preconditions; review conflicts.",
            "confidence": min(
                (str(item["confidence"]) for item in hypotheses),
                key=lambda value: {"HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(value, 0),
            ),
            "contradictions": contradictions,
            "lineage_expected": "MERGED_INTO from every source hypothesis",
        }
