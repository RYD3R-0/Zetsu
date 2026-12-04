"""Subclass-level runtime coverage sweep.

Subclass-level coverage is only meaningful if each representable subclass is
actually driven through the same authoritative path a real claim uses: a precise
claim scope, a Test Plan, a Test Attempt, Execution under the engine, Evidence,
independent verification, a conclusion, and a coverage update.

The Orchestrator's normal pass deliberately probes one claim per Feature, so a
single engagement pass can never exercise the full class table. This service
performs the sweep explicitly, and fails closed for any subclass that is declared
representable but cannot complete the path.
"""
from __future__ import annotations

import json
from typing import Callable

from research_core.class_readiness import ClassReadinessRegistry
from research_core.claim_integrity import synthetic_class_claim_scope
from research_core.store import Store


class ClassCoverageSweep:
    def __init__(
        self,
        store: Store,
        *,
        orchestrator: object,
        class_readiness: ClassReadinessRegistry | None = None,
    ):
        self.store = store
        self.orchestrator = orchestrator
        self.class_readiness = class_readiness or ClassReadinessRegistry(store)

    def _class_fixture_feature(self, engagement_id: str) -> dict[str, object] | None:
        for feature in self.store.list_features(engagement_id):
            if str(feature["name"]) == "Synthetic class fixtures":
                return dict(feature)
        return None

    def _investigation(
        self, engagement_id: str, feature_id: str
    ) -> dict[str, object] | None:
        for item in self.store.list_feature_investigations(engagement_id):
            if str(item["feature_id"]) == feature_id:
                return dict(item)
        if not hasattr(self.orchestrator, "hunting_engine"):
            return None
        return dict(
            self.orchestrator.hunting_engine.start_feature_investigation(
                engagement_id,
                feature_id=feature_id,
                feature_model={"roles": ["account-a", "account-b"]},
            )
        )

    @staticmethod
    def _scoped_to_fixture(hypothesis: dict[str, object], class_key: str, fixture) -> bool:
        """A reusable hypothesis must bind exactly this fixture's subclass scope."""
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            return False
        dimensions = scope.get("dimensions")
        if not isinstance(dimensions, dict):
            return False
        return (
            str(dimensions.get("class_key", "")) == class_key
            and dimensions.get("subclass_ids") == [fixture.subclass_id]
        )

    def run(
        self,
        engagement_id: str,
        *,
        class_keys: list[str] | None = None,
        execute_read_only_plan: Callable[[str, str], dict[str, object]] | None = None,
    ) -> dict[str, object]:
        from research_core.class_mock import CLASS_FIXTURES

        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Class coverage sweep requires an existing Engagement")
        # Executing anything requires an active, approved Engagement. Refusing up
        # front matters: without this guard each class would produce a policy-denied
        # attempt recorded as INCONCLUSIVE, which would misreport a policy block as
        # a security outcome and pollute the attempt history.
        if not engagement.policy_approved or engagement.state.value != "ACTIVE":
            raise PermissionError(
                "Class coverage sweep requires an active, policy-approved Engagement; "
                f"current state is {engagement.state.value}. Resume the Engagement "
                "before sweeping."
            )
        feature = self._class_fixture_feature(engagement_id)
        if feature is None:
            raise ValueError(
                "Class coverage sweep requires the synthetic class fixture feature; "
                "run Recon first."
            )
        investigation = self._investigation(
            engagement_id, str(feature["feature_id"])
        )
        if investigation is None:
            raise ValueError("Class coverage sweep requires a Feature Investigation")
        investigation_id = str(investigation["investigation_id"])
        selected = (
            sorted(class_keys) if class_keys is not None else sorted(CLASS_FIXTURES)
        )
        # Load attempts and hypotheses once instead of rescanning per class.
        attempted_hypotheses = {
            str(item["hypothesis_id"])
            for item in self.store.list_test_attempts(engagement_id)
        }
        hypotheses_by_claim = {
            str(item["claim"]): dict(item)
            for item in self.store.list_hypotheses(engagement_id)
        }
        results: list[dict[str, object]] = []
        for class_key in selected:
            fixture = CLASS_FIXTURES.get(class_key)
            if fixture is None:
                results.append(
                    {"class_key": class_key, "status": "UNKNOWN_CLASS_FIXTURE"}
                )
                continue
            readiness = self.class_readiness.status(fixture.subclass_id)
            if not readiness["runtime_supported"]:
                results.append(
                    {
                        "class_key": class_key,
                        "subclass_id": fixture.subclass_id,
                        "status": "RUNTIME_NOT_SUPPORTED",
                        "reason": readiness["reason"],
                    }
                )
                continue
            claim = (
                f"GET {fixture.path} must enforce the approved control for the "
                f"synthetic {class_key} fixture."
            )
            candidate = hypotheses_by_claim.get(claim)
            existing = (
                candidate
                if candidate is not None
                and self._scoped_to_fixture(candidate, class_key, fixture)
                else None
            )
            scope = synthetic_class_claim_scope(
                feature_name=str(feature["name"]), class_key=class_key
            )
            hypothesis = (
                existing
                if existing is not None
                else self.store.create_hypothesis(
                    engagement_id,
                    investigation_id=investigation_id,
                    title=f"Synthetic class boundary: {class_key}",
                    claim=claim,
                    mode="EVIDENCE",
                    confidence="MEDIUM",
                    evidence_ids=[str(feature["evidence_id"])],
                    rationale=(
                        "Class coverage sweep claim derived from the safe local "
                        "synthetic class fixture."
                    ),
                    claim_scope=scope,
                )
            )
            hypothesis_id = str(hypothesis["hypothesis_id"])
            if hypothesis_id in attempted_hypotheses:
                vector = self.store_coverage().get_vector(fixture.subclass_id)
                results.append(
                    {
                        "class_key": class_key,
                        "subclass_id": fixture.subclass_id,
                        "hypothesis_id": hypothesis_id,
                        "status": "ALREADY_ATTEMPTED",
                        "conclusion": str(hypothesis["conclusion"]),
                        "engagement_conclusion_recorded": str(
                            hypothesis["conclusion"]
                        )
                        in {"CONFIRMED", "DISPROVEN"},
                        "positive_verification_supported": (
                            vector["vector"]["positive_verification_supported"]
                            if vector
                            else "MISSING_VECTOR"
                        ),
                    }
                )
                continue
            plans = [
                item
                for item in self.store.list_test_plans(engagement_id)
                if str(item["hypothesis_id"]) == hypothesis_id
            ]
            if not plans:
                self.orchestrator.hypothesis_engine.create_test_plan(
                    engagement_id, hypothesis_id
                )
            if execute_read_only_plan is None:
                out = self.orchestrator._execute_campaign_plan(
                    engagement_id, hypothesis_id, draft_report=False
                )
            else:
                out = execute_read_only_plan(engagement_id, hypothesis_id)
            vector = self.store_coverage().get_vector(fixture.subclass_id)
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            conclusion = str(hypothesis["conclusion"]) if hypothesis else ""
            results.append(
                {
                    "class_key": class_key,
                    "subclass_id": fixture.subclass_id,
                    "hypothesis_id": hypothesis_id,
                    "status": str(out.get("status")),
                    "conclusion": conclusion,
                    # The sweep's own run evidence. The static coverage vector is a
                    # capability claim derived from test evidence, not proof that
                    # this Engagement executed anything, so it is reported
                    # separately and never counted as this run's completion.
                    "engagement_conclusion_recorded": conclusion
                    in {"CONFIRMED", "DISPROVEN"},
                    "positive_verification_supported": (
                        vector["vector"]["positive_verification_supported"]
                        if vector
                        else "MISSING_VECTOR"
                    ),
                }
            )
        completed = [
            item for item in results if item.get("engagement_conclusion_recorded")
        ]
        return {
            "engagement_id": engagement_id,
            "classes_requested": len(selected),
            "classes_completed": len(completed),
            "classes_not_completed": len(results) - len(completed),
            "results": results,
        }

    def store_coverage(self):
        coverage = getattr(self.orchestrator, "coverage", None)
        if coverage is not None:
            return coverage
        from research_core.coverage import CoverageRegistry

        registry = CoverageRegistry(self.store)
        registry.seed_from_taxonomy()
        return registry


def build_class_coverage_sweep(store: Store, orchestrator: object) -> ClassCoverageSweep:
    return ClassCoverageSweep(store, orchestrator=orchestrator)