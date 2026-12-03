"""Phase 8 Playbook source, approval, and Test Plan integration tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.playbooks import PlaybookRegistry, content_hash
from research_core.store import Store


class Phase8PlaybookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase8-playbook",
            [ScopeRule.from_origin("https://app.example.test", source_reference="phase8")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.registry = PlaybookRegistry(self.store)
        self.registry.seed_sources()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _content(self, **overrides):
        content = {
            "title": "Phase 8 synthetic SQL injection methodology",
            "description": "Local synthetic methodology fixture for SQL injection.",
            "vulnerability_class_ids": ["INJ-04"],
            "attack_surface_ids": ["SURF-API-REST"],
            "root_cause_ids": ["RC-INPUT-HANDLING"],
            "impact_ids": ["IMPACT-DATA-DISCLOSURE"],
            "applicability": {"technologies": ["rest"], "feature_kinds": ["search"]},
            "preconditions": ["authorized mock search endpoint", "baseline marker"],
            "security_objective": "Determine whether a synthetic query marker changes query semantics.",
            "research_questions": ["Does the fixture alter query semantics?"],
            "hypothesis_patterns": ["The synthetic search fixture must reject marker input."],
            "indicators": ["query parameter", "synthetic marker"],
            "methodology": [
                "Record the baseline search response.",
                "Submit the approved synthetic marker.",
                "Compare query semantics and response evidence.",
            ],
            "expected_observations": ["Baseline response", "Marker accepted or blocked"],
            "evidence_requirements": ["baseline exchange", "marker exchange", "claim scope"],
            "positive_conditions": {"marker": "query semantics changed"},
            "negative_conditions": {"marker": "query semantics unchanged"},
            "invalid_conditions": ["invalid synthetic marker"],
            "false_positive_checks": ["deterministic fixture"],
            "required_capabilities": ["read_only_execution"],
            "safety": {"risk": "LOW", "approval_required": False, "mock_only": True},
            "stop_conditions": ["policy deny"],
            "dependencies": [],
            "conflicts": [],
            "sources": [{"source_id": "SRC-OWASP-WSTG", "reference": "SRC-OWASP-WSTG"}],
            "provenance": {"author": "phase8-test", "status": "LOCAL_SYNTHETIC_FIXTURE"},
        }
        content.update(overrides)
        return content

    def _approve(self, playbook_id: str) -> None:
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            self.registry.transition(
                playbook_id,
                1,
                to_status=status,
                actor=f"phase8-{role.lower()}",
                role=role,
                rationale=f"Phase 8 {status.lower()} review.",
            )

    def test_source_snapshot_and_quality_report(self) -> None:
        snapshot = self.registry.add_source_snapshot(
            source_id="SRC-OWASP-WSTG",
            version="local-fixture-v1",
            section="synthetic-section",
            content="Local synthetic source snapshot; not retrieved from the external source.",
            review_state="REVIEWED",
            provenance="phase8-local-fixture",
        )
        self.assertEqual(len(snapshot["content_sha256"]), 64)
        report = self.registry.source_quality_report()
        self.assertGreaterEqual(report["snapshots"], 1)
        self.assertEqual(report["reviewed_snapshots"], 1)
        self.assertFalse(report["external_access"])

    def test_approved_playbook_translates_to_test_plan_steps(self) -> None:
        snapshot = self.registry.add_source_snapshot(
            source_id="SRC-OWASP-WSTG",
            version="local-fixture-v1",
            section="synthetic-section",
            content="Local synthetic source snapshot; not retrieved from the external source.",
            review_state="REVIEWED",
            provenance="phase8-local-fixture",
        )
        content = self._content()
        content["sources"][0]["content_sha256"] = snapshot["content_sha256"]
        content["sources"][0]["snapshot_id"] = snapshot["snapshot_id"]
        playbook = self.registry.create(
            "PB-PHASE8-INJ-04",
            content,
            actor="phase8-author",
        )
        self.assertEqual(playbook["status"], "DRAFT")
        self.assertFalse(
            any(
                item["playbook_id"] == "PB-PHASE8-INJ-04"
                for item in self.registry.select(
                    self.engagement.engagement_id,
                    classification_ids=["INJ-04"],
                )["selected"]
            )
        )
        self._approve("PB-PHASE8-INJ-04")
        selection = self.registry.select(
            self.engagement.engagement_id,
            classification_ids=["INJ-04", "SURF-API-REST"],
            technologies=["rest"],
            capabilities=["read_only_execution"],
        )
        self.assertTrue(selection["selected"])
        selected = selection["selected"][0]
        self.assertEqual(selected["playbook_id"], "PB-PHASE8-INJ-04")
        self.assertFalse(selected["execution_authorized"])

        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=self.store.list_features(self.engagement.engagement_id)[0][
                "feature_id"
            ],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        from research_core.claim_integrity import synthetic_class_claim_scope

        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Phase 8 Playbook SQL claim",
            claim="The synthetic SQL fixture must reject the marker.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="Phase 8 Playbook integration fixture.",
            claim_scope=synthetic_class_claim_scope(
                feature_name="Synthetic class fixtures", class_key="sql_injection"
            ),
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id,
            str(hypothesis["hypothesis_id"]),
            playbook_guidance=[selected],
        )
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertIn("playbook_plan", coverage)
        self.assertGreaterEqual(len(coverage["playbook_plan"]["steps"]), 3)
        self.assertTrue(
            any(
                "Playbook step" in variation
                for variation in json.loads(str(plan["variations_json"]))
            )
        )
        self.assertEqual(
            coverage["playbook_plan"]["steps"][0]["authorization"],
            "POLICY_AND_EXECUTION_ENGINE_REQUIRED",
        )
        self.assertFalse(coverage["playbook_plan"]["execution_authorized"])

    def test_specialist_roster_lifecycle_and_no_execution_authority(self) -> None:
        service = self.system["specialists"]
        definitions = service.definitions()
        self.assertEqual(len(definitions), 10)
        self.assertTrue(all(not item["execution_authority"] for item in definitions))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        assignments = service.assign_for_feature(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            function_classes=["REST_API", "GRAPHQL"],
            objective="Phase 8 specialist assignment.",
        )
        self.assertTrue(assignments)
        ids = {item["specialist_id"] for item in assignments}
        self.assertIn("AUTHZ_IDOR", ids)
        self.assertIn("API_SECURITY", ids)
        products = service.run_feature_assignments(
            self.engagement.engagement_id, str(feature["feature_id"])
        )
        self.assertTrue(products)
        follow_up_product = next(
            product
            for product in products
            if json.loads(str(product["payload_json"])).get(
                "hypothesis_proposals"
            )
        )
        paused_assignment = next(
            assignment
            for assignment in assignments
            if str(assignment["assignment_id"])
            != str(follow_up_product["assignment_id"])
        )
        paused = service.set_state(
            str(paused_assignment["assignment_id"]), state="PAUSED"
        )
        self.assertEqual(paused["state"], "PAUSED")
        with self.assertRaises(Exception):
            service.produce_for_assignment(
                str(paused_assignment["assignment_id"])
            )
        consumed = service.review_and_consume(
            self.engagement.engagement_id,
            [str(follow_up_product["product_id"])],
        )
        with self.assertRaises(Exception):
            service.review_and_consume(
                self.engagement.engagement_id,
                [str(product["product_id"]) for product in products],
            )
        service.assert_no_execution_authority()
        summary = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        self.assertTrue(summary["specialists"]["assignments"])

    def test_playbook_source_validation_and_duplicate_detection(self) -> None:
        bad = self._content(
            sources=[{"source_id": "SRC-NOT-REGISTERED", "reference": "missing"}]
        )
        with self.assertRaises(ValueError):
            self.registry.create("PB-PHASE8-BAD", bad, actor="phase8-author")
        content = self._content()
        self.registry.create("PB-PHASE8-DUP-A", content, actor="phase8-author")
        with self.assertRaises(ValueError):
            self.registry.create("PB-PHASE8-DUP-B", content, actor="phase8-author")


    def test_playbook_provenance_rejects_untrusted_context(self) -> None:
        from research_core.provenance import (
            PlaybookContext,
            PlaybookProvenanceService,
            ProvenanceRejected,
        )

        service = PlaybookProvenanceService(self.store)
        context = PlaybookContext(
            playbook_id="PB-PHASE8-INJ-04",
            version=1,
            content_hash="0" * 64,
            plan_step_order=1,
            instruction="step",
            source_reference="SRC-OWASP-WSTG",
        )
        with self.assertRaises(ProvenanceRejected):
            service.record(
                context,
                engagement_id=self.engagement.engagement_id,
                test_plan_id="missing-plan",
                test_attempt_id="missing-attempt",
                operation_id="missing-operation",
                evidence_id="missing-evidence",
                claim_requirement="claim",
                verification_requirement="verification",
            )


if __name__ == "__main__":
    unittest.main()
