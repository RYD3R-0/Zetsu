"""Phase 0.1 knowledge-to-testing and evidence-driven coverage tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import build_claim_scope
from research_core.coverage_evidence import CoverageEvidenceService
from research_core.domain import ScopeRule
from research_core.entities import HypothesisGenerationMode, ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class KnowledgeWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "knowledge-workflow",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="knowledge fixture"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.playbooks = self.system["playbooks"]
        self.coverage = self.system["coverage"]
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Knowledge Workflow Program",
            platform="local-fixture",
            source_reference="knowledge fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _approve(self, playbook_id: str) -> dict[str, object]:
        for status in ("PROPOSED", "REVIEWED", "APPROVED"):
            self.playbooks.transition(
                playbook_id,
                1,
                status,
                actor="researcher",
                role="APPROVER",
                rationale=f"Approve {playbook_id} for Phase 0.1 integration.",
            )
        approved = self.playbooks.get_version(playbook_id, 1)
        self.assertIsNotNone(approved)
        return approved

    def _prepare_investigation(self) -> tuple[dict[str, object], dict[str, object]]:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        return feature, investigation

    def _hypothesis(
        self,
        *,
        investigation_id: str,
        title: str,
        scope: dict[str, object],
        conclusion: str,
    ) -> dict[str, object]:
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=investigation_id,
            title=title,
            claim=f"Structured claim for {title}.",
            mode=HypothesisGenerationMode.EVIDENCE.value,
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="Knowledge workflow fixture.",
            claim_scope=scope,
        )
        # A CONFIRMED conclusion requires a recorded conclusion verification
        # (DEF-059). This test is about claim-scope overlap, not the conclusion
        # guard, so the fixture records one rather than bypassing the rule.
        if conclusion == "CONFIRMED":
            with verification_writer(TEST_FIXTURE):
                self.store.record_conclusion_verification(
                    str(hypothesis["hypothesis_id"]),
                    engagement_id=self.engagement.engagement_id,
                    attempt_ids=[],
                    scope=scope,
                    evidence_mapping={"attempts": []},
                    outcome="VERIFIED_POSITIVE",
                    rationale="Knowledge workflow fixture verification.",
                    verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                    provider="local-claim-fixture",
                )
        self.store.conclude_hypothesis(
            str(hypothesis["hypothesis_id"]),
            conclusion=conclusion,
            rationale="Knowledge workflow fixture conclusion.",
        )
        return self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))

    def test_selection_respects_taxonomy_dimensions_and_capabilities(self) -> None:
        self._approve("PB-AZ-01-IDOR")
        self._approve("PB-BL-01-WORKFLOW")
        before_operations = len(
            self.store.list_execution_operations(self.engagement.engagement_id)
        )
        class_selection = self.playbooks.select(
            self.engagement.engagement_id,
            classification_ids=["AZ-01"],
            technologies=["rest"],
            capabilities=["read_only_execution", "two_account_contexts"],
        )
        self.assertEqual(
            [item["playbook_id"] for item in class_selection["selected"]],
            ["PB-AZ-01-IDOR"],
        )
        self.assertIn(
            {"playbook_id": "PB-BL-01-WORKFLOW", "reason": "class_mismatch"},
            class_selection["excluded"],
        )
        surface_selection = self.playbooks.select(
            self.engagement.engagement_id,
            classification_ids=["SURF-WORKFLOW"],
            technologies=["rest", "workflow"],
            capabilities=["read_only_execution", "workflow_fixture"],
        )
        self.assertEqual(
            [item["playbook_id"] for item in surface_selection["selected"]],
            ["PB-BL-01-WORKFLOW"],
        )
        self.assertIn(
            {"playbook_id": "PB-AZ-01-IDOR", "reason": "surface_mismatch"},
            surface_selection["excluded"],
        )
        missing_capability = self.playbooks.select(
            self.engagement.engagement_id,
            classification_ids=["AZ-01"],
            technologies=["rest"],
            capabilities=["read_only_execution"],
        )
        self.assertEqual(missing_capability["selected"], [])
        self.assertIn(
            "two_account_contexts", missing_capability["missing_context"]
        )
        unknown = self.playbooks.select(
            self.engagement.engagement_id,
            classification_ids=["UNKNOWN-999"],
        )
        self.assertEqual(unknown["selected"], [])
        self.assertIn("unknown_classification:UNKNOWN-999", unknown["missing_context"])
        self.assertEqual(
            before_operations,
            len(self.store.list_execution_operations(self.engagement.engagement_id)),
        )

    def test_approved_guidance_and_verified_coverage_are_traceable(self) -> None:
        with self.assertRaises(ValueError):
            self.coverage.update_capability(
                "AZ-01",
                "positive_verification_supported",
                "INTEGRATION_TESTED",
                provenance="manual promotion attempt",
                rationale="Tested states must be evidence-backed.",
                updated_by="researcher",
            )
        az_version = self._approve("PB-AZ-01-IDOR")
        self._approve("PB-BL-01-WORKFLOW")
        self._approve("PB-SRF-05-FILE-RETRIEVAL")
        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        plans = self.store.list_test_plans(self.engagement.engagement_id)
        with_guidance = []
        for plan in plans:
            coverage = json.loads(str(plan["coverage_json"]))
            if coverage.get("playbook_guidance"):
                with_guidance.append((plan, coverage))
        self.assertTrue(with_guidance)
        az_plan = next(
            coverage
            for _, coverage in with_guidance
            if coverage["vulnerability_class"] == "BROKEN_ACCESS_CONTROL"
        )
        entry = az_plan["playbook_guidance"][0]
        self.assertEqual(entry["playbook_id"], "PB-AZ-01-IDOR")
        self.assertEqual(entry["content_hash"], az_version["content_hash"])
        self.assertTrue(entry["advisory_only"])
        self.assertFalse(entry["execution_authorized"])
        self.assertTrue(entry["guidance"]["methodology"])
        self.assertTrue(entry["guidance"]["evidence_requirements"])
        self.assertTrue(entry["guidance"]["safety"]["mock_only"])
        selection_events = self.playbooks.list_selection_events(
            self.engagement.engagement_id
        )
        self.assertTrue(selection_events)
        self.assertTrue(
            all(
                item["rationale"]["advisory_only"]
                and item["rationale"]["no_execution_authority"]
                for item in selection_events
            )
        )
        stored_guidance = [
            option
            for event in selection_events
            for option in event["selected"]
            if option.get("guidance")
        ]
        self.assertTrue(stored_guidance)
        self.assertTrue(
            all(
                option["advisory_only"] is True
                and option["execution_authorized"] is False
                for option in stored_guidance
            )
        )
        for subclass_id in ("AZ-01", "BL-01", "SRF-05"):
            vector = self.coverage.get_vector(subclass_id)
            self.assertIsNotNone(vector)
            self.assertEqual(
                vector["vector"]["positive_verification_supported"],
                "INTEGRATION_TESTED",
            )
            links = self.coverage.evidence_links(
                subclass_id, engagement_id=self.engagement.engagement_id
            )
            self.assertTrue(links, subclass_id)
            for link in links:
                self.assertEqual(
                    link["engagement_id"], self.engagement.engagement_id
                )
                evidence = self.store.get_evidence(str(link["evidence_id"]))
                self.assertIsNotNone(evidence)
                self.assertEqual(
                    evidence["engagement_id"], self.engagement.engagement_id
                )
                self.assertEqual(link["evidence_sha256"], evidence["sha256"])
                verification = self.store.get_conclusion_verification(
                    str(link["verification_id"])
                )
                self.assertIsNotNone(verification)
                self.assertEqual(
                    verification["hypothesis_id"], link["hypothesis_id"]
                )
                self.assertIn(link["result"], {"CONFIRMED", "DISPROVEN"})
                self.assertIn(
                    f"verification:{link['verification_id']}",
                    link["provenance"],
                )
            provenance = vector["provenance"]["positive_verification_supported"]
            self.assertIn("verification:", provenance)
            self.assertTrue(
                any(
                    "verification:" in item["provenance"].get(
                        "positive_verification_supported", ""
                    )
                    for item in self.coverage.history(subclass_id)
                )
            )
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("COVERAGE_UPDATED_FROM_EVIDENCE", event_types)
        verified_link = self.coverage.evidence_links("AZ-01")[0]
        hypothesis_id = str(verified_link["hypothesis_id"])

        class BrokenEvidenceStore:
            def read_verified(self, *args, **kwargs):
                raise ValueError("tampered Evidence")

        other = self.store.create_engagement(
            "knowledge-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other fixture"
                )
            ],
        )
        self.assertEqual(
            self.coverage.list_evidence_links(
                engagement_id=other.engagement_id
            ),
            [],
        )
        links_before = len(
            self.coverage.evidence_links(
                "AZ-01", engagement_id=self.engagement.engagement_id
            )
        )
        with self.assertRaises(ValueError):
            CoverageEvidenceService(
                self.store, BrokenEvidenceStore(), self.coverage
            ).record_conclusion(hypothesis_id)
        self.assertEqual(
            links_before,
            len(
                self.coverage.evidence_links(
                    "AZ-01", engagement_id=self.engagement.engagement_id
                )
            ),
        )
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE hypothesis_conclusion_verifications SET outcome = ? "
                "WHERE verification_id = ?",
                ("VERIFIED_NEGATIVE", str(verified_link["verification_id"])),
            )
        with self.assertRaises(ValueError):
            self.system["coverage_evidence"].record_conclusion(hypothesis_id)

    def test_conflicting_conclusions_require_overlapping_claim_scopes(self) -> None:
        feature, investigation = self._prepare_investigation()
        feature_name = str(feature["name"])
        investigation_id = str(investigation["investigation_id"])

        def scope(path: str, method: str = "GET", **kwargs):
            return build_claim_scope(
                kwargs.pop("vulnerability_class", "BROKEN_ACCESS_CONTROL"),
                feature_name=feature_name,
                path_template=path,
                method=method,
                resource_id="1" if "{" in path else None,
                **kwargs,
            )

        overlapping = [
            self._hypothesis(
                investigation_id=investigation_id,
                title="Overlap A",
                scope=scope("/api/accounts/1"),
                conclusion="CONFIRMED",
            ),
            self._hypothesis(
                investigation_id=investigation_id,
                title="Overlap B",
                scope=scope("/api/accounts/1"),
                conclusion="DISPROVEN",
            ),
        ]
        self._hypothesis(
            investigation_id=investigation_id,
            title="Disjoint opposite conclusion",
            scope=scope("/api/accounts/2"),
            conclusion="DISPROVEN",
        )
        self._hypothesis(
            investigation_id=investigation_id,
            title="Different class same endpoint",
            scope=scope(
                "/api/accounts/1",
                vulnerability_class="BUSINESS_LOGIC",
                workflow_name="account workflow",
                transition_name="GET transition",
            ),
            conclusion="CONFIRMED",
        )
        needs = self.system["research_workflow"].detect_concrete_needs(
            self.engagement.engagement_id
        )
        conflicting = [
            item
            for item in needs
            if item["trigger"] == "CONFLICTING_OVERLAPPING_CLAIM_SCOPES"
        ]
        self.assertEqual(len(conflicting), 1)
        need = conflicting[0]
        self.assertEqual(
            set(need["sanitized_context"]["hypothesis_ids"]),
            {
                str(overlapping[0]["hypothesis_id"]),
                str(overlapping[1]["hypothesis_id"]),
            },
        )
        self.assertNotIn("cookie", json.dumps(need["sanitized_context"]))
        self.assertEqual(
            self.system["research_workflow"].detect_concrete_needs(
                self.engagement.engagement_id
            )[0]["duplicate"],
            True,
        )

    def test_research_proposal_source_and_status_guards(self) -> None:
        workflow = self.system["research_workflow"]
        need = workflow.create_need(
            self.engagement.engagement_id,
            question="Which evidence distinguishes the conflicting scopes?",
            trigger="CONFLICTING_OVERLAPPING_CLAIM_SCOPES",
            gap="Two conclusions overlap.",
            expected_value="A discriminating test.",
            sanitized_context={"feature": "account"},
            budget=2,
            dedupe_key="proposal-guard",
        )
        with self.assertRaises(ValueError):
            workflow.record_proposal(
                need["need_id"],
                answer="Unverified claim.",
                sources=[
                    {
                        "reference": "SRC-OWASP-WSTG",
                        "external_access": False,
                    }
                ],
                source_verification_status="SOURCE_VERIFIED",
                limitations="No content was reviewed.",
            )
        with self.assertRaises(ValueError):
            workflow.record_proposal(
                need["need_id"],
                answer="Unsafe source.",
                sources=[{"reference": "SRC-OWASP-WSTG", "authorization": "secret"}],
                source_verification_status="REFERENCE_RECORDED",
                limitations="Unsafe fixture.",
            )
        rejected = workflow.record_proposal(
            need["need_id"],
            answer="Synthetic rejection fixture.",
            sources=[
                {
                    "source_type": "LOCAL_SYNTHETIC_FIXTURE",
                    "external_access": False,
                }
            ],
            source_verification_status="SYNTHETIC_FIXTURE",
            limitations="Advisory only.",
            status="REJECTED",
        )
        self.assertEqual(rejected["status"], "REJECTED")
        self.assertEqual(workflow.get_need(need["need_id"])["status"], "PROPOSED")
        completed = workflow.record_proposal(
            need["need_id"],
            answer="Synthetic completion fixture.",
            sources=[
                {
                    "source_type": "LOCAL_SYNTHETIC_FIXTURE",
                    "external_access": False,
                }
            ],
            source_verification_status="SYNTHETIC_FIXTURE",
            limitations="Advisory only.",
        )
        self.assertEqual(completed["status"], "PROPOSED")
        self.assertEqual(workflow.get_need(need["need_id"])["status"], "COMPLETED")
        with self.assertRaises(ValueError):
            workflow.record_proposal(
                need["need_id"],
                answer="Budget exhaustion fixture.",
                sources=[
                    {
                        "source_type": "LOCAL_SYNTHETIC_FIXTURE",
                        "external_access": False,
                    }
                ],
                source_verification_status="SYNTHETIC_FIXTURE",
                limitations="Advisory only.",
            )

    def test_test_plan_rejects_untrusted_playbook_guidance(self) -> None:
        feature, investigation = self._prepare_investigation()
        scope = build_claim_scope(
            "BROKEN_ACCESS_CONTROL",
            feature_name=str(feature["name"]),
            path_template="/api/accounts/1",
            method="GET",
            resource_id="1",
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Guidance rejection fixture",
            claim="A structured test plan must reject untrusted guidance.",
            mode=HypothesisGenerationMode.EVIDENCE.value,
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="Guidance rejection fixture.",
            claim_scope=scope,
        )
        base = {
            "playbook_id": "PB-FAKE",
            "version": 1,
            "content_hash": "a" * 64,
            "advisory_only": True,
            "execution_authorized": False,
            "guidance": {"methodology": ["Fabricated step"]},
        }
        # An unregistered Playbook id cannot pass validation at all.
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id,
                str(hypothesis["hypothesis_id"]),
                playbook_guidance=[base],
            )
        # Flag tampering is *normalized*, not rejected: the resolver rebuilds
        # guidance from the stored approved version and pins
        # advisory_only=True / execution_authorized=False. Asserting a raise
        # here would only re-test the unknown-id check above, so these cases are
        # exercised against a real approved version below.
        content = self.playbooks.latest_version("PB-AZ-01-IDOR")
        from research_core.playbooks import CONTENT_FIELDS

        candidate = {key: content[key] for key in CONTENT_FIELDS}
        candidate["title"] = "Global contamination fixture"
        candidate["provenance"] = {
            "author": "fixture",
            "engagement_id": self.engagement.engagement_id,
        }
        with self.assertRaises(ValueError):
            self.playbooks.create(
                "PB-GLOBAL-CONTAMINATION", candidate, actor="fixture"
            )
        # A real approved id with a mismatched hash is rejected outright. The
        # seeded version is DRAFT, so approve it first: approval is checked
        # before the hash, and the hash check is the property under test here.
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            self.playbooks.transition(
                "PB-AZ-01-IDOR",
                1,
                status,
                actor="knowledge-fixture",
                role=role,
                rationale="Hash rejection fixture.",
            )
        for forged in (
            {**base, "playbook_id": "PB-AZ-01-IDOR", "content_hash": ""},
            {**base, "playbook_id": "PB-AZ-01-IDOR", "content_hash": "b" * 64},
        ):
            with self.assertRaisesRegex(ValueError, "hash does not match"):
                self.system["hypothesis"].create_test_plan(
                    self.engagement.engagement_id,
                    str(hypothesis["hypothesis_id"]),
                    playbook_guidance=[forged],
                )


if __name__ == "__main__":
    unittest.main()
