"""Phase 0 taxonomy, coverage, Playbook, and research workflow tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.coverage import CAPABILITIES, CoverageRegistry
from research_core.domain import ExecutionStatus, OperationClass, ScopeRule
from research_core.factory import build_mock_system
from research_core.playbooks import CONTENT_FIELDS, PlaybookRegistry
from research_core.store import Store
from research_core.taxonomy import TaxonomyRegistry


class Phase0Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase0",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase0 fixture"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.taxonomy: TaxonomyRegistry = self.system["taxonomy"]
        self.coverage: CoverageRegistry = self.system["coverage"]
        self.playbooks: PlaybookRegistry = self.system["playbooks"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_taxonomy_is_multidimensional_and_api_is_a_surface(self) -> None:
        api = self.taxonomy.resolve_entry("API-01")
        self.assertIsNotNone(api)
        self.assertEqual(api["entry_id"], "SURF-API-REST")
        self.assertEqual(api["dimension"], "ATTACK_SURFACE")
        self.assertEqual(api["resolved_from"], "API-01")
        classes = self.taxonomy.list_entries(dimension="VULNERABILITY_CLASS")
        self.assertFalse(any(item["entry_id"].startswith("API-") for item in classes))
        self.assertFalse(any(item["family_id"] == "API" for item in classes))
        graphql = self.taxonomy.resolve_entry("API-02")
        self.assertEqual(graphql["entry_id"], "SURF-API-GRAPHQL")
        self.assertEqual(graphql["dimension"], "ATTACK_SURFACE")
        self.assertIsNotNone(self.taxonomy.get_entry("AZ-01"))
        self.assertIsNotNone(self.taxonomy.get_entry("RC-AUTHZ-OBJECT"))
        self.assertIsNotNone(self.taxonomy.get_entry("IMPACT-DATA-DISCLOSURE"))
        relations = self.taxonomy.relations("AZ-01")
        self.assertTrue(
            any(
                item["relation_type"] == "CLASS_SURFACE"
                and item["target_id"] == "SURF-API-REST"
                for item in relations
            )
        )

    def test_classification_supports_multiple_dimensions_and_unknown_ids_fail(self) -> None:
        result = self.taxonomy.classify_entity(
            self.engagement.engagement_id,
            entity_type="feature",
            entity_id="fixture-graphql",
            entry_ids=[
                "SURF-API-GRAPHQL",
                "AZ-01",
                "INJ-04",
                "RC-AUTHZ-OBJECT",
                "IMPACT-DATA-DISCLOSURE",
            ],
            provenance="phase0 test classification",
        )
        self.assertEqual(len(result), 5)
        self.assertEqual(
            {item["dimension"] for item in result},
            {"ATTACK_SURFACE", "VULNERABILITY_CLASS", "ROOT_CAUSE", "IMPACT"},
        )
        duplicate = self.taxonomy.classify_entity(
            self.engagement.engagement_id,
            entity_type="feature",
            entity_id="fixture-graphql",
            entry_ids=["AZ-01"],
            provenance="duplicate fixture",
        )
        self.assertTrue(duplicate[0]["duplicate"])
        with self.assertRaises(ValueError):
            self.taxonomy.classify_entity(
                self.engagement.engagement_id,
                entity_type="feature",
                entity_id="invalid",
                entry_ids=["UNKNOWN-999"],
                provenance="invalid fixture",
            )
        file_surface = self.taxonomy.get_entry("SURF-FILE-UPLOAD")
        file_class = self.taxonomy.get_entry("SRF-04")
        self.assertEqual(file_surface["dimension"], "ATTACK_SURFACE")
        self.assertEqual(file_class["dimension"], "VULNERABILITY_CLASS")
        self.assertIsNone(self.taxonomy.get_entry("FILE_HANDLING"))

    def test_coverage_is_subclass_level_and_transitions_are_audited(self) -> None:
        vector = self.coverage.get_vector("AZ-01")
        self.assertIsNotNone(vector)
        self.assertEqual(vector["vector"]["taxonomy_defined"], "DEFINED")
        self.assertEqual(
            vector["vector"]["orchestrator_integrated"], "INTEGRATION_TESTED"
        )
        self.assertEqual(
            vector["vector"]["live_runtime_status"], "BLOCKED_BY_ENVIRONMENT"
        )
        family = self.coverage.family_summary("AZ")
        self.assertEqual(family["subclass_count"], 7)
        self.assertIn("AZ-01", [item["subclass_id"] for item in family["children"]])
        integrated = {
            item["subclass_id"]
            for item in family["children"]
            if item["vector"].get("orchestrator_integrated") == "INTEGRATION_TESTED"
        }
        # The governed live classes integrated so far; the rest are not.
        # AZ-06 shares the object-authorization runtime and was proven through
        # the Orchestrator/black-box qualification path.
        self.assertEqual(
            integrated, {"AZ-01", "AZ-03", "AZ-05", "AZ-06", "AZ-07"}
        )
        updated = self.coverage.update_capability(
            "AZ-01",
            "composite_chain_supported",
            "IMPLEMENTED_UNTESTED",
            provenance="phase0 coverage test",
            rationale="Chain support is being designed.",
            updated_by="researcher",
        )
        self.assertEqual(
            updated["vector"]["composite_chain_supported"],
            "IMPLEMENTED_UNTESTED",
        )
        with self.assertRaises(ValueError):
            self.coverage.update_capability(
                "AZ-01",
                "composite_chain_supported",
                "NOT_IMPLEMENTED",
                provenance="invalid downgrade",
                rationale="Invalid transition.",
                updated_by="researcher",
            )
        related = self.coverage.query_by_related_entry("SURF-API-REST")
        self.assertTrue(any(item["subclass_id"] == "AZ-01" for item in related))
        history = self.coverage.history("AZ-01")
        self.assertGreaterEqual(len(history), 2)
        self.assertEqual(history[-1]["version"], updated["version"])
        with self.assertRaises(ValueError):
            self.coverage.update_capability(
                "AZ-01",
                "unknown_capability",
                "DEFINED",
                provenance="invalid",
                rationale="invalid",
                updated_by="researcher",
            )

    def test_missing_coverage_children_remain_visible(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                "DELETE FROM coverage_vectors WHERE subclass_id = ?", ("AZ-02",)
            )
        family = self.coverage.family_summary("AZ")
        self.assertIn("AZ-02", family["missing_subclasses"])
        self.assertFalse(
            next(
                item for item in family["children"] if item["subclass_id"] == "AZ-02"
            )["present"]
        )
        self.coverage.seed_from_taxonomy()
        self.assertIsNotNone(self.coverage.get_vector("AZ-02"))

    def _content(self, playbook_id: str) -> dict:
        source = self.playbooks.latest_version(playbook_id)
        self.assertIsNotNone(source)
        return {key: source[key] for key in CONTENT_FIELDS}

    def test_control_center_exposes_phase0_human_workflows(self) -> None:
        from research_core.web_ui import WebControlCenter

        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        page = WebControlCenter(self.system, self.store)._render(
            summary, "phase0-session", "csrf-token"
        )
        self.assertIn("Taxonomy and coverage", page)
        self.assertIn("Playbooks", page)
        self.assertIn("Research needs", page)
        self.assertIn("Playbook selections", page)
        self.assertIn("Review actions", page)
        self.assertIn("DRAFT", page)

    def test_research_need_detection_requires_concrete_state(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        # A Test Plan requires a precise claim scope. The generic baseline
        # candidates deliberately carry a compound feature-wide scope that must
        # be decomposed first, so select an endpoint-specific candidate here:
        # this test exercises research-need detection, not decomposition.
        from research_core.claim_integrity import validate_claim_scope

        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        for _ in range(2):
            attempt = self.store.create_test_attempt(
                self.engagement.engagement_id,
                test_plan_id=str(plan["test_plan_id"]),
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                account_context="account-a",
            )
            self.system["hypothesis"].record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INCONCLUSIVE",
                rationale="Concrete ResearchNeed fixture.",
            )
        workflow = self.system["research_workflow"]
        needs = workflow.detect_concrete_needs(self.engagement.engagement_id)
        self.assertEqual(len(needs), 1)
        self.assertEqual(needs[0]["trigger"], "REPEATED_INCONCLUSIVE_ATTEMPTS")
        self.assertEqual(needs[0]["status"], "PROPOSED")
        self.assertEqual(
            workflow.detect_concrete_needs(self.engagement.engagement_id)[0][
                "duplicate"
            ],
            True,
        )
        self.assertEqual(
            self.store.list_methodology_research_findings(
                self.engagement.engagement_id
            ),
            [],
        )

    def test_playbook_version_comparison(self) -> None:
        content = self._content("PB-AZ-01-IDOR")
        content["title"] = "Phase 0 version comparison candidate"
        self.playbooks.create(
            "PB-PHASE0-VERSIONS", content, actor="phase0-test", status="DRAFT"
        )
        changed = dict(content)
        changed["description"] = changed["description"] + " Updated."
        second = self.playbooks.add_version(
            "PB-PHASE0-VERSIONS", changed, actor="phase0-test", status="DRAFT"
        )
        comparison = self.playbooks.compare_versions(
            "PB-PHASE0-VERSIONS", 1, 2
        )
        self.assertEqual(second["version"], 2)
        self.assertIn("description", comparison["changed_fields"])
        self.assertIn("description", comparison["changes"])

    def test_playbook_sources_and_initial_candidates_are_untrusted(self) -> None:
        sources = self.playbooks.list_sources()
        self.assertTrue(sources)
        for source in sources:
            self.assertEqual(source["verification_status"], "REFERENCE_RECORDED")
            self.assertEqual(source["external_access"], 0)
        candidates = self.playbooks.list_playbooks()
        self.assertGreaterEqual(len(candidates), 3)
        for candidate in candidates:
            self.assertEqual(candidate["status"], "DRAFT")
            self.assertTrue(candidate["integrity_ok"])

    def test_playbook_integrity_lifecycle_and_trusted_selection(self) -> None:
        playbook_id = "PB-PHASE0-TEST"
        content = self._content("PB-AZ-01-IDOR")
        content["title"] = "Phase 0 trusted candidate test"
        first = self.playbooks.create(
            playbook_id, content, actor="phase0-test", status="DRAFT"
        )
        self.assertEqual(first["status"], "DRAFT")
        self.assertEqual(first["content_hash"], self.playbooks.latest_version(playbook_id)["content_hash"])
        with self.assertRaises(ValueError):
            self.playbooks.create(playbook_id, content, actor="duplicate")
        with self.assertRaises(ValueError):
            self.playbooks.create("PB-DUPLICATE-CONTENT", content, actor="duplicate")
        with self.assertRaises(ValueError):
            self.playbooks.transition(
                playbook_id, 1, "APPROVED", actor="ra18", role="RA18", rationale="no"
            )
        self.playbooks.transition(
            playbook_id, 1, "PROPOSED", actor="researcher", role="RESEARCHER", rationale="proposal"
        )
        self.playbooks.transition(
            playbook_id, 1, "REVIEWED", actor="reviewer", role="RESEARCHER", rationale="reviewed"
        )
        with self.assertRaises(ValueError):
            self.playbooks.transition(
                playbook_id, 1, "APPROVED", actor="ra18", role="RA18", rationale="research cannot approve"
            )
        approved = self.playbooks.transition(
            playbook_id, 1, "APPROVED", actor="approver", role="APPROVER", rationale="approved by researcher"
        )
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["version"], 1)
        self.assertEqual(len(self.playbooks.reviews(playbook_id)), 3)
        before_operations = len(
            self.store.list_execution_operations(self.engagement.engagement_id)
        )
        selected = self.playbooks.select(
            self.engagement.engagement_id,
            classification_ids=["AZ-01", "SURF-API-REST"],
            technologies=["rest"],
            capabilities=["read_only_execution", "two_account_contexts"],
        )
        self.assertTrue(selected["advisory_only"])
        self.assertFalse(selected["execution_authorized"])
        self.assertIn(playbook_id, [item["playbook_id"] for item in selected["selected"]])
        self.assertNotIn(
            "PB-BL-01-WORKFLOW",
            [item["playbook_id"] for item in selected["selected"]],
        )
        self.assertEqual(
            before_operations,
            len(self.store.list_execution_operations(self.engagement.engagement_id)),
        )
        selection_events = self.playbooks.list_selection_events(
            self.engagement.engagement_id
        )
        self.assertTrue(selection_events)
        self.assertTrue(selection_events[-1]["rationale"]["advisory_only"])
        rejected_id = "PB-PHASE0-REJECT"
        rejected_content = self._content("PB-AZ-01-IDOR")
        rejected_content["title"] = "Phase 0 rejected candidate"
        self.playbooks.create(
            rejected_id, rejected_content, actor="phase0-test", status="DRAFT"
        )
        self.playbooks.transition(
            rejected_id, 1, "PROPOSED", actor="researcher", role="RESEARCHER", rationale="proposal"
        )
        rejected = self.playbooks.reject(
            rejected_id, 1, actor="reviewer", role="RESEARCHER", rationale="not applicable"
        )
        self.assertEqual(rejected["status"], "PROPOSED")
        self.assertTrue(
            any(
                item["rationale"] == "not applicable"
                for item in self.playbooks.reviews(rejected_id)
            )
        )

        with self.store._connect() as connection:
            connection.execute(
                "UPDATE playbook_versions SET title = ? WHERE playbook_id = ? AND version = 1",
                ("Tampered title", playbook_id),
            )
        self.assertFalse(self.playbooks.get_version(playbook_id, 1)["integrity_ok"])
        self.assertNotIn(
            playbook_id,
            [item["playbook_id"] for item in self.playbooks.trusted_versions()],
        )
        with self.assertRaises(ValueError):
            self.playbooks.create_overlay(
                self.engagement.engagement_id,
                playbook_id=playbook_id,
                base_version=1,
                applicability={},
                observations=[],
                restrictions=[],
                investigation_refs=[],
                created_by="researcher",
            )

    def test_overlays_are_engagement_isolated_and_global_immutable(self) -> None:
        global_version = self.playbooks.latest_version("PB-AZ-01-IDOR")
        other = self.store.create_engagement(
            "phase0-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="phase0 fixture"
                )
            ],
        )
        overlay = self.playbooks.create_overlay(
            self.engagement.engagement_id,
            playbook_id="PB-AZ-01-IDOR",
            base_version=int(global_version["version"]),
            applicability={"endpoint": "/api/accounts/{id}"},
            observations=["synthetic observation"],
            restrictions=["no live target"],
            investigation_refs=["investigation-fixture"],
            created_by="researcher",
        )
        self.assertEqual(overlay["engagement_id"], self.engagement.engagement_id)
        self.assertEqual(overlay["base_version"], global_version["version"])
        self.assertIsNone(self.playbooks.get_overlay(overlay["overlay_id"], other.engagement_id))
        self.assertEqual(self.playbooks.list_overlays(other.engagement_id), [])
        self.assertEqual(
            self.playbooks.latest_version("PB-AZ-01-IDOR")["content_hash"],
            global_version["content_hash"],
        )
        self.assertEqual(len(self.playbooks.list_overlays(self.engagement.engagement_id)), 1)

    def test_research_need_and_proposal_are_advisory_and_evidence_free(self) -> None:
        before_evidence = len(self.store.list_evidence(self.engagement.engagement_id))
        before_operations = len(
            self.store.list_execution_operations(self.engagement.engagement_id)
        )
        need = self.system["research_workflow"].create_need(
            self.engagement.engagement_id,
            question="Which workflow methodology resolves the repeated inconclusive result?",
            trigger="REPEATED_INCONCLUSIVE_ATTEMPTS",
            gap="Two attempts were inconclusive.",
            expected_value="Identify a concrete missing test precondition.",
            sanitized_context={"feature": "checkout", "attempt_results": ["INCONCLUSIVE", "INCONCLUSIVE"]},
            budget=1,
            dedupe_key="phase0-need",
        )
        self.assertEqual(need["status"], "PROPOSED")
        duplicate = self.system["research_workflow"].create_need(
            self.engagement.engagement_id,
            question="Duplicate question",
            trigger="REPEATED_INCONCLUSIVE_ATTEMPTS",
            gap="Duplicate.",
            expected_value="Duplicate.",
            sanitized_context={"feature": "checkout"},
            budget=1,
            dedupe_key="phase0-need",
        )
        self.assertTrue(duplicate["duplicate"])
        with self.assertRaises(ValueError):
            self.system["research_workflow"].create_need(
                self.engagement.engagement_id,
                question="Unsafe context",
                trigger="TEST",
                gap="Unsafe.",
                expected_value="Unsafe.",
                sanitized_context={"cookie": "secret"},
                budget=1,
                dedupe_key="unsafe",
            )
        proposal = self.system["research_workflow"].record_proposal(
            need["need_id"],
            answer="Synthetic methodology fixture.",
            sources=[{"source_type": "LOCAL_SYNTHETIC_FIXTURE", "external_access": False}],
            source_verification_status="SYNTHETIC_FIXTURE",
            limitations="Synthetic, advisory, not evidence.",
            provider="local-synthetic-methodology",
        )
        self.assertEqual(proposal["status"], "PROPOSED")
        self.assertEqual(proposal["source_verification_status"], "SYNTHETIC_FIXTURE")
        self.assertEqual(
            before_evidence,
            len(self.store.list_evidence(self.engagement.engagement_id)),
        )
        self.assertEqual(
            before_operations,
            len(self.store.list_execution_operations(self.engagement.engagement_id)),
        )
        self.assertEqual(
            self.store.get_engagement(self.engagement.engagement_id).state.value,
            "ACTIVE",
        )
        self.assertEqual(
            self.system["research_workflow"].get_need(need["need_id"])["status"],
            "COMPLETED",
        )


if __name__ == "__main__":
    unittest.main()
