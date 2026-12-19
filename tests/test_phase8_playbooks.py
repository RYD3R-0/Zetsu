"""Phase 8 Playbook source, approval, and Test Plan integration tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import access_control_claim_scope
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
        # This test uses a bare registry built on the store; the sourced
        # playbooks may also have captured reviewed snapshots, so assert that
        # this snapshot contributed rather than that it is the only one.
        self.assertGreaterEqual(report["reviewed_snapshots"], 1)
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

    def test_hypothesis_revision_rejects_foreign_evidence(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]),
            feature_model={},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Revision Evidence boundary",
            claim="A scoped claim that will be revised.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Revision boundary fixture.",
            claim_scope={
                "schema_version": 1, "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "dimensions": {"feature": str(feature["name"])},
                "required_dimensions": ["feature"], "coverage": {"endpoints": []},
                "conclusion_conditions": {},
            },
        )
        foreign = self.store.create_engagement(
            "foreign revision", [ScopeRule.from_origin("https://foreign.example.test", source_reference="fixture")]
        )
        foreign_evidence_id, _ = self.system["evidence"].save(
            engagement_id=foreign.engagement_id, evidence_type="SYNTHETIC",
            raw_bytes=b"{}", metadata={},
        )
        with self.assertRaisesRegex(ValueError, "must belong to the Engagement"):
            self.system["hypothesis"].revise_hypothesis(
                str(hypothesis["hypothesis_id"]), claim="Revised claim.",
                confidence="MEDIUM", rationale="Attempted foreign Evidence.",
                evidence_ids=[foreign_evidence_id],
            )
        current = self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))
        self.assertEqual(current["version"], 1)
        self.assertEqual(json.loads(current["evidence_ids_json"]), [str(feature["evidence_id"])])

    def test_researcher_intervention_rejects_foreign_hypothesis(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]),
            feature_model={},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Intervention boundary", claim="A scoped intervention claim.",
            mode="LOGIC", confidence="LOW", evidence_ids=[str(feature["evidence_id"])],
            rationale="Intervention boundary fixture.",
        )
        other = self.store.create_engagement(
            "other intervention", [ScopeRule.from_origin("https://other.example.test", source_reference="fixture")]
        )
        token = self.system["identity_authority"].issue(
            principal_id="researcher", role="RESEARCHER",
        )
        with self.assertRaisesRegex(ValueError, "not in this Engagement"):
            self.system["intervention"].reopen_hypothesis(
                other.engagement_id, str(hypothesis["hypothesis_id"]),
                token=token, new_evidence_ids=[str(feature["evidence_id"])],
                rationale="Must not reopen a foreign hypothesis.",
            )
        with self.assertRaisesRegex(ValueError, "must belong to the Engagement"):
            self.store.create_adaptive_action(
                other.engagement_id, action_type="RESOLVE_CONTEXT",
                reference_id=str(hypothesis["hypothesis_id"]),
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                rationale="Foreign action fixture.", payload={},
            )
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "INSERT INTO adaptive_actions (action_id, engagement_id, action_type, "
                "reference_id, hypothesis_id, rationale, payload_json, status, created_at) "
                "VALUES (?, ?, 'RESOLVE_CONTEXT', ?, ?, ?, '{}', 'PROPOSED', ?)",
                ("forged-action", other.engagement_id, hypothesis["hypothesis_id"],
                 hypothesis["hypothesis_id"], "Forged persisted action.",
                 "2026-01-01T00:00:00+00:00"),
            )
        with self.assertRaisesRegex(ValueError, "not in this Engagement"):
            self.system["intervention"].revise_from_action(
                other.engagement_id, "forged-action", token=token,
                claim="Unsafe", confidence="LOW", rationale="Must be denied.",
                claim_scope={}, evidence_ids=[str(feature["evidence_id"])],
            )

    def test_latest_conclusion_verification_uses_insertion_order(self) -> None:
        from research_core.claim_integrity import (
            ConclusionVerificationService,
            access_control_claim_scope,
        )

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]),
            feature_model={},
        )
        scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/accounts/{account_id}", method="GET", resource_id="1",
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Verification ordering", claim="A scoped ordering claim.",
            mode="LOGIC", confidence="LOW", evidence_ids=[str(feature["evidence_id"])],
            rationale="Ordering fixture.", claim_scope=scope,
        )
        service = ConclusionVerificationService(self.store, self.system["evidence"])
        first = service.verify(str(hypothesis["hypothesis_id"]))
        second = service.verify(str(hypothesis["hypothesis_id"]))
        rows = self.store.list_conclusion_verifications(str(hypothesis["hypothesis_id"]))
        self.assertEqual(rows[-1]["verification_id"], second["verification_id"])
        self.assertEqual(
            self.store.latest_conclusion_verification(
                str(hypothesis["hypothesis_id"])
            )["verification_id"],
            rows[-1]["verification_id"],
        )
        self.assertNotEqual(first["verification_id"], second["verification_id"])

    def test_specialist_assignment_rejects_foreign_feature_before_persisting(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        other = self.store.create_engagement(
            "other specialist engagement",
            [ScopeRule.from_origin("https://other.example.test", source_reference="fixture")],
        )
        service = self.system["specialists"]
        with self.assertRaisesRegex(ValueError, "not in this Engagement"):
            service.assign_for_feature(
                other.engagement_id,
                feature_id=str(feature["feature_id"]),
                function_classes=["REST_API"],
                objective="Must not assign a foreign feature",
            )
        self.assertEqual(service.list_assignments(other.engagement_id), [])
        with self.store._connect() as connection:
            event_count = connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE engagement_id = ? "
                "AND event_type = 'SPECIALIST_ASSIGNMENTS_CREATED'",
                (other.engagement_id,),
            ).fetchone()[0]
        self.assertEqual(event_count, 0)

    def test_specialist_follow_up_creates_unresolved_context_bound_candidate(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]),
            feature_model={},
        )
        service = self.system["specialists"]
        service.assign_for_feature(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]),
            function_classes=["REST_API"], objective="Review observed authorization surface",
        )
        products = service.run_feature_assignments(
            self.engagement.engagement_id, str(feature["feature_id"])
        )
        product = next(p for p in products if p["specialist_id"] == "AUTHZ_IDOR")
        self.assertTrue(json.loads(product["payload_json"])["hypothesis_proposals"])
        service.review_and_consume(self.engagement.engagement_id, [str(product["product_id"])])
        applied = service.apply_follow_up_actions(
            self.engagement.engagement_id, self.system["hypothesis"]
        )
        self.assertTrue(applied)
        hypothesis = self.store.get_hypothesis(applied[0]["hypothesis_ids"][0])
        self.assertEqual(hypothesis["investigation_id"], investigation["investigation_id"])
        self.assertEqual(hypothesis["lifecycle"], "NEEDS_CONTEXT")
        self.assertEqual(hypothesis["conclusion"], "UNRESOLVED")
        scope = json.loads(hypothesis["claim_scope_json"])
        self.assertNotIn("owner_context", scope["dimensions"])
        self.assertNotIn("principal_context", scope["dimensions"])
        self.assertIn("authorized owner context", scope["unresolved_cases"])
        self.assertIn("operation class", scope["unresolved_cases"])
        with self.assertRaisesRegex(ValueError, "needs context"):
            self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
            )
        from research_core.adaptive import AdaptiveInvestigationService

        allocation = AdaptiveInvestigationService(
            self.store, self.system["hypothesis"]
        ).allocate(self.engagement.engagement_id)
        self.assertIn(hypothesis["hypothesis_id"], allocation["context_blocked"])
        self.assertNotIn(
            hypothesis["hypothesis_id"],
            {item["hypothesis_id"] for item in allocation["allocation"]},
        )
        self.assertEqual(
            [item["score"] for item in allocation["allocation"]],
            sorted(
                [item["score"] for item in allocation["allocation"]], reverse=True
            ),
        )
        self.assertEqual(service.apply_follow_up_actions(
            self.engagement.engagement_id, self.system["hypothesis"]
        ), [])
        resolved_scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET", resource_id="account-a",
            owner_context="account-a", principal_context="account-b",
            source="researcher-context",
        )
        with self.assertRaisesRegex(ValueError, "cannot introduce unrelated Evidence"):
            self.system["hypothesis"].resolve_missing_context(
                str(hypothesis["hypothesis_id"]),
                claim="Unrelated Evidence attempt.",
                claim_scope=resolved_scope,
                evidence_ids=["unrelated-evidence"],
                rationale="Must be rejected before a lifecycle transition.",
            )
        self.assertEqual(
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))["lifecycle"],
            "NEEDS_CONTEXT",
        )
        resolved = self.system["hypothesis"].resolve_missing_context(
            str(hypothesis["hypothesis_id"]),
            claim="GET /api/rest/accounts/{account_id} must reject account-b.",
            claim_scope=resolved_scope,
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Researcher supplied validated roles, method and operation.",
        )
        self.assertEqual(resolved["lifecycle"], "READY_FOR_TESTING")
        self.assertEqual(resolved["conclusion"], "UNRESOLVED")
        self.assertEqual(resolved["version"], hypothesis["version"] + 1)
        with self.assertRaisesRegex(ValueError, "Only a NEEDS_CONTEXT"):
            self.system["hypothesis"].resolve_missing_context(
                str(hypothesis["hypothesis_id"]),
                claim="A second resolution attempt.",
                claim_scope=resolved_scope,
                evidence_ids=[str(feature["evidence_id"])],
                rationale="A resolved hypothesis must not be silently re-resolved.",
            )
        self.assertTrue(
            self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
            )["test_plan_id"]
        )

    def test_specialist_follow_up_blocks_changed_feature_evidence(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]), feature_model={},
        )
        service = self.system["specialists"]
        service.assign_for_feature(
            self.engagement.engagement_id, feature_id=str(feature["feature_id"]),
            function_classes=["REST_API"], objective="Review observed authorization surface",
        )
        products = service.run_feature_assignments(self.engagement.engagement_id, str(feature["feature_id"]))
        product = next(p for p in products if p["specialist_id"] == "AUTHZ_IDOR")
        service.review_and_consume(self.engagement.engagement_id, [str(product["product_id"])])
        evidence_id, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id, evidence_type="SYNTHETIC",
            raw_bytes=b'{}', metadata={},
        )
        with self.store._connect(immediate=True) as connection:
            connection.execute("UPDATE features SET evidence_id = ? WHERE feature_id = ?",
                               (evidence_id, feature["feature_id"]))
        self.assertEqual(service.apply_follow_up_actions(
            self.engagement.engagement_id, self.system["hypothesis"]
        ), [])
        self.assertEqual(self.store.list_hypotheses(self.engagement.engagement_id), [])
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertEqual(actions[-1]["status"], "BLOCKED")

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
        self.assertIn("RECON_SURFACE", ids)
        self.assertIn("AUTHZ_IDOR", ids)
        self.assertIn("API_SECURITY", ids)
        self.assertIn("VERIFICATION_SUPPORT", ids)
        products = service.run_feature_assignments(
            self.engagement.engagement_id, str(feature["feature_id"])
        )
        self.assertTrue(products)
        for product in products:
            payload = json.loads(str(product["payload_json"]))
            self.assertEqual(
                payload["evidence_reference"]["evidence_id"], feature["evidence_id"]
            )
            self.assertEqual(len(payload["evidence_reference"]["sha256"]), 64)
            self.assertFalse(payload["execution_authorized"])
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

    def test_multiple_specialist_products_get_distinct_actions_and_no_blocked_pseudo_proposals(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "REST tenant administration"
        )
        self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={},
        )
        service = self.system["specialists"]
        service.assign_for_feature(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            function_classes=["REST_API", "GRAPHICALLY_MISSING"],
            objective="Multiple specialist product action isolation fixture",
        )
        products = service.run_feature_assignments(
            self.engagement.engagement_id, str(feature["feature_id"])
        )
        self.assertGreaterEqual(len(products), 3)
        self.assertTrue(
            any(item["specialist_id"] == "RECON_SURFACE" for item in products)
        )
        service.review_and_consume(
            self.engagement.engagement_id,
            [str(item["product_id"]) for item in products],
        )
        actions = [
            action
            for action in self.store.list_adaptive_actions(self.engagement.engagement_id)
            if str(action["action_type"]).startswith("SPECIALIST")
        ]
        payloads = [
            json.loads(str(action.get("payload_json") or "{}"))
            for action in actions
        ]
        product_ids = [str(payload.get("product_id")) for payload in payloads]
        self.assertEqual(len(product_ids), len(set(product_ids)))
        self.assertTrue(
            all(
                action["status"] != "BLOCKED" for action in actions
            )
        )
        applied = service.apply_follow_up_actions(
            self.engagement.engagement_id, self.system["hypothesis"]
        )
        self.assertTrue(applied)
        candidates = [
            item
            for item in self.store.list_hypotheses(self.engagement.engagement_id)
            if json.loads(str(item.get("claim_scope_json") or "{}")).get("source")
            == "specialist-follow-up"
        ]
        self.assertTrue(candidates)
        self.assertTrue(all(item["lifecycle"] == "NEEDS_CONTEXT" for item in candidates))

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
