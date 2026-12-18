"""Regression tests for defects discovered during black-box operational qualification."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from lab.qualification_apps import BorealisFreightHandler, RunningApp
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager
from research_core.execution import ExecutionEngine
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from research_core.verification import VerificationEngine


class InjectionIndependentVerificationRegressionTests(unittest.TestCase):
    def test_reflection_is_verified_from_alternate_exchange_even_when_baseline_is_first(self) -> None:
        scope = {
            "dimensions": {
                "subclass_ids": ["INJ-01"],
                "vulnerability_class": "INJECTION",
                "marker": "zetsu-rxss-probe<i>x</i>",
            },
            "coverage": {"endpoints": [{"path_template": "/search"}]},
            "conclusion_conditions": {"LIVE_VERIFIER": "access_verifiers.verify_reflected"},
        }
        mapping = {
            "baseline": [
                {
                    "_payload": {
                        "request": {"url": "http://127.0.0.1/search?q=zetsu-probe"},
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": "<html><body>Results for zetsu-probe</body></html>",
                        },
                    }
                }
            ],
            "alternate": [
                {
                    "_payload": {
                        "request": {
                            "url": "http://127.0.0.1/search?q=zetsu-rxss-probe%3Ci%3Ex%3C%2Fi%3E"
                        },
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": "<html><body>Results for zetsu-rxss-probe<i>x</i></body></html>",
                        },
                    }
                }
            ],
            "control": [],
            "mapped": [],
        }
        verdict = VerificationEngine._verify_injection_claim(
            None, scope=scope, mapping=mapping
        )
        self.assertIsNotNone(verdict)
        assert verdict is not None
        self.assertTrue(verdict["confirms"], verdict)
        self.assertEqual(verdict["verdict"], "VULNERABLE")

    def test_safe_exchanges_remain_not_vulnerable(self) -> None:
        scope = {
            "dimensions": {
                "subclass_ids": ["INJ-01"],
                "vulnerability_class": "INJECTION",
                "marker": "zetsu-rxss-probe<i>x</i>",
            },
            "coverage": {"endpoints": [{"path_template": "/safe"}]},
            "conclusion_conditions": {"LIVE_VERIFIER": "access_verifiers.verify_reflected"},
        }
        mapping = {
            "baseline": [
                {
                    "_payload": {
                        "request": {"url": "http://127.0.0.1/safe?q=alpha"},
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": "<html>safe</html>",
                        },
                    }
                }
            ],
            "alternate": [],
            "control": [],
            "mapped": [],
        }
        verdict = VerificationEngine._verify_injection_claim(
            None, scope=scope, mapping=mapping
        )
        assert verdict is not None
        self.assertFalse(verdict["confirms"])
        self.assertEqual(verdict["verdict"], "NOT_VULNERABLE")


class ConclusionAdequacyRegressionTests(unittest.TestCase):
    def test_inj01_specialized_verifier_supports_independent_conclusion_adequacy(self) -> None:
        from unittest import mock

        from research_core.claim_integrity import (
            LIVE_CLASS_MARKERS,
            evaluate_attempt_adequacy,
            live_class_claim_scope,
        )

        scope = live_class_claim_scope(
            feature_name="Search page",
            path_template="/search",
            method="GET",
            subclass_id="INJ-01",
            vulnerability_class="INJECTION",
            source="generated-live-reflected-xss",
            marker=LIVE_CLASS_MARKERS["INJ-01"],
        )
        mapping = {
            "coverage_complete": True,
            "invalid_count": 0,
            "invalid": [],
            "baseline": [
                {
                    "_payload": {
                        "request": {"url": "http://127.0.0.1/search?q=zetsu-probe"},
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": "<html>Results for zetsu-probe</html>",
                        },
                    }
                }
            ],
            "alternate": [
                {
                    "_payload": {
                        "request": {
                            "url": "http://127.0.0.1/search?q=zetsu-rxss-probe%3Ci%3Ex%3C%2Fi%3E"
                        },
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": "<html>Results for zetsu-rxss-probe<i>x</i></html>",
                        },
                    }
                }
            ],
            "control": [],
            "mapped": [],
        }
        with mock.patch(
            "research_core.claim_integrity.map_attempt_evidence",
            return_value=mapping,
        ):
            evaluated = evaluate_attempt_adequacy(
                object(),  # type: ignore[arg-type]
                object(),  # type: ignore[arg-type]
                engagement_id="e1",
                scope=scope,
                attempt={"test_attempt_id": "a1", "result": "SUPPORTED"},
            )
        self.assertTrue(evaluated["adequate_positive"], evaluated)
        self.assertEqual(evaluated["reasons"], [])


class LiveReconDiscoveryRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        BorealisFreightHandler.requests.clear()
        cls.app = RunningApp(BorealisFreightHandler)
        cls.origin = cls.app.origin

    @classmethod
    def tearDownClass(cls) -> None:
        cls.app.close()

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "qualification-regressions",
            [ScopeRule.from_origin(self.origin, source_reference="local qualification lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Qualification Lab",
            source_reference="local qualification lab",
            text=(
                "# Local\n## In scope\n- 127.0.0.1\n"
                "## Rules\n- Only GET and HEAD requests are permitted\n"
                "- 6000 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="qualification-test",
            role="RESEARCHER",
            rationale="local loopback test",
        )
        stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        evidence = EncryptedEvidenceStore(
            self.root / "evidence",
            self.store,
            EvidenceKeyManager(self.root / "keys"),
        )
        engine = ExecutionEngine(
            self.store,
            evidence,
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            stack.runtime,
        )
        self.evidence = evidence
        self.recon = LiveReconEngine(self.store, evidence, engine)

    def test_redirect_paths_are_preserved_and_duplicate_surface_features_removed(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.DEEP)
        features = self.store.list_features(self.engagement_id)
        names = [str(item["name"]) for item in features]
        # The same /api/orders/7001 surface linked from root and declared by the
        # bundle must be recorded once, not once per discovery mechanism.
        self.assertEqual(names.count("API endpoint /api/orders/7001"), 1)
        self.assertNotIn("Linked page /api/orders/7001", names)
        redirect_feature = next(
            item for item in features if item["name"] == "Linked page /redirect"
        )
        payload = json.loads(
            self.evidence.read_verified(
                str(redirect_feature["evidence_id"]),
                accessor="test",
                purpose="redirect endpoint path",
            )
        )
        self.assertEqual(payload["endpoints"][0]["path_template"], "/redirect")
        self.assertEqual(payload["endpoints"][0]["observed_final_path"], "/portal")
        # Bundle-declared WebSocket endpoints are probed read-only and recorded
        # as Features when the endpoint answers without an upgrade.
        self.assertIn("WebSocket endpoint /ws/stream", names)
        ws_feature = next(
            item for item in features if item["name"] == "WebSocket endpoint /ws/stream"
        )
        ws_payload = json.loads(
            self.evidence.read_verified(
                str(ws_feature["evidence_id"]),
                accessor="test",
                purpose="websocket endpoint discovery",
            )
        )
        self.assertEqual(
            ws_payload["endpoints"][0]["path_template"], "/ws/stream"
        )
        self.assertEqual(ws_payload["response"]["status"], 405)
        # Live observations carry their bounded, Evidence-backed security
        # assumption so independent Feature Review is not forced to
        # UNDERSTANDING_INVALID for every observed live surface.
        self.assertTrue(ws_payload.get("security_assumptions"))
        debug_feature = next(
            item for item in features if item["name"] == "Debug endpoint"
        )
        debug_payload = json.loads(
            self.evidence.read_verified(
                str(debug_feature["evidence_id"]),
                accessor="test",
                purpose="live feature review assumptions",
            )
        )
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(debug_feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "trust_boundaries": ["authenticated account", "tenant"],
                "assumptions": debug_payload["security_assumptions"],
                "endpoints": debug_payload["endpoints"],
            },
        )
        from research_core.feature_review import FeatureReviewer

        review = FeatureReviewer(self.store, self.evidence).review(
            str(investigation["investigation_id"])
        )
        self.assertNotEqual(review["outcome"], "UNDERSTANDING_INVALID", review)
        self.assertTrue(review["checks"]["security_assumptions"])


class CoverageDeclarationRegressionTests(unittest.TestCase):
    def test_az06_claim_scope_runtime_and_coverage_vector_are_declared(self) -> None:
        from research_core.coverage import CoverageRegistry
        from research_core.taxonomy import TaxonomyRegistry

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        store = Store(Path(temp.name) / "state.sqlite3")
        TaxonomyRegistry(store).seed_default()
        coverage = CoverageRegistry(store)
        coverage.seed_from_taxonomy()
        vector = coverage.get_vector("AZ-06")
        self.assertIsNotNone(vector)
        assert vector is not None
        self.assertIn(
            vector["vector"]["mock_runtime_defined"],
            {"MOCK_TESTED", "INTEGRATION_TESTED"},
        )
        resolved = coverage.subclasses_for_claim_scope(
            {
                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "dimensions": {"subclass_ids": ["AZ-06"]},
            }
        )
        self.assertEqual(resolved, ["AZ-06"])


class RealCampaignReentryRegressionTests(unittest.TestCase):
    def test_campaign_loop_services_reenter_on_surface_appearing_during_round(self) -> None:
        from research_core.factory import build_mock_system

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "qualification-reentry",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store, root)
        program = store.create_program(
            engagement_id,
            name="Qualification Reentry",
            platform="local-fixture",
            source_reference="qualification",
            roe={"mode": "mock-only"},
        )
        store.approve_program(str(program["program_id"]))
        system["recon"].run(engagement_id, depth=ReconDepth.DEEP)
        system["handoff"].build(engagement_id)
        application = store.list_applications(engagement_id)[0]
        campaign = system["campaign"]
        loop = system["campaign_loop"]
        self.assertIs(loop.reentry, system["research_reentry"])
        original_run_round = campaign.run_round
        state = {"recorded": False}

        def _record_new_surface() -> str:
            evidence_id, _ = system["evidence"].save(
                engagement_id=engagement_id,
                evidence_type="LIVE_RECON_OBSERVATION",
                raw_bytes=json.dumps(
                    {
                        "endpoints": [
                            {
                                "path_template": "/late-audit",
                                "methods": ["GET"],
                                "function_class": "UNKNOWN",
                            }
                        ],
                        "security_assumptions": ["public route"],
                    },
                    sort_keys=True,
                ).encode("utf-8"),
                metadata={"origin": "https://app.example.test"},
            )
            feature = store.add_feature(
                engagement_id,
                application_id=str(application["application_id"]),
                name="Late audit surface",
                description="Observed during a campaign round.",
                evidence_id=evidence_id,
            )
            store.create_lead(
                engagement_id,
                title="Feature discovered: /late-audit",
                fact="New surface observed during a campaign round.",
                category="FEATURE_DISCOVERY",
                confidence="HIGH",
                evidence_ids=[evidence_id],
                future_use="Investigate the new surface.",
            )
            return str(feature["feature_id"])

        def run_round_with_new_surface(*args, **kwargs):
            result = original_run_round(*args, **kwargs)
            if not state["recorded"]:
                state["feature_id"] = _record_new_surface()
                state["recorded"] = True
            return result

        campaign.run_round = run_round_with_new_surface  # type: ignore[method-assign]
        try:
            result = loop.run(
                engagement_id,
                execute_read_only_plan=lambda *_args, **_kwargs: {
                    "status": "INCONCLUSIVE"
                },
                max_rounds=1,
                max_actions=1,
                total_action_budget=1,
            )
        finally:
            campaign.run_round = original_run_round  # type: ignore[method-assign]
        self.assertEqual(result["rounds_run"], 1, result)
        round_reentry = result["rounds"][0]["reentry"]
        self.assertTrue(round_reentry["requires_reentry"])
        self.assertEqual(round_reentry["investigations_created"], 1)
        self.assertGreaterEqual(round_reentry["hypotheses_created"], 1)
        self.assertFalse(round_reentry.get("execution_authorized", False))
        investigations = [
            item
            for item in store.list_feature_investigations(engagement_id)
            if item["feature_id"] == state["feature_id"]
        ]
        self.assertEqual(len(investigations), 1)
        reentry_events = [
            event
            for event in store.list_system_events(engagement_id)
            if event.get("event_type") == "RESEARCH_REENTRY_APPLIED"
        ]
        self.assertTrue(reentry_events)
        self.assertFalse(
            json.loads(str(reentry_events[-1]["payload_json"]))[
                "execution_authorized"
            ]
        )


class NoveltySubclassRegressionTests(unittest.TestCase):
    def test_distinct_subclasses_on_same_endpoint_are_not_duplicates(self) -> None:
        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.review_panel import NoveltyCheck
        from research_core.store import Store

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "novelty-subclasses",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store, root)
        evidence_id, _ = system["evidence"].save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=b"{}",
            metadata={"origin": "https://app.example.test"},
        )
        asset = store.add_asset(
            engagement_id,
            origin="https://app.example.test",
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="test",
        )
        application = store.add_application(
            engagement_id,
            asset_id=str(asset["asset_id"]),
            name="App",
            technology="",
            evidence_id=evidence_id,
        )
        feature = store.add_feature(
            engagement_id,
            application_id=str(application["application_id"]),
            name="Search page",
            description="search",
            evidence_id=evidence_id,
        )
        investigation = store.create_feature_investigation(
            engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        finding_ids = []
        for subclass in ("INJ-01", "INJ-09"):
            hypothesis = store.create_hypothesis(
                engagement_id,
                investigation_id=str(investigation["investigation_id"]),
                title=f"{subclass} candidate",
                claim=f"{subclass} on /search",
                mode="EVIDENCE",
                confidence="LOW",
                evidence_ids=[evidence_id],
                rationale="fixture",
                claim_scope={
                    "schema_version": 1,
                    "vulnerability_class": "INJECTION",
                    "dimensions": {"subclass_ids": [subclass]},
                },
                initial_lifecycle="NEEDS_CONTEXT",
            )
            finding = store.create_finding(
                engagement_id,
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                test_attempt_id=None,
                title=f"{subclass} in Search page /search",
                vulnerability_class="INJECTION",
                impact="Observed injection marker reflected in the response.",
            )
            finding_ids.append(str(finding["finding_id"]))
        review = NoveltyCheck(store).review(finding_ids[1])
        self.assertEqual(review.outcome.value, "PASS", review.rationale)
        self.assertIn("subclass:INJ-09", review.rationale)


if __name__ == "__main__":
    unittest.main()
