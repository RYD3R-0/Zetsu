"""Phase 10 architecture-compliance validation.

These tests re-verify the claims the audit depends on: registry/test integrity,
execution and evidence boundaries, engagement/session authorization, reporting
readiness, coverage non-inheritance, handoff honesty, and console method
support. They add no capability; they prove or disprove existing behaviour.
"""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from research_core.class_mock import CLASS_FIXTURES
from research_core.class_readiness import ClassReadinessRegistry
from research_core.coverage import CoverageRegistry
from research_core.domain import ScopeRule
from research_core.engagement_console import EngagementConsoleDenied
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.taxonomy import TaxonomyRegistry

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT.parent


def _class_key_for(subclass_id: str) -> str:
    for key, fixture in CLASS_FIXTURES.items():
        if fixture.subclass_id == subclass_id:
            return key
    raise AssertionError(f"no fixture for {subclass_id}")


class RegistryIntegrityTests(unittest.TestCase):
    """The ledger must not cite tests that do not exist."""

    def setUp(self) -> None:
        self.registry = json.loads(
            (ROOT / "docs/architecture/architecture-requirement-registry.json").read_text()
        )
        self.test_names: set[str] = set()
        for path in (ROOT / "tests").glob("test_*.py"):
            self.test_names.update(
                re.findall(r"^\s*def (test_[A-Za-z0-9_]+)\(", path.read_text(), re.M)
            )

    def test_every_registry_test_reference_exists(self) -> None:
        missing = [
            (entry["id"], token)
            for entry in self.registry["entries"]
            for token in (entry.get("tests") or [])
            if str(token) not in self.test_names
        ]
        self.assertEqual(missing, [])

    def test_no_placeholder_or_module_style_test_references(self) -> None:
        bad = [
            (entry["id"], token)
            for entry in self.registry["entries"]
            for token in (entry.get("tests") or [])
            if not re.fullmatch(r"test_[A-Za-z0-9_]+", str(token))
        ]
        self.assertEqual(bad, [])

    def test_every_architecture_heading_is_in_the_registry(self) -> None:
        headings: set[str] = set()
        for name in (
            "autonomous_bug_bounty_architecture_v0.7_hunting_hypothesis_approved.md",
            "completion file",
        ):
            text = (PROJECT / name).read_text()
            headings.update(re.findall(r"^### ([A-Z]{2,5}\d{2}) — ", text, re.M))
        registry_ids = {
            str(entry["id"]).split(".")[0] for entry in self.registry["entries"]
        }
        self.assertEqual(sorted(headings - registry_ids), [])

    def test_ui_requirements_remain_partial(self) -> None:
        entries = {entry["id"]: entry for entry in self.registry["entries"]}
        for identifier in ("UI01", "UI02", "UI03", "UI04", "UI05", "UI06"):
            self.assertEqual(
                entries[identifier]["implementation_completeness"], "PARTIAL"
            )
            self.assertTrue(entries[identifier]["tests"], identifier)

    def test_no_registry_entry_claims_complete_without_tests(self) -> None:
        offenders = [
            entry["id"]
            for entry in self.registry["entries"]
            if entry["implementation_completeness"] == "COMPLETE"
            and entry.get("kind") != "implementation_adr"
            and not entry.get("tests")
        ]
        self.assertEqual(offenders, [])


class ExecutionBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-execution",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 10",
            platform="local-fixture",
            source_reference="phase10",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_direct_class_runtime_is_refused_without_a_dispatch_grant(self) -> None:
        from research_core.class_mock import SyntheticClassRuntime
        from research_core.domain import OperationClass, OperationIntent
        from research_core.dispatch import DispatchDenied

        runtime = SyntheticClassRuntime()
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/synthetic/sql",
            OperationClass.READ_ONLY,
            "phase10 direct runtime attempt",
            request_headers=(("X-Mock-Class", "sql_injection"),),
        )
        with self.assertRaises(DispatchDenied):
            runtime.execute(intent)

    def test_real_adapter_cannot_be_configured_into_execution(self) -> None:
        from research_core.adapters import AdapterDisabled

        registry = self.system["adapters"]
        registry.configure(
            "real-target-http", config={"endpoint_secret_ref": "secret://x"}
        )
        adapter = registry.get("real-target-http")
        from research_core.adapters import AdapterCallContext

        with self.assertRaises(AdapterDisabled):
            adapter.execute(
                AdapterCallContext(
                    engagement_id=self.engagement.engagement_id,
                    purpose="phase10",
                    authorization_reference="phase10",
                ),
                operation="request",
            )

    def test_unapproved_state_changing_execution_does_not_reach_a_runtime(self) -> None:
        from research_core.domain import OperationClass, OperationIntent

        result = self.system["execution"].execute(
            OperationIntent(
                self.engagement.engagement_id,
                "POST",
                "https://app.example.test/api/accounts/1",
                OperationClass.STATE_CHANGING,
                "phase10 approval boundary",
                account_context="account-a",
            )
        )
        self.assertEqual(result.status.value, "AWAITING_APPROVAL")
        self.assertIsNone(getattr(result, "exchange", None))


class EngagementAuthorizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-authz",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.console = self.system["engagement_console"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_session_rebind_rejects_a_different_owner(self) -> None:
        token = self.system["identity_authority"].issue(
            principal_id="owner", role="APPROVER"
        )
        session = self.store.create_researcher_session(
            self.engagement.engagement_id, principal_id="owner", context={}
        )
        other = self.store.create_engagement(
            "phase10-target",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="phase10"
                )
            ],
        )
        with self.assertRaises(PermissionError):
            self.store.rebind_researcher_session(
                str(session["session_id"]),
                engagement_id=other.engagement_id,
                principal_id="intruder",
                reason="phase10 owner boundary",
            )
        self.assertEqual(
            self.store.get_researcher_session(str(session["session_id"]))[
                "engagement_id"
            ],
            self.engagement.engagement_id,
        )
        self.assertTrue(token)

    def test_closed_session_cannot_be_rebound(self) -> None:
        session = self.store.create_researcher_session(
            self.engagement.engagement_id, principal_id="owner", context={}
        )
        self.store.update_researcher_session(
            str(session["session_id"]), state="CLOSED", context={}
        )
        with self.assertRaises(ValueError):
            self.store.rebind_researcher_session(
                str(session["session_id"]),
                engagement_id=self.engagement.engagement_id,
                principal_id="owner",
                reason="phase10 closed boundary",
            )

    def test_identity_bound_to_another_engagement_cannot_switch(self) -> None:
        other = self.store.create_engagement(
            "phase10-bound",
            [
                ScopeRule.from_origin(
                    "https://bound.example.test", source_reference="phase10"
                )
            ],
        )
        bound = self.system["identity_authority"].issue(
            principal_id="owner",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        session = self.store.create_researcher_session(
            self.engagement.engagement_id, principal_id="owner", context={}
        )
        with self.assertRaises(Exception):
            self.system["researcher_sessions"].switch_engagement(
                str(session["session_id"]),
                token=bound,
                engagement_id=other.engagement_id,
            )

    def test_program_approval_is_enforced_by_the_service_layer(self) -> None:
        researcher = self.system["identity_authority"].issue(
            principal_id="researcher", role="RESEARCHER"
        )
        approver = self.system["identity_authority"].issue(
            principal_id="approver", role="APPROVER"
        )
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Service layer",
            platform="local-fixture",
            source_reference="phase10",
            roe={},
        )
        # A researcher cannot approve through the service, not just the UI.
        with self.assertRaises(EngagementConsoleDenied):
            self.console.approve_program(
                researcher,
                engagement_id=self.engagement.engagement_id,
                program_id=str(program["program_id"]),
            )
        self.assertEqual(
            self.store.get_program(str(program["program_id"]))["state"], "REVIEW"
        )
        approved = self.console.approve_program(
            approver,
            engagement_id=self.engagement.engagement_id,
            program_id=str(program["program_id"]),
        )
        self.assertEqual(approved["state"], "APPROVED")

    def test_program_from_another_engagement_cannot_be_approved(self) -> None:
        other = self.store.create_engagement(
            "phase10-foreign",
            [
                ScopeRule.from_origin(
                    "https://foreign.example.test", source_reference="phase10"
                )
            ],
        )
        foreign = self.store.create_program(
            other.engagement_id,
            name="Foreign",
            platform="local-fixture",
            source_reference="phase10",
            roe={},
        )
        approver = self.system["identity_authority"].issue(
            principal_id="approver", role="APPROVER"
        )
        with self.assertRaises(PermissionError):
            self.console.approve_program(
                approver,
                engagement_id=self.engagement.engagement_id,
                program_id=str(foreign["program_id"]),
            )


class CampaignBoundTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-campaign",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_console_round_is_bounded_and_uses_the_orchestrator(self) -> None:
        captured: dict[str, object] = {}
        loop = self.system["campaign_loop"]
        original = loop.run

        def recording_run(engagement_id, **kwargs):
            captured.update(kwargs)
            return {"stop_reason": "MAX_ROUNDS", "rounds_run": 1}

        loop.run = recording_run  # type: ignore[method-assign]
        try:
            result = self.system["dashboard"].command(
                self.engagement.engagement_id, "campaign run"
            )
        finally:
            loop.run = original  # type: ignore[method-assign]
        self.assertTrue(result["accepted"])
        self.assertEqual(captured.get("max_rounds"), 1)
        self.assertEqual(captured.get("max_actions"), 3)
        executor = captured.get("execute_read_only_plan")
        self.assertIsNotNone(executor)
        # The executor is the Orchestrator's own plan method, not a parallel path.
        self.assertEqual(
            getattr(executor, "__self__", None), self.system["orchestrator"]
        )

    def test_campaign_loop_rejects_out_of_bounds_parameters(self) -> None:
        with self.assertRaises(ValueError):
            self.system["campaign_loop"].run(
                self.engagement.engagement_id, max_rounds=11
            )
        with self.assertRaises(ValueError):
            self.system["campaign_loop"].run(
                self.engagement.engagement_id, max_actions=51
            )


class HandoffHonestyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-handoff",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_handoff_without_recon_does_not_claim_readiness(self) -> None:
        built = self.system["dashboard"].command(
            self.engagement.engagement_id, "handoff build"
        )
        self.assertTrue(built["accepted"])
        payload = built["result"]
        self.assertEqual(payload["assets"], [])
        self.assertEqual(payload["features"], [])
        readiness = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )["readiness"]
        self.assertEqual(readiness["state"], "NOT_READY")
        self.assertFalse(readiness["ready"])
        self.assertIn("No Recon run has reached READY.", readiness["reasons"])

    def test_readiness_only_becomes_ready_after_real_recon(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        readiness = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )["readiness"]
        self.assertEqual(readiness["state"], "INITIAL_RECON_READY")
        self.assertTrue(readiness["counts"]["features"] > 0)
        self.assertTrue(readiness["counts"]["in_scope_assets"] > 0)


class ReportingHonestyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-report",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 10 report",
            platform="local-fixture",
            source_reference="phase10",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unverified_finding_cannot_be_drafted(self) -> None:
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Unverified",
            vulnerability_class="INJECTION",
            impact="synthetic",
        )
        with self.assertRaises(PermissionError):
            self.system["reporting"].draft(str(finding["finding_id"]))
        self.assertEqual(self.store.list_reports(self.engagement.engagement_id), [])

    def test_verified_finding_drafts_a_draft_only_report_with_evidence(self) -> None:
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=[_class_key_for("INJ-01")]
        )
        self.assertEqual(result["classes_completed"], 1)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        report = self.system["reporting"].draft(str(finding["finding_id"]))
        self.assertEqual(report["lifecycle"], "DRAFT")
        self.assertFalse(report["lifecycle"] == "SUBMITTED")
        readiness = self.system["reporting"].readiness(str(finding["finding_id"]))
        self.assertTrue(readiness["checks"]["evidence_available"])
        self.assertTrue(readiness["checks"]["verified"])
        # Submission is not implemented in this phase, through any service or
        # adapter; the adapter boundary refuses rather than fabricating success.
        self.assertFalse(hasattr(self.system["reporting"], "submit"))
        self.assertEqual(
            self.store.get_report(str(report["report_id"]))["lifecycle"], "DRAFT"
        )


class CoverageIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-coverage",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 10 coverage",
            platform="local-fixture",
            source_reference="phase10",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_advancing_one_subclass_does_not_advance_a_sibling(self) -> None:
        def state(subclass_id):
            return self.system["coverage"].get_vector(subclass_id)["vector"][
                "positive_verification_supported"
            ]

        sibling = "INJ-02"
        before = state(sibling)
        self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(state("INJ-01"), "MOCK_TESTED")
        self.assertEqual(state(sibling), before)

    def test_unsupported_subclass_cannot_be_claimed(self) -> None:
        with self.assertRaises(ValueError):
            self.system["coverage"].subclasses_for_claim_scope(
                {
                    "vulnerability_class": "INJECTION",
                    "dimensions": {"subclass_ids": ["INJ-03"]},
                }
            )

    def test_previously_observation_only_class_is_now_a_tested_control(self) -> None:
        # MIS-03 was observation-only before `verify_storage_exposure` and the
        # governed read-only live sweep existed; the coverage registry must now
        # accept its claim scope instead of refusing it as unimplemented.
        registry = ClassReadinessRegistry(self.store)
        self.assertEqual(
            registry.status("MIS-03")["runtime"], "VERIFIER_BACKED"
        )
        resolved = self.system["coverage"].subclasses_for_claim_scope(
            {
                "vulnerability_class": "MISCONFIGURATION",
                "dimensions": {"subclass_ids": ["MIS-03"]},
            }
        )
        self.assertEqual(resolved, ["MIS-03"])


class CrossEngagementEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-evidence",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.other = self.store.create_engagement(
            "phase10-evidence-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="phase10"
                )
            ],
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_foreign_evidence_cannot_be_attached_to_an_attempt(self) -> None:
        foreign_id, _ = self.system["evidence"].save(
            engagement_id=self.other.engagement_id,
            evidence_type="FOREIGN",
            raw_bytes=b"{}",
            metadata={},
        )
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a"]},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Phase 10 evidence boundary",
            claim="A synthetic claim used to test evidence ownership.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="phase10",
        )
        plan = self.store.create_test_plan(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            objective="o",
            baseline="b",
            variations=["v"],
            success_criteria="s",
            failure_criteria="f",
            evidence_requirements="e",
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        with self.assertRaises(ValueError):
            self.store.complete_test_attempt(
                str(attempt["test_attempt_id"]),
                "SUPPORTED",
                evidence_ids=[foreign_id],
            )


class ReportSubmissionBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-submit",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unimplemented_external_effect_adapters_fail_closed(self) -> None:
        from research_core.adapters import (
            AdapterCallContext,
            AdapterCategory,
            AdapterDisabled,
        )

        for category in (
            AdapterCategory.EVIDENCE_STORAGE,
            AdapterCategory.ACCOUNT_PROVIDER,
            AdapterCategory.PROGRAM_ONBOARDING,
        ):
            with self.assertRaises(AdapterDisabled, msg=str(category)):
                self.system["adapters"].execute(
                    category,
                    AdapterCallContext(
                        engagement_id=self.engagement.engagement_id,
                        purpose="phase10 external effect boundary",
                        authorization_reference="phase10",
                    ),
                    operation="probe",
                )

    def test_report_submission_adapter_fails_closed(self) -> None:
        from research_core.adapters import (
            AdapterCallContext,
            AdapterCategory,
            AdapterDisabled,
        )

        with self.assertRaises(AdapterDisabled):
            self.system["adapters"].execute(
                AdapterCategory.REPORT_SUBMISSION,
                AdapterCallContext(
                    engagement_id=self.engagement.engagement_id,
                    purpose="phase10 submission boundary",
                    authorization_reference="phase10",
                ),
                operation="submit",
            )


class ConsoleControlTests(unittest.TestCase):
    """Every rendered control must name an action the dispatcher implements."""

    HANDLED = {
        "command",
        "approve",
        "reject",
        "resolve-objection",
        "feedback",
        "revise-report",
        "revise-action",
        "playbook-transition",
        "playbook-reject",
        "split-action",
        "merge-action",
        "draft-report",
        "run-class-fixture",
        "create-engagement",
        "switch-engagement",
        "activate-engagement",
        "onboard-program",
        "approve-program",
        "preflight-report",
        "close-session",
    }

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase10-controls",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase10"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 10 controls",
            platform="local-fixture",
            source_reference="phase10",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id,
            class_keys=[_class_key_for("INJ-01")],
        )
        self.assertEqual(result["classes_completed"], 1)
        self.summary = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_rendered_actions_are_all_implemented(self) -> None:
        from research_core.app_pages import AppPages

        pages = AppPages(self.system, self.store)
        rendered: set[str] = set()
        page_bodies = [
            pages.overview(self.summary, csrf="c", session_id="s"),
            pages.engagements(
                csrf="c",
                session_id="s",
                engagement=self.summary["engagement"],
                rows=self.system["engagement_console"].visible_engagements(
                    self.system["identity_authority"].issue(
                        principal_id="p", role="APPROVER"
                    )
                ),
                current_id=self.engagement.engagement_id,
                can_switch=True,
            ),
            pages.governance(self.summary, csrf="c", session_id="s"),
            pages.operations(self.summary, csrf="c", session_id="s"),
        ]
        for body in page_bodies:
            rendered.update(
                re.findall(r'name="action" value="([^"]+)"', body)
            )
        self.assertTrue(rendered)
        self.assertEqual(rendered - self.HANDLED, set())

    def test_finding_and_evidence_pages_refuse_foreign_records(self) -> None:
        from research_core.app_pages import AppPages

        other = self.store.create_engagement(
            "phase10-controls-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="phase10"
                )
            ],
        )
        foreign_evidence, _ = self.system["evidence"].save(
            engagement_id=other.engagement_id,
            evidence_type="FOREIGN",
            raw_bytes=b"{}",
            metadata={},
        )
        foreign_finding = self.store.create_finding(
            other.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Foreign",
            vulnerability_class="INJECTION",
            impact="x",
        )
        pages = AppPages(self.system, self.store)
        with self.assertRaises(KeyError):
            pages.finding(
                self.summary,
                finding_id=str(foreign_finding["finding_id"]),
                session_id="s",
            )
        with self.assertRaises(KeyError):
            pages.evidence_detail(
                self.summary, evidence_id=str(foreign_evidence), session_id="s"
            )


class ConsoleMethodTests(unittest.TestCase):
    def setUp(self) -> None:
        import http.client  # noqa: F401
        import threading

        from research_core.web_ui import WebControlCenter

        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.system = build_mock_system(self.store, self.root)
        self.server = WebControlCenter(self.system, self.store).create_server(port=0)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def test_options_returns_allowed_methods_without_cors(self) -> None:
        import http.client

        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("OPTIONS", "/overview")
        response = connection.getresponse()
        body = response.read()
        connection.close()
        self.assertEqual(response.status, 204)
        self.assertIn("OPTIONS", response.getheader("Allow") or "")
        self.assertIsNone(response.getheader("Access-Control-Allow-Origin"))
        self.assertEqual(body, b"")


if __name__ == "__main__":
    unittest.main()
