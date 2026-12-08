"""DEF-060 closed: the remaining free-text lifecycle columns are vocabularies.

Seven store methods accepted any string for a status or state column. Each was a
lifecycle value read elsewhere as "one of the known states", so an invented value
was stored successfully and then read as "not currently in the state we expected"
-- a silent divergence rather than an error.

These tests pin both halves of the fix: a bogus value is refused, and every value
the code actually writes still passes. The second half matters more, because a
vocabulary that is too narrow breaks real paths and the first draft of this check
in an earlier pass did exactly that.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.store import Store


class LifecycleVocabularyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "lifecycle-vocab",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id

    # -- refusal -----------------------------------------------------------
    def test_a_bogus_crawl_page_state_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self.store.add_crawl_page(
                self.engagement_id,
                session_id="s",
                url="https://app.example.test/x",
                depth=0,
                account_context="anonymous",
                state="TOTALLY_BOGUS",
                forms=[],
                discovered_from="",
            )
        self.assertIn("crawl page state", str(caught.exception))

    def test_a_bogus_discovery_state_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.add_discovery_record(
                self.engagement_id,
                host="app.example.test",
                base_domain="example.test",
                state="TOTALLY_BOGUS",
                resolution_ip=None,
                authorization_transfers=False,
                indicator=None,
            )

    def test_a_bogus_campaign_loop_state_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.create_campaign_loop(
                self.engagement_id, state="TOTALLY_BOGUS", budget={}
            )

    def test_a_bogus_task_attempt_state_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.record_task_attempt(
                "task-id",
                engagement_id=self.engagement_id,
                attempt_no=1,
                state="TOTALLY_BOGUS",
                reason="fixture",
            )

    def test_a_bogus_report_outcome_status_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.create_report_outcome(
                "report-id",
                status="TOTALLY_BOGUS",
                triager_message="",
                analysis="fixture",
            )

    # -- the other half: real values still work ----------------------------
    def test_every_real_crawl_page_state_is_accepted(self) -> None:
        """A vocabulary that rejects a legitimate value is worse than none."""
        session = self.store.create_browser_session(
            self.engagement_id, label="vocabulary"
        )
        for index, state in enumerate(("VISITED", "FAILED", "SKIPPED", "PENDING")):
            created = self.store.add_crawl_page(
                self.engagement_id,
                session_id=str(session["session_id"]),
                url=f"https://app.example.test/{index}",
                depth=0,
                account_context="anonymous",
                state=state,
                forms=[],
                discovered_from="",
            )
            self.assertEqual(str(created["state"]), state)

    def test_every_real_discovery_state_is_accepted(self) -> None:
        for index, state in enumerate(("IN_SCOPE", "OUT_OF_SCOPE", "UNRESOLVED")):
            created = self.store.add_discovery_record(
                self.engagement_id,
                host=f"h{index}.example.test",
                base_domain="example.test",
                state=state,
                resolution_ip=None,
                authorization_transfers=False,
                indicator=None,
            )
            self.assertEqual(str(created["state"]), state)

    def test_every_real_campaign_loop_state_is_accepted(self) -> None:
        for state in (
            "ACTIVE",
            "PAUSED_BY_RESEARCHER",
            "STOPPED_BY_RESEARCHER",
            "AWAITING_RESEARCHER",
            "STOPPED",
        ):
            created = self.store.create_campaign_loop(
                self.engagement_id, state=state, budget={}
            )
            self.assertEqual(str(created["state"]), state)

    def test_every_real_task_attempt_state_is_accepted(self) -> None:
        for index, state in enumerate(
            ("READY", "RUNNING", "COMPLETED", "FAILED", "BLOCKED")
        ):
            # A real queued task, because the attempt row has a foreign key.
            task = self.store.create_agent_task(
                self.engagement_id,
                role="EXECUTION",
                task_type=f"vocab-{index}",
                task_input={},
            )
            created = self.store.record_task_attempt(
                str(task["task_id"]),
                engagement_id=self.engagement_id,
                attempt_no=1,
                state=state,
                reason="fixture",
            )
            self.assertEqual(str(created["state"]), state)

    def test_every_real_report_outcome_status_is_accepted(self) -> None:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Vocabulary fixture",
            vulnerability_class="AZ-01",
            impact="Synthetic fixture.",
        )
        for index, status in enumerate(
            (
                "DUPLICATE",
                "INSUFFICIENT_POC",
                "MISSING_PRECONDITIONS",
                "MISSING_REPRODUCTION",
                "NOT_APPLICABLE",
                "OUT_OF_SCOPE",
                "PROGRAM_REQUIREMENT_FAILURE",
                "REPRODUCIBILITY_FAILURE",
                "SEVERITY_DISAGREEMENT",
                "UNSUPPORTED_CLAIMS",
                "WEAK_IMPACT",
                "UNCATEGORIZED",
            )
        ):
            report = self.store.create_report(
                self.engagement_id,
                finding_id=str(finding["finding_id"]),
                title=f"Vocabulary report {index}",
                body_markdown="# Report\n\nVocabulary fixture.",
            )
            created = self.store.create_report_outcome(
                str(report["report_id"]),
                status=status,
                triager_message="fixture",
                analysis="fixture",
            )
            self.assertEqual(str(created["status"]), status)

    def test_the_confidence_guard_permits_none(self) -> None:
        """`confidence` is Optional; None means "leave it alone", not "invalid".

        This is a regression test for a guard that was too strict: the first
        version rejected None and broke a real knowledge update. An optional
        parameter must not be validated as though it were required.
        """
        from research_core.learning import LearningSystem

        system = LearningSystem(self.store)
        item = system.record(
            layer="LESSONS",
            title="Vocabulary confidence fixture",
            body="Observed a boundary failure in the fixture.",
            provenance="test",
            applicability="fixture",
            confidence="MEDIUM",
            engagement_id=self.engagement_id,
        )
        # A title-only update supplies no confidence and must succeed.
        updated = system.update(
            str(item["knowledge_id"]),
            title="Renamed without touching confidence",
            reason="Title-only update.",
        )
        self.assertEqual(updated["confidence"], "MEDIUM")

    def test_every_status_the_codebase_writes_is_accepted(self) -> None:
        """Derive the vocabulary from real call sites, not from an inventory.

        The first version of the report-outcome set was built by reading the
        module and missed `REJECTED`, which `learning.record_outcome` genuinely
        writes. Scanning the source for the literals is what makes this test
        catch that class of omission.
        """
        import re
        from pathlib import Path

        # Scope the scan to call sites of *this* method. A repo-wide scan for
        # `status="..."` collects every table's vocabulary and proves nothing
        # about this guard -- the first version of this test did exactly that.
        root = Path(__file__).resolve().parents[1]
        written: set[str] = set()
        for path in list((root / "src/research_core").glob("*.py")) + list(
            (root / "tests").glob("*.py")
        ):
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in re.finditer(
                r"record_outcome\(([^)]*)\)", text, re.S
            ):
                written.update(
                    re.findall(r'status="([A-Z][A-Z_]{3,})"', match.group(1))
                )
        self.assertTrue(
            written, "no record_outcome call sites were found; the scan is wrong"
        )
        from research_core.research_store import _REPORT_OUTCOME_STATUSES

        missing = sorted(written - _REPORT_OUTCOME_STATUSES)
        self.assertEqual(
            missing,
            [],
            f"statuses passed to record_outcome but refused by the guard: {missing}",
        )

    def test_a_recon_run_cannot_be_completed_twice(self) -> None:
        """Completing is a once-only transition, not an update."""
        run = self.store.create_recon_run(self.engagement_id, depth="QUICK")
        run_id = str(run["recon_run_id"])
        self.store.complete_recon_run(run_id, coverage={})
        with self.assertRaises(ValueError) as caught:
            self.store.complete_recon_run(run_id, coverage={})
        self.assertIn("RUNNING", str(caught.exception))

    def test_a_notification_acknowledgement_is_idempotent_for_one_identity(
        self,
    ) -> None:
        """Retrying is normal; a different person overwriting is not."""
        record = self.store.create_notification(
            self.engagement_id,
            event_type="TEST",
            title="Acknowledgement fixture",
            body="fixture",
            severity="INFO",
        )
        notification_id = str(record["notification_id"])
        first = self.store.acknowledge_notification(
            notification_id, acknowledged_by="researcher-1"
        )
        again = self.store.acknowledge_notification(
            notification_id, acknowledged_by="researcher-1"
        )
        self.assertEqual(first["acknowledged_by"], "researcher-1")
        self.assertEqual(again["acknowledged_by"], "researcher-1")
        with self.assertRaises(ValueError) as caught:
            self.store.acknowledge_notification(
                notification_id, acknowledged_by="someone-else"
            )
        self.assertIn("different identity", str(caught.exception))

    # -- the metaclass of the defect ---------------------------------------
    def test_the_refusal_message_names_the_offending_value(self) -> None:
        """A refusal must say what was rejected, not just that it was."""
        with self.assertRaises(ValueError) as caught:
            self.store.create_campaign_loop(
                self.engagement_id, state="ALMOST_RUNNING", budget={}
            )
        self.assertIn("ALMOST_RUNNING", str(caught.exception))


if __name__ == "__main__":
    unittest.main()


class SandboxEffectClassTests(unittest.TestCase):
    """The sandbox executes read-only mock operations, and must say so.

    `_ALLOWED_METHODS` includes POST/PUT/PATCH/DELETE so a mock handler can
    *simulate* them, but the runtime itself performs read-only work. Checking only
    the method left a caller able to declare `operation_class=READ_ONLY` while
    sending DELETE, or to declare STATE_CHANGING and be accepted — the two
    dimensions disagreed. The class is now refused.
    """

    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.store import Store

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "sandbox-class",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.sandbox = build_mock_system(self.store, root)["sandbox_runtime"]

    def _intent(self, operation_class):
        from research_core.domain import OperationIntent

        return OperationIntent(
            engagement_id=self.engagement_id,
            method="GET",
            url="https://app.example.test/api/accounts/1",
            operation_class=operation_class,
            purpose="sandbox class fixture",
        )

    def test_a_read_only_intent_runs(self) -> None:
        from research_core.dispatch import dispatch_grant
        from research_core.domain import OperationClass

        with dispatch_grant("test"):
            exchange = self.sandbox.execute(self._intent(OperationClass.READ_ONLY))
        self.assertIsNotNone(exchange)

    def test_a_state_changing_intent_is_refused(self) -> None:
        from research_core.dispatch import dispatch_grant
        from research_core.domain import OperationClass
        from research_core.sandbox import SandboxUnavailable

        with self.assertRaises(SandboxUnavailable) as caught:
            with dispatch_grant("test"):
                self.sandbox.execute(self._intent(OperationClass.STATE_CHANGING))
        self.assertIn("read-only", str(caught.exception))
