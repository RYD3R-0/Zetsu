"""Finding qualification is a guarded lifecycle, not a free-text field.

Before this guard existed, ``Store.set_finding_qualification`` accepted any
string in any order, so a finding could be driven
``NOT_EXPLOITABLE -> CONFIRMED -> REPORTABLE`` with zero verification records
and zero critic reviews. Leads and hypotheses in the same store were already
guarded; findings were the exception.

These tests lock the guard in place and, more importantly, lock the *honesty
property* it protects: a bare status write can never make a finding reportable.

Architecture decision D11: shared structured knowledge/events, an independent
Critic, and separate deterministic verification.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.entities import FindingQualification
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


_CAUTIONARY = {
    FindingQualification.NOT_EXPLOITABLE.value,
    FindingQualification.NOT_REPORTABLE.value,
    FindingQualification.UNRESOLVED.value,
}


class FindingQualificationTransitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(name="Qualification guard")
        self.engagement_id = engagement.engagement_id
        self._evidence_ids: list[str] = []

    def _finding(self) -> str:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Guard fixture finding",
            vulnerability_class="AZ-01",
            impact="fixture impact",
        )
        return str(finding["finding_id"])

    def _qualification(self, finding_id: str) -> str:
        record = self.store.get_finding(finding_id)
        assert record is not None
        return str(record["qualification"])

    def _evidence(self, label: str = "guard-evidence") -> str:
        """Register a real, hashed Evidence artifact for this Engagement.

        ``CONFIRMED`` now requires a verification backed by Evidence, so a test
        that intends to reach it must produce genuine evidence rather than an
        empty citation list.
        """
        import hashlib

        evidence_id = f"EV-{label}-{len(self._evidence_ids)}"
        artifact = self.root / f"{evidence_id}.json"
        artifact.write_text('{"fixture": true}', encoding="utf-8")
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        self.store.register_evidence(
            evidence_id=evidence_id,
            engagement_id=self.engagement_id,
            artifact_path=str(artifact),
            sha256=digest,
            byte_length=artifact.stat().st_size,
            evidence_type="TEST_ARTIFACT",
            metadata={"label": label},
        )
        self._evidence_ids.append(evidence_id)
        return evidence_id

    def _verify(self, finding_id: str, outcome: str = "VERIFIED") -> str:
        """Record a real verification row; CONFIRMED now requires one."""
        with verification_writer(TEST_FIXTURE):
            record = self.store.create_verification(
                finding_id,
                outcome=outcome,
                rationale=f"Fixture verification with outcome {outcome}.",
                evidence_ids=[self._evidence(f"verify-{outcome.lower()}")],
            )
        return str(record["verification_id"])

    def _confirmed(self, finding_id: str) -> None:
        """Move a finding to CONFIRMED through the verified path."""
        self._verify(finding_id)
        self.store.set_finding_qualification(
            finding_id, FindingQualification.CONFIRMED.value
        )

    def _reportable(self, finding_id: str) -> None:
        self._confirmed(finding_id)
        self.store.set_finding_qualification(
            finding_id, FindingQualification.REPORTABLE.value
        )

    def _change_events(self, finding_id: str) -> list[dict]:
        # Self-transitions are recorded under a distinct event type so they do
        # not count as a downgrade for the freshness rule (a no-op must not
        # invalidate a fresh verification). Both types are audited and both are
        # returned here.
        events = [
            event
            for event in self.store.list_events(self.engagement_id)
            if str(event["event_type"])
            in {
                "FINDING_QUALIFICATION_CHANGED",
                "FINDING_QUALIFICATION_CONFIRMED_UNCHANGED",
            }
        ]
        parsed = []
        for event in events:
            payload = json.loads(str(event["details_json"]))
            if str(payload.get("finding_id")) == finding_id:
                parsed.append(payload)
        return parsed

    # -- the exact hole that was proven -------------------------------------

    def test_bare_label_cannot_make_a_finding_reportable(self) -> None:
        """The original defect: CANDIDATE -> REPORTABLE with no verification."""
        finding_id = self._finding()
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "REPORTABLE")
        self.assertEqual(
            self._qualification(finding_id),
            "CANDIDATE",
            "a refused transition must not change the stored value",
        )

    def test_unknown_value_is_refused(self) -> None:
        finding_id = self._finding()
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "TOTALLY_MADE_UP")
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")

    # -- the legitimate forward path still works ----------------------------

    def test_confirm_then_report_is_allowed(self) -> None:
        finding_id = self._finding()
        self._verify(finding_id)
        self.store.set_finding_qualification(
            finding_id, FindingQualification.CONFIRMED.value
        )
        self.assertEqual(self._qualification(finding_id), "CONFIRMED")
        self.store.set_finding_qualification(
            finding_id, FindingQualification.REPORTABLE.value
        )
        self.assertEqual(self._qualification(finding_id), "REPORTABLE")

    # -- cautionary states are terminal for upgrades, unless re-tested ------

    def test_refuted_finding_cannot_be_upgraded_in_one_step(self) -> None:
        finding_id = self._finding()
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self._qualification(finding_id), "NOT_EXPLOITABLE")

    def test_refuted_finding_can_be_retested_through_unresolved(self) -> None:
        """A real re-test passes through UNRESOLVED, which forces new evidence."""
        finding_id = self._finding()
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        self.store.set_finding_qualification(finding_id, "UNRESOLVED")
        self._verify(finding_id)
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.store.set_finding_qualification(finding_id, "REPORTABLE")
        self.assertEqual(self._qualification(finding_id), "REPORTABLE")

    def test_cautionary_targets_are_reachable_from_every_state(self) -> None:
        """Losing confidence must never be blocked by the guard."""
        for target in ("NOT_EXPLOITABLE", "NOT_REPORTABLE", "UNRESOLVED"):
            with self.subTest(from_state="REPORTABLE", target=target):
                finding_id = self._finding()
                self._reportable(finding_id)
                self.store.set_finding_qualification(finding_id, target)
                self.assertEqual(self._qualification(finding_id), target)

    # -- reopening and re-confirmation --------------------------------------

    def test_reportable_finding_can_be_reopened(self) -> None:
        finding_id = self._finding()
        self._reportable(finding_id)
        self.store.set_finding_qualification(finding_id, "CANDIDATE")
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")

    def test_reportable_finding_can_be_reconfirmed_by_chain_verification(
        self,
    ) -> None:
        """``ChainVerificationService`` re-confirms findings already reported."""
        finding_id = self._finding()
        self._reportable(finding_id)
        self._verify(finding_id)
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self._qualification(finding_id), "CONFIRMED")

    # -- self transitions and event recording ------------------------------

    def test_self_transition_is_a_recorded_no_op(self) -> None:
        finding_id = self._finding()
        before = len(self._change_events(finding_id))
        self.store.set_finding_qualification(finding_id, "CANDIDATE")
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")
        after = len(self._change_events(finding_id))
        self.assertEqual(
            after,
            before + 1,
            "a self transition must still append a change event",
        )

    def test_reason_is_recorded_when_supplied(self) -> None:
        finding_id = self._finding()
        self.store.set_finding_qualification(
            finding_id, "UNRESOLVED", reason="evidence expired"
        )
        events = self._change_events(finding_id)
        self.assertEqual(events[-1]["reason"], "evidence expired")

    def test_reason_is_absent_when_not_supplied(self) -> None:
        """Existing event payloads must stay byte-identical for old callers."""
        finding_id = self._finding()
        self.store.set_finding_qualification(finding_id, "UNRESOLVED")
        events = self._change_events(finding_id)
        self.assertNotIn("reason", events[-1])

    def test_every_refused_transition_leaves_state_untouched(self) -> None:
        allowed = {
            "CANDIDATE": {"REPORTABLE"},
            "NOT_EXPLOITABLE": {"CONFIRMED"},
            "NOT_REPORTABLE": {"CONFIRMED"},
        }
        for start, forbidden in allowed.items():
            for target in forbidden:
                with self.subTest(start=start, target=target):
                    finding_id = self._finding()
                    path_to = {
                        "CANDIDATE": [],
                        "NOT_EXPLOITABLE": ["NOT_EXPLOITABLE"],
                        "NOT_REPORTABLE": ["NOT_REPORTABLE"],
                    }[start]
                    for step in path_to:
                        self.store.set_finding_qualification(finding_id, step)
                    with self.assertRaises(ValueError):
                        self.store.set_finding_qualification(finding_id, target)
                    self.assertEqual(self._qualification(finding_id), start)


    # -- CONFIRMED requires a real verification record ----------------------

    def test_confirmed_requires_a_verification_record(self) -> None:
        """The transition guard must not become a shortcut past verification."""
        finding_id = self._finding()
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("no verification record exists", str(caught.exception))
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")

    def test_confirmed_requires_a_verified_latest_outcome(self) -> None:
        finding_id = self._finding()
        self._verify(finding_id, outcome="NOT_VERIFIED")
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("NOT_VERIFIED", str(caught.exception))
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")

    def test_older_verified_record_does_not_permit_confirmation(self) -> None:
        """Only the latest verification is authoritative, matching reporting.py."""
        finding_id = self._finding()
        self._verify(finding_id, outcome="VERIFIED")
        self._verify(finding_id, outcome="NOT_VERIFIED")
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")

    def test_confirmed_self_transition_needs_no_reverification(self) -> None:
        finding_id = self._finding()
        self._confirmed(finding_id)
        self.assertEqual(self._qualification(finding_id), "CONFIRMED")
        # Still CONFIRMED, and no second verification is required.
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self._qualification(finding_id), "CONFIRMED")

    def test_confirmed_finding_can_be_reported_once_verified(self) -> None:
        finding_id = self._finding()
        self._confirmed(finding_id)
        self.store.set_finding_qualification(finding_id, "REPORTABLE")
        self.assertEqual(self._qualification(finding_id), "REPORTABLE")


    # -- the CONFIRMED precondition must not be forgeable -------------------

    def test_evidence_free_verification_cannot_confirm(self) -> None:
        """A bare outcome string is not a verification (review finding)."""
        finding_id = self._finding()
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Forge attempt with no Evidence.",
                evidence_ids=[],
            )
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("cites no Evidence", str(caught.exception))
        self.assertEqual(self._qualification(finding_id), "CANDIDATE")

    def test_non_deterministic_provenance_cannot_confirm(self) -> None:
        """Only the local deterministic verifier may back CONFIRMED."""
        finding_id = self._finding()
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Model-authored verdict.",
                evidence_ids=[self._evidence("model")],
                verifier_kind="MODEL",
                provider="some-model",
                guarantee="NONE",
            )
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("deterministic verification provenance", str(caught.exception))

    def test_stale_verification_cannot_reconfirm_after_downgrade(self) -> None:
        """Recovery from a refuted state needs a NEW verification, not the old one.

        Verify -> confirm -> downgrade to NOT_EXPLOITABLE -> re-confirm with the
        pre-existing VERIFIED row must be refused; a refutation that could be
        undone by a stale record would make the downgrade meaningless.
        """
        finding_id = self._finding()
        self._confirmed(finding_id)
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("newer than the", str(caught.exception))
        self.assertEqual(self._qualification(finding_id), "NOT_EXPLOITABLE")

    def test_fresh_verification_allows_recovery(self) -> None:
        """The complement: a genuinely new verification does permit recovery,
        so re-testing a refuted finding is still possible."""
        finding_id = self._finding()
        self._confirmed(finding_id)
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        self._verify(finding_id, outcome="VERIFIED")  # newer than the downgrade
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self._qualification(finding_id), "CONFIRMED")

    def test_reportable_is_unreachable_without_confirmed_from_every_state(
        self,
    ) -> None:
        """Table-wide: REPORTABLE is admissible only from CONFIRMED or itself."""
        from research_core.research_store import (
            _ALLOWED_FINDING_QUALIFICATION_TRANSITIONS,
        )

        reportable = FindingQualification.REPORTABLE.value
        for source, allowed in _ALLOWED_FINDING_QUALIFICATION_TRANSITIONS.items():
            with self.subTest(source=source):
                if source in {FindingQualification.CONFIRMED.value, reportable}:
                    self.assertIn(reportable, allowed)
                else:
                    self.assertNotIn(
                        reportable,
                        allowed,
                        f"{source} must not be able to reach REPORTABLE directly",
                    )

    def test_cautionary_targets_reachable_from_every_state(self) -> None:
        """Table-wide: losing confidence is never blocked, from any state."""
        from research_core.research_store import (
            _ALLOWED_FINDING_QUALIFICATION_TRANSITIONS,
        )

        for source, allowed in _ALLOWED_FINDING_QUALIFICATION_TRANSITIONS.items():
            for cautionary in sorted(_CAUTIONARY):
                with self.subTest(source=source, target=cautionary):
                    self.assertIn(
                        cautionary,
                        allowed,
                        f"{source} -> {cautionary} must be permitted",
                    )


    def test_every_deterministic_verifier_can_back_confirmed(self) -> None:
        """All three local verifiers legitimately write CONFIRMED.

        The first version of this guard allow-listed a single verifier name and
        therefore rejected the chain verifier, which is deterministic but has a
        different identity. That was a real regression caught by
        `test_chain_verification_requires_evidence_for_each_step`.
        """
        from research_core.research_store import _DETERMINISTIC_VERIFIERS

        self.assertEqual(
            _DETERMINISTIC_VERIFIERS,
            {
                "DETERMINISTIC_ENGINE",
                "DETERMINISTIC_CHAIN_ENGINE",
                "DETERMINISTIC_CLAIM_REVIEW",
            },
            "the deterministic verifier set changed; confirm the new identity is "
            "local deterministic code before adding it",
        )
        for verifier_kind in sorted(_DETERMINISTIC_VERIFIERS):
            with self.subTest(verifier_kind=verifier_kind):
                finding_id = self._finding()
                with verification_writer(TEST_FIXTURE):
                                    self.store.create_verification(
                        finding_id,
                        outcome="VERIFIED",
                        rationale=f"Verification by {verifier_kind}.",
                        evidence_ids=[self._evidence(verifier_kind.lower())],
                        verifier_kind=verifier_kind,
                        provider="local-fixture",
                        guarantee="DETERMINISTIC_VALIDATION",
                    )
                self.store.set_finding_qualification(finding_id, "CONFIRMED")
                self.assertEqual(self._qualification(finding_id), "CONFIRMED")

    def test_non_deterministic_guarantee_cannot_confirm(self) -> None:
        finding_id = self._finding()
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Asserted without a deterministic guarantee.",
                evidence_ids=[self._evidence("no-guarantee")],
                verifier_kind="DETERMINISTIC_ENGINE",
                provider="local-verification-engine",
                guarantee="NO_GUARANTEE",
            )
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("deterministic verification provenance", str(caught.exception))


    def test_stale_verification_cannot_be_laundered_through_other_states(
        self,
    ) -> None:
        """Freshness is a property of history, not of the current state.

        A first version of the rule only applied when the *current* state was
        cautionary, so
        ``NOT_EXPLOITABLE -> UNRESOLVED -> EXPLOITABLE -> CONFIRMED`` laundered a
        stale verification past it: the final hop starts from a non-cautionary
        state. This is that exact sequence.
        """
        finding_id = self._finding()
        self._confirmed(finding_id)
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        self.store.set_finding_qualification(finding_id, "UNRESOLVED")
        self.store.set_finding_qualification(finding_id, "EXPLOITABLE")
        with self.assertRaises(ValueError) as caught:
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertIn("newer than the most recent downgrade", str(caught.exception))
        self.assertEqual(self._qualification(finding_id), "EXPLOITABLE")

    def test_laundering_blocked_from_confirmed_through_candidate(self) -> None:
        """The other laundering route: REPORTABLE -> CANDIDATE -> CONFIRMED."""
        finding_id = self._finding()
        self._reportable(finding_id)
        self.store.set_finding_qualification(finding_id, "CANDIDATE")
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        self.store.set_finding_qualification(finding_id, "UNRESOLVED")
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "CONFIRMED")


    def test_noop_self_transition_does_not_invalidate_a_fresh_verification(
        self,
    ) -> None:
        """A no-op must not count as a downgrade.

        Self-transitions are recorded (they are audited) but they must not
        refresh the "most recent downgrade" watermark, or a harmless no-op would
        make a genuinely new verification look stale.
        """
        finding_id = self._finding()
        self.store.set_finding_qualification(finding_id, "UNRESOLVED")
        self._verify(finding_id, outcome="VERIFIED")  # newer than the downgrade
        # A no-op while already UNRESOLVED must not reset the watermark.
        self.store.set_finding_qualification(finding_id, "UNRESOLVED")
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self._qualification(finding_id), "CONFIRMED")


if __name__ == "__main__":
    unittest.main()
