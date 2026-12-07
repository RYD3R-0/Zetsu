"""Verification writers are gated; checkpoint signatures are keyed.

Two authorisation decisions are pinned here.

1. **Only verification engines may record a verification.** A finding reaches
   `CONFIRMED` on the strength of its latest verification, and `CONFIRMED` unlocks
   `REPORTABLE`. Before this gate, any caller holding a `Store` could mint that
   row, which made the provenance requirement decorative.
2. **Checkpoints are HMAC-signed under a dedicated local key**, while
   checkpoints written by the previous build (unkeyed SHA-256) stay readable so
   an upgrade does not strand local state. `require_authentic=True` refuses the
   legacy form for callers that want authorship proof.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from research_core.checkpoint import CheckpointService
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    VerificationWriteDenied,
    require_verification_writer,
    verification_writer,
)


class VerificationWriterGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "writer-gate",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id

    def _evidence(self) -> str:
        artifact = self.root / "evidence.json"
        artifact.write_text('{"fixture": true}', encoding="utf-8")
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        self.store.register_evidence(
            evidence_id="EV-WRITER",
            engagement_id=self.engagement_id,
            artifact_path=str(artifact),
            sha256=digest,
            byte_length=artifact.stat().st_size,
            evidence_type="TEST_ARTIFACT",
            metadata={},
        )
        return "EV-WRITER"

    def _finding(self) -> str:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Gate fixture",
            vulnerability_class="AZ-01",
            impact="fixture",
        )
        return str(finding["finding_id"])

    def test_direct_verification_write_is_refused(self) -> None:
        """The exact bypass this gate exists to close."""
        finding_id = self._finding()
        evidence = self._evidence()
        with self.assertRaises(VerificationWriteDenied):
            self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Minted without an engine.",
                evidence_ids=[evidence],
            )
        self.assertEqual(self.store.list_verifications(finding_id), [])

    def test_writer_scoped_write_is_allowed(self) -> None:
        finding_id = self._finding()
        evidence = self._evidence()
        with verification_writer(TEST_FIXTURE):
            record = self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Recorded inside a writer scope.",
                evidence_ids=[evidence],
            )
        self.assertEqual(str(record["outcome"]), "VERIFIED")

    def test_unknown_writer_identity_is_refused(self) -> None:
        with self.assertRaises(VerificationWriteDenied):
            with verification_writer("not-a-real-engine"):
                pass

    def test_absence_of_writer_is_an_error_not_a_default(self) -> None:
        self.assertIsNone(__import__(
            "research_core.verification_writer", fromlist=["x"]
        ).current_verification_writer())
        with self.assertRaises(VerificationWriteDenied):
            require_verification_writer()

    def test_confirmation_still_requires_a_verified_record(self) -> None:
        """Gating the writer must not remove the qualification guard."""
        finding_id = self._finding()
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "CONFIRMED")


class CheckpointSignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "checkpoint-signature",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = CheckpointService(self.store, self.system["evidence"])

    def test_new_checkpoint_is_hmac_signed_with_a_private_key(self) -> None:
        created = self.service.create(self.engagement_id)
        inspected = self.service.inspect(str(created.checkpoint_id))
        self.assertEqual(inspected["signature"], "HMAC-SHA256")
        self.assertIs(inspected["authentic"], True)
        key = self.root / "checkpoint-keys" / "checkpoint.key"
        self.assertTrue(key.exists(), "checkpoint key was not created")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_tampered_hmac_is_refused(self) -> None:
        created = self.service.create(self.engagement_id)
        stored = json.loads(
            str(self.store.get_checkpoint(str(created.checkpoint_id))["state_json"])
        )
        stored["tampered"] = True
        forged = self.store.create_checkpoint(self.engagement_id, state=stored)
        with self.assertRaises(ValueError) as caught:
            self.service.inspect(str(forged["checkpoint_id"]))
        self.assertIn("signature verification failed", str(caught.exception))

    def test_require_authentic_accepts_a_signed_checkpoint(self) -> None:
        created = self.service.create(self.engagement_id)
        self.service.restore_live_state(
            str(created.checkpoint_id), require_authentic=True
        )

    def _legacy_checkpoint(self) -> str:
        """Write a version-2 checkpoint the way the previous build did."""
        state = {"checkpoint_version": 2, "consumer_offsets": [], "tasks": []}
        core = {k: v for k, v in state.items() if k != "integrity_sha256"}
        state["integrity_sha256"] = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        created = self.store.create_checkpoint(self.engagement_id, state=state)
        return str(created["checkpoint_id"])

    def test_legacy_checkpoint_still_restores(self) -> None:
        """Upgrading must not hold the system back."""
        checkpoint_id = self._legacy_checkpoint()
        inspected = self.service.inspect(checkpoint_id)
        self.assertEqual(inspected["signature"], "LEGACY_SHA256")
        self.assertIs(inspected["authentic"], False)
        self.service.restore_live_state(checkpoint_id)

    def test_require_authentic_refuses_legacy(self) -> None:
        checkpoint_id = self._legacy_checkpoint()
        with self.assertRaises(ValueError) as caught:
            self.service.restore_live_state(
                checkpoint_id, require_authentic=True
            )
        self.assertIn("not HMAC-signed", str(caught.exception))

    def test_world_readable_key_file_is_refused(self) -> None:
        """A planted, world-readable key must not be silently accepted.

        Without this guard the key would be used and no test would notice: the
        mode assertion above only certifies the mode at creation time, which
        `os.open(..., 0o600)` supplies independently.
        """
        self.service.create(self.engagement_id)
        key = self.root / "checkpoint-keys" / "checkpoint.key"
        key.chmod(0o644)
        with self.assertRaises(PermissionError):
            CheckpointService(self.store, self.system["evidence"])

    def test_permissive_key_directory_is_refused(self) -> None:
        self.service.create(self.engagement_id)
        directory = self.root / "checkpoint-keys"
        directory.chmod(0o755)
        with self.assertRaises(PermissionError):
            CheckpointService(self.store, self.system["evidence"])

    def test_symlinked_key_file_is_refused(self) -> None:
        self.service.create(self.engagement_id)
        key = self.root / "checkpoint-keys" / "checkpoint.key"
        target = self.root / "elsewhere.key"
        target.write_bytes(key.read_bytes())
        target.chmod(0o600)
        key.unlink()
        key.symlink_to(target)
        with self.assertRaises(PermissionError):
            CheckpointService(self.store, self.system["evidence"])

    def _downgrade(self) -> str:
        """Take a real signed checkpoint and strip it back to version 2.

        This is the signature-stripping attack: the payload stays whatever the
        attacker wants, the HMAC is dropped, and the unkeyed legacy digest is
        recomputed. Both the original and the forgery are then compared by
        creation time.
        """
        created = self.service.create(self.engagement_id)
        state = json.loads(
            str(self.store.get_checkpoint(str(created.checkpoint_id))["state_json"])
        )
        state.pop("integrity_hmac", None)
        state.pop("digest_algorithm", None)
        state["checkpoint_version"] = 2
        core = {
            key: value
            for key, value in state.items()
            if key != "integrity_sha256"
        }
        state["integrity_sha256"] = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        forged = self.store.create_checkpoint(self.engagement_id, state=state)
        return str(forged["checkpoint_id"])

    def test_downgraded_checkpoint_is_refused_by_default(self) -> None:
        """Signature stripping must not pass the default path.

        The forgery is necessarily written *after* the signed epoch began, which
        is the property that distinguishes it from a genuinely old checkpoint.
        """
        forged = self._downgrade()
        with self.assertRaises(ValueError) as caught:
            self.service.restore_live_state(forged)
        self.assertIn("downgrade", str(caught.exception))

    def test_downgrade_can_be_forced_explicitly(self) -> None:
        """The escape hatch exists, but it has to be asked for."""
        forged = self._downgrade()
        self.service.restore_live_state(forged, require_authentic=False)

    def test_legacy_checkpoint_older_than_the_signed_epoch_still_restores(
        self,
    ) -> None:
        """A real pre-HMAC checkpoint must keep working after an upgrade."""
        legacy = self._legacy_checkpoint()
        self.service.create(self.engagement_id)  # starts the signed epoch
        self.service.restore_live_state(legacy)

    def test_corrupt_legacy_checkpoint_is_still_refused(self) -> None:
        state = {"checkpoint_version": 2, "consumer_offsets": [], "tasks": []}
        state["integrity_sha256"] = "0" * 64
        created = self.store.create_checkpoint(self.engagement_id, state=state)
        with self.assertRaises(ValueError):
            self.service.inspect(str(created["checkpoint_id"]))


class ConclusionVerificationWriterTests(unittest.TestCase):
    """`hypothesis_conclusion_verifications` is a second write path to CONFIRMED.

    The same reasoning that gates `create_verification` applies here: a CONFIRMED
    hypothesis is decided by reading the latest row from this table, so a caller
    that can mint one can conclude a hypothesis without running any deterministic
    check. Gating the writer and checking the provenance the query already
    fetches are two halves of the same fix.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "conclusion-writer",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        self.investigation_id = str(investigation["investigation_id"])

    def _hypothesis(self) -> dict:
        return self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=self.investigation_id,
            title="Conclusion writer fixture",
            claim="A synthetic claim",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )

    def _record(
        self,
        hypothesis: dict,
        *,
        outcome: str = "VERIFIED_POSITIVE",
        verifier_kind: str = "DETERMINISTIC_CLAIM_REVIEW",
        guarantee: str = "DETERMINISTIC_VALIDATION",
        scoped: bool = True,
    ) -> dict:
        arguments = dict(
            engagement_id=self.engagement_id,
            attempt_ids=[],
            scope={},
            evidence_mapping={},
            outcome=outcome,
            rationale="fixture",
            verifier_kind=verifier_kind,
            provider="local-claim-fixture",
            guarantee=guarantee,
        )
        if not scoped:
            return self.store.record_conclusion_verification(
                str(hypothesis["hypothesis_id"]), **arguments
            )
        with verification_writer(TEST_FIXTURE):
            return self.store.record_conclusion_verification(
                str(hypothesis["hypothesis_id"]), **arguments
            )

    def _conclude(self, hypothesis: dict) -> tuple[bool, dict]:
        return self.store.conclude_hypothesis(
            str(hypothesis["hypothesis_id"]),
            conclusion="CONFIRMED",
            rationale="fixture conclusion",
        )

    def test_direct_conclusion_verification_write_is_refused(self) -> None:
        hypothesis = self._hypothesis()
        with self.assertRaises(VerificationWriteDenied):
            self._record(hypothesis, scoped=False)
        self.assertEqual(
            self.store.list_conclusion_verifications(
                str(hypothesis["hypothesis_id"])
            ),
            [],
        )

    def test_writer_scoped_conclusion_verification_is_allowed(self) -> None:
        record = self._record(self._hypothesis())
        self.assertEqual(str(record["outcome"]), "VERIFIED_POSITIVE")

    def test_confirmed_rejects_a_self_asserted_verifier_kind(self) -> None:
        """The exact bypass: mint the row yourself, then conclude."""
        hypothesis = self._hypothesis()
        self._record(hypothesis, verifier_kind="SELF_ASSERTED")
        with self.assertRaises(ValueError) as caught:
            self._conclude(hypothesis)
        self.assertIn("deterministic", str(caught.exception))

    def test_confirmed_rejects_a_weaker_guarantee(self) -> None:
        hypothesis = self._hypothesis()
        self._record(hypothesis, guarantee="BEST_EFFORT")
        with self.assertRaises(ValueError) as caught:
            self._conclude(hypothesis)
        self.assertIn("deterministic", str(caught.exception))

    def test_confirmed_accepts_deterministic_provenance(self) -> None:
        hypothesis = self._hypothesis()
        self._record(hypothesis)
        changed, row = self._conclude(hypothesis)
        self.assertTrue(changed)
        self.assertEqual(row["conclusion"], "CONFIRMED")

    def test_disproven_still_requires_no_conclusion_verification(self) -> None:
        """The safe direction stays permissive by design."""
        hypothesis = self._hypothesis()
        changed, row = self.store.conclude_hypothesis(
            str(hypothesis["hypothesis_id"]),
            conclusion="DISPROVEN",
            rationale="fixture conclusion",
        )
        self.assertTrue(changed)
        self.assertEqual(row["conclusion"], "DISPROVEN")




class CheckpointPromotionTests(unittest.TestCase):
    """A checkpoint must not be able to promote a hypothesis to CONFIRMED.

    A checkpoint is a file the caller controls, not evidence. Restore writes
    `hypotheses.conclusion` directly, so without this guard a forged (or
    downgraded) checkpoint would bypass the DEF-059 provenance rule that
    `conclude_hypothesis` enforces.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "checkpoint-promotion",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        self.hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Promotion fixture",
            claim="A synthetic claim",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )
        self.service = CheckpointService(self.store, self.system["evidence"])

    def _state(self, checkpoint_id: str) -> dict:
        return json.loads(
            str(self.store.get_checkpoint(checkpoint_id)["state_json"])
        )

    def _as_legacy(self, state: dict) -> dict:
        """Strip the signature so `inspect` accepts the payload as version 2."""
        state = dict(state)
        state.pop("integrity_hmac", None)
        state.pop("digest_algorithm", None)
        state["checkpoint_version"] = 2
        core = {
            key: value
            for key, value in state.items()
            if key != "integrity_sha256"
        }
        state["integrity_sha256"] = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return state

    def _forge_conclusion(self, conclusion: str, lifecycle: str) -> str:
        created = self.service.create(self.engagement_id)
        state = self._state(str(created.checkpoint_id))
        for entry in state["hypotheses"]:
            if entry["hypothesis_id"] == str(self.hypothesis["hypothesis_id"]):
                entry["conclusion"] = conclusion
                entry["lifecycle"] = lifecycle
        forged = self.store.create_checkpoint(
            self.engagement_id, state=self._as_legacy(state)
        )
        return str(forged["checkpoint_id"])

    def test_restore_cannot_promote_a_hypothesis_to_confirmed(self) -> None:
        forged = self._forge_conclusion("CONFIRMED", "CONCLUDED")
        with self.assertRaises(ValueError) as caught:
            self.service.restore_live_state(forged, require_authentic=False)
        self.assertIn("promote", str(caught.exception))
        self.assertEqual(
            self.store.get_hypothesis(str(self.hypothesis["hypothesis_id"]))[
                "conclusion"
            ],
            "UNRESOLVED",
        )

    def test_restoring_an_already_confirmed_hypothesis_is_idempotent(self) -> None:
        """A genuine restore of a real CONFIRMED row must keep working."""
        hypothesis_id = str(self.hypothesis["hypothesis_id"])
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="VERIFIED_POSITIVE",
                rationale="fixture",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
                guarantee="DETERMINISTIC_VALIDATION",
            )
        self.store.conclude_hypothesis(
            hypothesis_id,
            conclusion="CONFIRMED",
            rationale="fixture conclusion",
        )
        created = self.service.create(self.engagement_id)
        self.service.restore_live_state(str(created.checkpoint_id))

    def test_a_version_two_label_carrying_v3_fields_is_refused(self) -> None:
        """The cheap half of downgrade detection: a real v2 file had no HMAC."""
        created = self.service.create(self.engagement_id)
        state = self._state(str(created.checkpoint_id))
        state["checkpoint_version"] = 2  # keep integrity_hmac and digest_algorithm
        forged = self.store.create_checkpoint(self.engagement_id, state=state)
        with self.assertRaises(ValueError) as caught:
            self.service.inspect(str(forged["checkpoint_id"]))
        self.assertIn("downgrade", str(caught.exception))


    def test_a_stale_verification_cannot_confirm_a_revised_claim(self) -> None:
        """A verification is bound to the claim content it was recorded for.

        The binding is written at verification time and must also be enforced at
        promotion time; otherwise a claim revision leaves the old verification
        valid and confirms a claim nobody tested.
        """
        hypothesis_id = str(self.hypothesis["hypothesis_id"])
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="VERIFIED_POSITIVE",
                rationale="fixture",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
                guarantee="DETERMINISTIC_VALIDATION",
            )
        self.store.update_hypothesis(
            hypothesis_id,
            claim="A materially different claim",
            rationale="fixture revision",
        )
        with self.assertRaises(ValueError) as caught:
            self.store.conclude_hypothesis(
                hypothesis_id,
                conclusion="CONFIRMED",
                rationale="fixture conclusion",
            )
        self.assertIn("current claim", str(caught.exception))

    def test_restore_also_rejects_a_stale_verification(self) -> None:
        hypothesis_id = str(self.hypothesis["hypothesis_id"])
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="VERIFIED_POSITIVE",
                rationale="fixture",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
                guarantee="DETERMINISTIC_VALIDATION",
            )
        self.store.update_hypothesis(
            hypothesis_id,
            claim="A materially different claim",
            rationale="fixture revision",
        )
        forged = self._forge_conclusion("CONFIRMED", "CONCLUDED")
        with self.assertRaises(ValueError) as caught:
            self.service.restore_live_state(forged, require_authentic=False)
        self.assertIn("current claim", str(caught.exception))

    def test_deleting_signed_rows_does_not_reopen_the_unsigned_era(self) -> None:
        """The marker is what makes the epoch durable.

        Without it, removing every signed checkpoint makes `_signed_epoch`
        return None, and the permissive branch would accept a rewritten v2.
        """
        forged = self._forge_conclusion("UNRESOLVED", "READY_FOR_TESTING")
        signed = [
            str(row["checkpoint_id"])
            for row in self.store.list_checkpoints(self.engagement_id)
            if int(
                json.loads(str(row["state_json"])).get("checkpoint_version", 0)
            )
            == 3
        ]
        self.assertEqual(len(signed), 1, "expected exactly one signed checkpoint")
        with self.store._connect(immediate=True) as connection:
            for checkpoint_id in signed:
                connection.execute(
                    "DELETE FROM checkpoints WHERE checkpoint_id = ?",
                    (checkpoint_id,),
                )
        self.assertTrue(
            (self.root / "checkpoint-keys" / "signed-epoch").exists(),
            "signed-epoch marker was not written",
        )
        with self.assertRaises(ValueError) as caught:
            self.service.restore_live_state(forged)
        self.assertIn("downgrade", str(caught.exception))



class CheckpointCliErrorTests(unittest.TestCase):
    """A refused checkpoint must read as a refusal, not as an internal fault.

    `checkpoints inspect` verifies the signature, so a tampered checkpoint raises
    inside the command. Letting that escape printed a traceback and exited 1,
    which is indistinguishable from a crash; the CLI convention is a JSON error
    document and a non-zero status.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "cli-refusal",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = CheckpointService(self.store, self.system["evidence"])

    def test_tampered_checkpoint_reports_a_structured_error(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from research_core.cli import main

        created = self.service.create(self.engagement_id)
        checkpoint_id = str(created.checkpoint_id)
        state = json.loads(
            str(self.store.get_checkpoint(checkpoint_id)["state_json"])
        )
        state["tampered"] = True
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE checkpoints SET state_json = ? WHERE checkpoint_id = ?",
                (json.dumps(state), checkpoint_id),
            )
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(
                [
                    "checkpoints",
                    "inspect",
                    checkpoint_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("error", json.loads(out.getvalue()))
        self.assertIn("signature", out.getvalue())
        self.assertIn("error:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

if __name__ == "__main__":
    unittest.main()

    unittest.main()
