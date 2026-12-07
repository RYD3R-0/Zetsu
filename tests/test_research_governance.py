"""Governed external research: sanitisation, trust, and knowledge promotion (DDR-03).

The decision is a governed learning capability, not web access. These tests pin
the four properties that make it safe to build the machinery while egress stays
disabled:

1. **Sanitisation fails closed.** Unclassifiable or engagement-specific content is
   refused, not best-effort rewritten.
2. **External research is off, and the off state is enforced** rather than
   documented.
3. **Knowledge starts untrusted and only an APPROVER promotes it.** A consumer
   cannot launder trust by reading it.
4. **Research knowledge is never engagement Evidence**, at any stage.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.research_governance import (
    EXTERNAL_RESEARCH_ENABLED,
    KnowledgeStage,
    ResearchGovernance,
    ResearchRefused,
    SanitisationGate,
    SanitisationRefused,
    SourceTrust,
    knowledge_is_usable_as_evidence,
)
from research_core.store import Store


class SanitisationGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = SanitisationGate(deny_terms=("acme-internal", "tenant-42"))

    def test_plain_technical_text_passes(self) -> None:
        payload = self.gate.sanitise("Compare object ownership across principals.")
        self.assertIn("ownership", payload.text)
        self.assertEqual(payload.redactions, ())

    def test_an_email_is_redacted(self) -> None:
        payload = self.gate.sanitise("Contact analyst@example.test for access.")
        self.assertNotIn("analyst@example.test", payload.text)
        self.assertIn("EMAIL", " ".join(payload.redactions))

    def test_an_ip_address_is_redacted(self) -> None:
        payload = self.gate.sanitise("The host 203.0.113.42 returned 200.")
        self.assertNotIn("203.0.113.42", payload.text)

    def test_a_jwt_is_redacted(self) -> None:
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
        payload = self.gate.sanitise(f"Authorization: Bearer {token}")
        self.assertNotIn(token, payload.text)

    def test_a_credential_assignment_is_redacted(self) -> None:
        payload = self.gate.sanitise("password=hunter2hunter2")
        self.assertNotIn("hunter2hunter2", payload.text)

    def test_a_query_string_is_stripped_but_the_host_kept(self) -> None:
        payload = self.gate.sanitise(
            "See https://docs.example.test/guide?tenant=acme&id=99 for details."
        )
        self.assertIn("docs.example.test/guide", payload.text)
        self.assertNotIn("tenant=acme", payload.text)

    def test_an_engagement_identifier_is_a_refusal(self) -> None:
        with self.assertRaises(SanitisationRefused):
            self.gate.sanitise("This affects the acme-internal billing flow.")

    def test_a_recognised_credential_is_redacted_not_passed(self) -> None:
        payload = self.gate.sanitise("api_key: Zx9Qw8Er7Ty6Ui5Op4")
        self.assertNotIn("Zx9Qw8Er7Ty6Ui5Op4", payload.text)
        self.assertIn("CREDENTIAL", " ".join(payload.redactions))

    def test_a_high_entropy_looking_secret_without_a_label_is_a_refusal(
        self,
    ) -> None:
        """Unclassified is not safe: a bare secret the gate cannot label refuses."""
        with self.assertRaises(SanitisationRefused):
            self.gate.sanitise("session token -> Zx9Qw8Er7Ty6Ui5Op4Qw8Er7")

    def test_non_text_is_refused(self) -> None:
        with self.assertRaises(SanitisationRefused):
            self.gate.sanitise(None)  # type: ignore[arg-type]

    def test_the_digest_is_stable_for_equal_input(self) -> None:
        first = self.gate.sanitise("A technical description of the mechanism.")
        second = self.gate.sanitise("A technical description of the mechanism.")
        self.assertEqual(first.digest, second.digest)


class ResearchGovernanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "research-governance",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.governance = ResearchGovernance(
            self.store, deny_terms=("acme-internal",)
        )

    def _source(self, trust: str = SourceTrust.PRACTITIONER_REPORT.value) -> str:
        source = self.governance.register_source(
            name="Example writeup",
            source_type="BLOG",
            trust=trust,
            provenance="https://docs.example.test/writeup",
            freshness="2025-11-01",
        )
        return str(source["source_id"])

    def _knowledge(self, **overrides) -> dict:
        arguments = dict(
            engagement_id=self.engagement_id,
            title="Ownership check across principals",
            problem="Objects may be readable by a non-owning principal.",
            root_cause="Authorization is checked on authentication, not on object ownership.",
            mechanism="Compare two authenticated principals requesting the same object id.",
            preconditions=["two authenticated principals", "a shared object id"],
            evidence_expectations=["distinct response bodies for the same object"],
            limitations=["does not apply to fully public objects"],
            source_id=self._source(),
        )
        arguments.update(overrides)
        return self.governance.record_knowledge(**arguments)

    # -- external access is off --------------------------------------------
    def test_external_research_is_disabled(self) -> None:
        self.assertFalse(EXTERNAL_RESEARCH_ENABLED)

    def test_an_engagement_specific_request_is_refused_while_disabled(self) -> None:
        with self.assertRaises(ResearchRefused) as caught:
            self.governance.prepare_request(
                query="how to test BOLA",
                purpose="methodology",
                approved_by="researcher-1",
                engagement_id=self.engagement_id,
            )
        self.assertIn("disabled", str(caught.exception))

    def test_a_generic_request_is_sanitised_before_it_exists(self) -> None:
        request = self.governance.prepare_request(
            query="Compare ownership across principals, contact a@b.test",
            purpose="generic methodology",
            approved_by="researcher-1",
            generic=True,
        )
        self.assertNotIn("a@b.test", request.query)
        self.assertIn("EMAIL", " ".join(request.sanitised.redactions))

    def test_an_unsanitisable_request_never_reaches_the_approval_branch(self) -> None:
        with self.assertRaises(SanitisationRefused):
            self.governance.prepare_request(
                query="the acme-internal tenant flow",
                purpose="generic methodology",
                approved_by="researcher-1",
                generic=True,
            )

    # -- source registry ----------------------------------------------------
    def test_an_unknown_trust_classification_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.governance.register_source(
                name="x", source_type="BLOG", trust="PROBABLY_FINE",
                provenance="p", freshness="now",
            )

    def test_sources_are_filterable_by_trust(self) -> None:
        self._source(SourceTrust.PRIMARY_SPECIFICATION.value)
        self._source(SourceTrust.COMMUNITY_DISCUSSION.value)
        primary = self.governance.list_sources(
            trust=SourceTrust.PRIMARY_SPECIFICATION.value
        )
        self.assertEqual(len(primary), 1)

    # -- knowledge requires understanding -----------------------------------
    def test_a_summary_without_a_mechanism_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self._knowledge(mechanism="")
        self.assertIn("mechanism", str(caught.exception))

    def test_knowledge_without_preconditions_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self._knowledge(preconditions=[])
        self.assertIn("preconditions", str(caught.exception))

    def test_knowledge_starts_untrusted_and_at_insight(self) -> None:
        record = self._knowledge()
        self.assertEqual(record["stage"], KnowledgeStage.INSIGHT.value)
        self.assertEqual(record["trust"], "UNTRUSTED_EXTERNAL")
        self.assertEqual(record["version"], 1)

    def test_research_knowledge_is_never_evidence(self) -> None:
        """The decision's central invariant, asserted rather than assumed."""
        record = self._knowledge()
        self.assertFalse(knowledge_is_usable_as_evidence(record))
        approved = self.governance.promote(
            str(record["knowledge_id"]),
            to_stage=KnowledgeStage.APPROVED.value,
            approver="researcher-1",
            role="APPROVER",
            rationale="Technically reviewed.",
        )
        self.assertFalse(knowledge_is_usable_as_evidence(approved))

    # -- promotion lifecycle ------------------------------------------------
    def test_only_an_approver_may_approve_knowledge(self) -> None:
        record = self._knowledge()
        for role in ("RESEARCHER", "RA18", "LEARNING", ""):
            with self.assertRaises(ResearchRefused):
                self.governance.promote(
                    str(record["knowledge_id"]),
                    to_stage=KnowledgeStage.APPROVED.value,
                    approver="someone",
                    role=role,
                    rationale="trying",
                )
        self.assertEqual(
            self.governance.get_knowledge(str(record["knowledge_id"]))["stage"],
            KnowledgeStage.INSIGHT.value,
        )

    def test_approval_changes_trust_and_bumps_the_version(self) -> None:
        record = self._knowledge()
        approved = self.governance.promote(
            str(record["knowledge_id"]),
            to_stage=KnowledgeStage.APPROVED.value,
            approver="researcher-1",
            role="APPROVER",
            rationale="Mechanism is sound.",
        )
        self.assertEqual(approved["stage"], KnowledgeStage.APPROVED.value)
        self.assertEqual(approved["trust"], "REVIEWED_METHODOLOGY")
        self.assertEqual(approved["version"], 2)

    def test_a_promotion_requires_a_rationale(self) -> None:
        record = self._knowledge()
        with self.assertRaises(ResearchRefused):
            self.governance.promote(
                str(record["knowledge_id"]),
                to_stage=KnowledgeStage.CANDIDATE.value,
                approver="researcher-1",
                role="RESEARCHER",
                rationale="  ",
            )

    def test_the_promotion_history_is_preserved(self) -> None:
        record = self._knowledge()
        self.governance.promote(
            str(record["knowledge_id"]),
            to_stage=KnowledgeStage.CANDIDATE.value,
            approver="ra18",
            role="RA18",
            rationale="Worth comparing.",
        )
        self.governance.promote(
            str(record["knowledge_id"]),
            to_stage=KnowledgeStage.APPROVED.value,
            approver="researcher-1",
            role="APPROVER",
            rationale="Reviewed.",
        )
        history = self.governance.history(str(record["knowledge_id"]))
        self.assertEqual(
            [item["to_stage"] for item in history],
            [KnowledgeStage.CANDIDATE.value, KnowledgeStage.APPROVED.value],
        )

    # -- novelty assessment -------------------------------------------------
    def test_novelty_identifies_an_equivalent_technique(self) -> None:
        self._knowledge()
        assessment = self.governance.assess_novelty(
            title="Ownership check across principals",
            mechanism="Compare two authenticated principals requesting the same object id.",
        )
        self.assertFalse(assessment["likely_novel"])
        self.assertTrue(assessment["overlapping"])

    def test_novelty_recognises_a_genuinely_different_technique(self) -> None:
        self._knowledge()
        assessment = self.governance.assess_novelty(
            title="GraphQL directive smuggling",
            mechanism="Abuse directive evaluation ordering to bypass field authorization.",
        )
        self.assertTrue(assessment["likely_novel"])

    def test_novelty_assessment_is_deterministic(self) -> None:
        self._knowledge()
        first = self.governance.assess_novelty(title="X y", mechanism="Z w")
        second = self.governance.assess_novelty(title="X y", mechanism="Z w")
        self.assertEqual(first, second)




class ResearchCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "research-cli",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from research_core.cli import main

        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv + ["--data-dir", str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_sanitise_reports_what_would_leave(self) -> None:
        code, out, _ = self._run(
            ["research", "sanitise", "Contact a@b.test about ownership."]
        )
        self.assertEqual(code, 0)
        self.assertNotIn("a@b.test", out)
        self.assertIn("EMAIL", out)

    def test_a_deny_term_is_refused_with_a_nonzero_status(self) -> None:
        code, out, err = self._run(
            ["research", "sanitise", "the acme flow", "--deny-term", "acme"]
        )
        self.assertEqual(code, 2)
        self.assertIn("engagement identifier", out)
        self.assertIn("error:", err)

    def test_a_source_can_be_registered_and_listed(self) -> None:
        code, _, _ = self._run(
            [
                "research", "register-source", "A writeup",
                "--type", "BLOG", "--trust", "PRACTITIONER_REPORT",
                "--provenance", "https://example.test/x", "--freshness", "2025-01-01",
            ]
        )
        self.assertEqual(code, 0)
        code, out, _ = self._run(["research", "sources"])
        self.assertEqual(code, 0)
        self.assertIn("A writeup", out)

    def test_an_unknown_source_trust_is_refused(self) -> None:
        code, out, _ = self._run(
            [
                "research", "register-source", "x",
                "--type", "BLOG", "--trust", "PROBABLY_FINE",
                "--provenance", "p", "--freshness", "now",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("unknown source trust", out)

    def test_the_preexisting_needs_command_still_works(self) -> None:
        """The new subcommands must not have displaced the original ones."""
        code, out, _ = self._run(["research", "needs", self.engagement_id])
        self.assertEqual(code, 0)
        self.assertIn("[", out)

if __name__ == "__main__":
    unittest.main()
