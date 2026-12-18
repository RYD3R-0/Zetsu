"""Governed native parser-pair request-smuggling capability (BRW-05)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from lab.smuggling_lab import SmugglingLabPair
from research_core.claim_integrity import parser_pair_claim_scope
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.parser_pair import (
    MAX_HEADER_BYTES,
    ParserPairAttemptService,
    RequestParseError,
    build_cl_te_probe,
    parse_request_sequence,
    parser_models,
    parser_pair_fingerprint,
)
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_POLICY = """# Smuggling lab
## In scope
- 127.0.0.1
## Rules
- GET, HEAD and POST requests are permitted
- 6000 requests per minute
"""


class ParserModelTests(unittest.TestCase):
    def test_cl_te_probe_has_explicit_model_disagreement(self) -> None:
        raw = build_cl_te_probe(
            host="127.0.0.1:9000",
            path="/parse",
            smuggled_path="/smuggled/zetsu-smuggle-probe",
            marker="zetsu-smuggle-probe",
        )
        models = parser_models(raw)
        self.assertTrue(models["disagreement"])
        self.assertEqual(len(models["frontend_requests"]), 1)
        self.assertEqual(len(models["backend_requests"]), 2)
        self.assertEqual(
            models["backend_requests"][1]["target"],
            "/smuggled/zetsu-smuggle-probe",
        )
        self.assertEqual(models["frontend_requests"][0]["target"], "/parse")

    def test_malformed_and_oversized_inputs_are_refused_bounded(self) -> None:
        with self.assertRaises(RequestParseError):
            parse_request_sequence(
                b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
                prefer_transfer_encoding=False,
            )
        with self.assertRaises(RequestParseError):
            parse_request_sequence(
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
                prefer_transfer_encoding=False,
            )
        with self.assertRaises(RequestParseError):
            parse_request_sequence(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n",
                prefer_transfer_encoding=True,
            )
        oversized = (
            b"GET / HTTP/1.1\r\nX-Big: "
            + b"A" * (MAX_HEADER_BYTES + 100)
            + b"\r\n\r\n"
        )
        with self.assertRaises(RequestParseError):
            parse_request_sequence(oversized, prefer_transfer_encoding=True)


class ParserPairServiceTests(unittest.TestCase):
    def _run(self, *, strict: bool, local_lab: bool = True, approve: bool = True):
        lab = SmugglingLabPair(strict=strict).start()
        self.addCleanup(lab.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        store = Store(root / "state.sqlite3")
        origin = lab.origin
        engagement = store.create_engagement(
            "smuggling-lab",
            [ScopeRule.from_origin(origin, source_reference="local lab")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store, root)
        program = store.create_program(
            engagement_id,
            name="Smuggling lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(store)
        policy = ingestor.ingest(
            engagement_id=engagement_id,
            program_name="Smuggling lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="smuggling-test",
            role="RESEARCHER",
            rationale="loopback parser-pair lab",
        )
        evidence = system["evidence"]
        feature_evidence_id, _ = evidence.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {
                    "source": "local smuggling lab",
                    "endpoints": [{"path_template": "/parse", "methods": ["GET"]}],
                }
            ).encode(),
            metadata={"source_reference": "live recon observation"},
        )
        asset = store.add_asset(
            engagement_id,
            origin=origin,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="live recon observation",
        )
        application = store.add_application(
            engagement_id,
            asset_id=str(asset["asset_id"]),
            name="Parser lab app",
            technology="HTTP",
            evidence_id=feature_evidence_id,
        )
        feature = store.add_feature(
            engagement_id,
            application_id=str(application["application_id"]),
            name="Parser endpoint",
            description="Parser pair endpoint",
            evidence_id=feature_evidence_id,
        )
        investigation = store.create_feature_investigation(
            engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [{"path_template": "/parse", "methods": ["GET"]}]},
        )
        scope = parser_pair_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/parse",
        )
        hypothesis = store.create_hypothesis(
            engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Request smuggling",
            claim="The front-end and back-end parsers must agree on request boundaries",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[feature_evidence_id],
            rationale="parser-pair lab",
            claim_scope=scope,
        )
        plan = system["hypothesis"].create_test_plan(
            engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = store.create_test_attempt(
            engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="parser-pair lab",
        )
        approval_id = None
        if approve:
            host = f"127.0.0.1:{lab.port}"
            raw = build_cl_te_probe(
                host=host,
                path="/parse",
                smuggled_path="/smuggled/zetsu-smuggle-probe",
                marker="zetsu-smuggle-probe",
            )
            fingerprint = parser_pair_fingerprint(url=origin + "/parse", raw=raw)
            snapshot = store.get_active_policy_snapshot(engagement_id)
            approval = store.create_approval(
                engagement_id,
                operation_id=None,
                operation_fingerprint=fingerprint,
                policy_version=int(snapshot["policy_version"]),
                request={"method": "POST", "redacted_destination": True},
            )
            store.decide_approval(str(approval["approval_id"]), approved=True)
            approval_id = str(approval["approval_id"])
        outcome = ParserPairAttemptService(store, evidence).execute(
            engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
            local_lab=local_lab,
            approval_id=approval_id,
        )
        return outcome, store, evidence, lab, approval_id, engagement_id

    def test_vulnerable_parser_pair_confirms_from_parser_disagreement_and_evidence(self) -> None:
        outcome, store, evidence, lab, approval_id, engagement_id = self._run(strict=False)
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertTrue(outcome["verdict"]["confirms"])
        self.assertEqual(outcome["verdict"]["backend_requests"], 2)
        self.assertEqual(lab.frontend.frontend_requests, 1)
        self.assertEqual(lab.backend.backend_requests, 1)
        self.assertEqual(
            store.get_approval(approval_id)["state"], "CONSUMED"
        )
        payload = json.loads(
            evidence.read_verified(
                outcome["evidence_ids"][0],
                accessor="test",
                purpose="parser-pair-evidence",
            )
        )
        self.assertEqual(payload["source"], "parser-pair-observation")
        self.assertTrue(payload["request"]["disagreement"])
        self.assertEqual(len(payload["request"]["frontend_requests"]), 1)
        self.assertEqual(len(payload["request"]["backend_requests"]), 2)
        self.assertTrue(payload["response"]["smuggled_marker_observed"])
        events = store.list_events(engagement_id)
        self.assertTrue(
            any(
                event.get("event_type") == "PARSER_PAIR_PROBE_RECORDED"
                for event in events
            )
        )

    def test_strict_parser_pair_is_not_vulnerable(self) -> None:
        outcome, *_rest = self._run(strict=True)
        self.assertNotEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)

    def test_missing_approval_sends_nothing(self) -> None:
        outcome, store, evidence, lab, *_rest = self._run(strict=False, approve=False)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("fingerprint", outcome["verdict"]["reason"])
        self.assertEqual(lab.frontend.frontend_requests, 0)
        self.assertEqual(lab.backend.backend_requests, 0)

    def test_loopback_requires_explicit_local_lab(self) -> None:
        outcome, *_rest = self._run(strict=False, local_lab=False)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("local_lab", outcome["verdict"]["reason"])

    def test_non_loopback_destination_is_refused(self) -> None:
        outcome, store, evidence, lab, *rest = self._run(strict=False)
        # The scope/policy validation happens before any socket is opened; a
        # non-loopback origin is refused by the loopback gate.
        from research_core.claim_integrity import parser_pair_claim_scope

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        store2 = Store(root / "state.sqlite3")
        origin = "https://example.test"
        engagement = store2.create_engagement(
            "remote-refused",
            [ScopeRule.from_origin(origin, source_reference="local lab")],
        )
        engagement_id = engagement.engagement_id
        store2.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store2, root)
        program = store2.create_program(
            engagement_id,
            name="remote",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        store2.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(store2)
        policy = ingestor.ingest(
            engagement_id=engagement_id,
            program_name="remote",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="smuggling-test",
            role="RESEARCHER",
            rationale="remote refusal",
        )
        evidence2 = system["evidence"]
        feature_evidence_id, _ = evidence2.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {"endpoints": [{"path_template": "/parse", "methods": ["GET"]}]}
            ).encode(),
            metadata={},
        )
        asset = store2.add_asset(
            engagement_id,
            origin=origin,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="lab",
        )
        application = store2.add_application(
            engagement_id,
            asset_id=str(asset["asset_id"]),
            name="remote app",
            technology="HTTP",
            evidence_id=feature_evidence_id,
        )
        feature = store2.add_feature(
            engagement_id,
            application_id=str(application["application_id"]),
            name="Remote parser",
            description="remote",
            evidence_id=feature_evidence_id,
        )
        investigation = store2.create_feature_investigation(
            engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={},
        )
        scope = parser_pair_claim_scope(
            feature_name=str(feature["name"]), path_template="/parse"
        )
        hypothesis = store2.create_hypothesis(
            engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="smuggling",
            claim="x",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[feature_evidence_id],
            rationale="remote refusal",
            claim_scope=scope,
        )
        plan = system["hypothesis"].create_test_plan(
            engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = store2.create_test_attempt(
            engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="remote",
        )
        out = ParserPairAttemptService(store2, evidence2).execute(
            engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
            local_lab=True,
            approval_id="none",
        )
        self.assertEqual(out["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("loopback", out["verdict"]["reason"])


if __name__ == "__main__":
    unittest.main()
