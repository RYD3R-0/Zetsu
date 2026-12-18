"""Precision conformance matrix: 55 seeded issues and 54 controls.

Runs the real live pipeline (deep live recon → hypotheses → methodology live
engine → live class probes → policy gateway/permit/transport → Evidence →
verifier) against the loopback `precision_lab` fixture. Scores confirmed
findings against the intended seed/control map:

* no confirmed finding may be a false positive;
* the Definition-of-Ready threshold is at least 80% recall; this deterministic
  fixture asserts the stronger all-55 result and reports any missing seed or
  confirmed control in the failure message.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlsplit

import research_core.live_transport as live_transport_module
from lab.precision_lab import (
    CONTROL_CASES,
    LINKS,
    PrecisionLabHandler,
    SEED_CASES,
)
from research_core.claim_integrity import LIVE_CLASS_SOURCES
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.execution import ExecutionEngine
from research_core.factory import build_mock_system
from research_core.live_engine import MethodologyLiveEngine
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_live_class_engine, build_local_live_stack
from research_core.oast import OastService
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_LIVE_CLASSES = frozenset(LIVE_CLASS_SOURCES)


class _DeepRecon:
    def __init__(self, engine: LiveReconEngine):
        self.engine = engine

    def run(self, engagement_id: str):
        return self.engine.run(engagement_id, depth=ReconDepth.DEEP)


class _ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class PrecisionMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingServer(("127.0.0.1", 0), PrecisionLabHandler)
        cls.port = cls.server.server_address[1]
        cls.origin = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        PrecisionLabHandler.role_state.clear()
        PrecisionLabHandler.comment_state.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "precision-matrix",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, root)
        program = self.store.create_program(
            self.engagement_id,
            name="Precision lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "mock-only", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Precision lab",
            source_reference="local lab",
            text=(
                "# Local\n## In scope\n- 127.0.0.1\n"
                "## Rules\n- GET, HEAD and POST requests are permitted\n"
                "- 6000 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="precision",
            role="RESEARCHER",
            rationale="loopback lab; POST permitted for the approval-bound class probes",
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore)
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        live_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
        )
        self.live_recon = LiveReconEngine(
            self.store, self.system["evidence"], live_engine
        )
        tenant_labels = {
            "account-a": "tenant-a",
            "account-b": "tenant-b",
        }
        live_class_engine = build_live_class_engine(
            self.store,
            stack=self.stack,
            evidence_store=self.system["evidence"],
            tenant_resolver=lambda intent: tenant_labels.get(
                intent.account_context, ""
            ),
        )
        self.oast_service = OastService(
            self.store, evidence_store=self.system["evidence"]
        )
        oast_server = self.oast_service.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=oast_server.serve_forever, daemon=True).start()
        self.addCleanup(oast_server.server_close)
        self.addCleanup(oast_server.shutdown)
        oast_port = oast_server.server_address[1]
        self.oast_service.base_url = f"http://127.0.0.1:{oast_port}"
        host = urlsplit(self.origin).hostname or ""
        orchestrator = self.system["orchestrator"]
        orchestrator.recon_engine = _DeepRecon(self.live_recon)
        orchestrator.execution_engine = live_class_engine
        orchestrator.live_request_headers = (("Cookie", "session=matrix-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=matrix-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.live_oast_service = self.oast_service
        orchestrator.live_mfa_context = {"skip_query": "mfa=bypass"}
        orchestrator.live_oast_callback_timeout = 5.0
        self.orchestrator = orchestrator

    def _restore(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def test_ten_sets_and_classes_are_distinct(self) -> None:
        seeds = set(SEED_CASES)
        controls = set(CONTROL_CASES)
        self.assertEqual(len(SEED_CASES), 55)
        self.assertEqual(len(CONTROL_CASES), 54)
        self.assertEqual(len(seeds), 55)
        self.assertEqual(len(controls), 54)
        self.assertEqual(seeds & controls, set())
        by_class = {subclass for subclass, _path in SEED_CASES}
        control_classes = {subclass for subclass, _path in CONTROL_CASES}
        self.assertEqual(by_class, _LIVE_CLASSES)
        self.assertEqual(control_classes, _LIVE_CLASSES)

    def test_brw07_seed_is_not_probe_token_dependent(self) -> None:
        import http.client

        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "GET",
                "/matrix/doc/brw07?q=arbitrary-probe-value",
                headers={"Cookie": "session=matrix-a"},
            )
            response = connection.getresponse()
            headers = dict(response.getheaders())
            body = response.read().decode("utf-8", "replace")
            self.assertEqual(response.status, 200)
            self.assertIn("public", headers.get("Cache-Control", "").lower())
            self.assertIn("arbitrary-probe-value", body)
            connection.request(
                "GET",
                "/matrix/doc/safe?q=arbitrary-probe-value",
                headers={"Cookie": "session=matrix-a"},
            )
            safe = connection.getresponse()
            safe_headers = dict(safe.getheaders())
            safe.read()
            self.assertIn("private", safe_headers.get("Cache-Control", "").lower())
        finally:
            connection.close()

    def test_precision_and_recall_on_the_live_matrix(self) -> None:
        # Every linked path is intentionally reachable from the root document.
        self.assertGreaterEqual(len(LINKS), 20)
        engine = MethodologyLiveEngine(self.store, self.orchestrator)
        result = None
        approvals: dict[str, str] = {}
        for _pass in range(8):
            before = len(self.store.list_events(self.engagement_id))
            result = engine.run(
                self.engagement_id,
                plan=True,
                draft_reports=False,
                max_per_feature=38,
                max_hypotheses=1200,
            )
            self.assertEqual(
                result["status"], "COMPLETED", result.get("reason")
            )
            self.assertFalse(result["budget"]["exhausted"], result["budget"])
            self.assertFalse(result["budget"]["overrun"], result["budget"])
            new_events = self.store.list_events(self.engagement_id)[before:]
            blocked = self._approve_blocked_state_changing_probes(new_events)
            if not blocked:
                break
            approvals.update(blocked)
            self.orchestrator.live_state_changing_approvals = dict(approvals)
        else:
            self.fail("state-changing approval loop did not settle in 8 passes")
        hypotheses = {
            str(item["hypothesis_id"]): item
            for item in self.store.list_hypotheses(self.engagement_id)
        }

        def scope_pair(hypothesis: dict) -> tuple[str, str]:
            try:
                scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            except (TypeError, ValueError):
                scope = {}
            dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
            ids = dimensions.get("subclass_ids") if isinstance(dimensions, dict) else []
            endpoint = dimensions.get("endpoint") if isinstance(dimensions, dict) else {}
            subclass = str(ids[0]).upper() if isinstance(ids, list) and ids else ""
            path = str(endpoint.get("path_template") or "") if isinstance(endpoint, dict) else ""
            return subclass, path

        hypothesis_pairs: set[tuple[str, str]] = set()
        for hypothesis in hypotheses.values():
            pair = scope_pair(hypothesis)
            if pair[0] and pair[1]:
                hypothesis_pairs.add(pair)
        # Discovery reached every lab endpoint and generated a hypothesis for each
        # control pair (otherwise a missing control would pass the FP gate vacuously).
        lab_paths = set(LINKS)
        hypothesis_paths = {path for _subclass, path in hypothesis_pairs}
        self.assertEqual(
            lab_paths - hypothesis_paths,
            set(),
            "lab paths without any hypothesis (crawl/sitemap regression)",
        )
        self.assertEqual(
            set(CONTROL_CASES) - hypothesis_pairs,
            set(),
            "control pairs without a hypothesis",
        )
        attempted_pairs: set[tuple[str, str]] = set()
        for attempt in self.store.list_test_attempts(self.engagement_id):
            hypothesis = hypotheses.get(str(attempt.get("hypothesis_id") or ""))
            if hypothesis is None:
                continue
            pair = scope_pair(hypothesis)
            if pair[0] and pair[1]:
                attempted_pairs.add(pair)
        self.assertEqual(
            set(CONTROL_CASES) - attempted_pairs,
            set(),
            "control pairs never attempted by the live sweep",
        )
        confirmed: set[tuple[str, str]] = set()
        for finding in self.store.list_findings(self.engagement_id):
            hypothesis = hypotheses.get(str(finding.get("hypothesis_id") or ""))
            if hypothesis is None:
                confirmed.add(("<unknown>", str(finding.get("title"))))
                continue
            subclass, path = scope_pair(hypothesis)
            self.assertNotIn(
                "{", path, f"finding mapped to a template path: {path!r}"
            )
            confirmed.add((subclass, path))
        seeds = set(SEED_CASES)
        controls = set(CONTROL_CASES)
        confirmed_controls = sorted(confirmed & controls)
        false_positives = sorted(confirmed_controls + [
            pair for pair in confirmed - seeds if pair not in controls
        ])
        recall = len(confirmed & seeds) / len(seeds)
        self.assertEqual(
            false_positives,
            [],
            (
                f"false positives: {false_positives}; "
                f"confirmed controls: {confirmed_controls}; "
                f"all confirmed: {sorted(confirmed)}"
            ),
        )
        self.assertEqual(
            recall,
            1.0,
            (
                f"recall {recall:.0%}; missing: "
                f"{sorted(seeds - confirmed)}; "
                f"controls confirmed: {confirmed_controls}"
            ),
        )

    def _approve_blocked_state_changing_probes(
        self, events: list[dict]
    ) -> dict[str, str]:
        """Approve every blocked state-changing probe from one pass.

        This is the operator loop, not a bypass: the blocked attempt sent
        nothing (or stopped before the next step). Each BLOCKED_BY_POLICY
        attempt names the exact operation fingerprint in its audit rationale;
        the researcher (this test) approves that exact request and hands the
        approval to the sweep for the next pass.
        """
        import json as _json

        rationales = []
        for event in events:
            if event.get("event_type") != "TEST_ATTEMPT_COMPLETED":
                continue
            try:
                payload = _json.loads(str(event.get("details_json") or "{}"))
            except _json.JSONDecodeError:
                continue
            text = str(payload.get("rationale") or "")
            if "fingerprint" in text:
                rationales.append(text)
        if not rationales:
            return {}
        approvals: dict[str, str] = {}
        policy_version = int(
            self.store.get_active_policy_snapshot(self.engagement_id)[
                "policy_version"
            ]
        )
        for text in rationales:
            fingerprint = text.split("fingerprint ", 1)[1].split()[0]
            approval = self.store.create_approval(
                self.engagement_id,
                operation_id=None,
                operation_fingerprint=fingerprint,
                policy_version=policy_version,
                request={"method": "POST", "redacted_destination": True},
            )
            self.store.decide_approval(
                str(approval["approval_id"]), approved=True
            )
            approvals[fingerprint] = str(approval["approval_id"])
        return approvals


if __name__ == "__main__":
    unittest.main()
