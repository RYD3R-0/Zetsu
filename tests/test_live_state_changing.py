"""Live state-changing execution is real, approval-bound and fail-closed.

These tests exercise the actual loopback stack -- HTTP server, pinned resolver,
socket sender, transport, permit issuer, effect authoriser and encrypted Evidence
-- with no external target. The important properties are:

* a state-changing request sends nothing until an exact researcher approval is
  recorded and supplied;
* the approval is consumed at the transport's effect boundary, so replay and
  body substitution are refused;
* the server receives the exact method/body and the sender owns Content-Length;
* a timeout after dispatch records RECOVERY_REQUIRED and poisons the transport;
* program-policy method allowlists and rate limits govern the live path.
"""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import socketserver
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from research_core.authority import operation_fingerprint
from research_core.cli import main
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.egress import EgressPermit
from research_core.execution import _intent_record
from research_core.factory import build_mock_system
from research_core.live_resolver import StrictResolver
from research_core.live_sender import (
    MAX_REQUEST_BODY_BYTES as SENDER_MAX_BODY,
    SenderRefused,
    SocketSender,
)
from research_core.live_stack import (
    build_live_execution_engine,
    build_local_live_stack,
)
from research_core.live_transport import (
    LIVE_TRANSPORT_ENABLED,
    MAX_REQUEST_BODY_BYTES,
    LiveTransportRefused,
    RefusalReason,
)
from research_core.policy import PolicyEngine
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

POLICY_ALL_METHODS = """# Local Live
## In scope
- 127.0.0.1
## Rules
- GET, POST, PUT, PATCH, DELETE requests are permitted
- 600 requests per minute
"""


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    requests: list[tuple[str, str, dict[str, str], bytes]] = []
    lock = threading.Lock()

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length else b""

    def _handle(self) -> None:
        body = self._read_body()
        with self.lock:
            type(self).requests.append(
                (self.command, self.path, dict(self.headers), body)
            )
        if self.path == "/slow":
            time.sleep(0.3)
        raw = json.dumps(
            {
                "ok": True,
                "method": self.command,
                "path": self.path,
                "received_bytes": len(body),
            }
        ).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            return

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_server() -> tuple[_ThreadingServer, str]:
    _RecordingHandler.requests.clear()
    server = _ThreadingServer(("127.0.0.1", 0), _RecordingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def _policy_review(store: Store, engagement_id: str, text: str) -> None:
    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name="Local Live",
        source_reference="local test fixture",
        text=text,
    )
    ingestor.review(
        policy["policy_id"],
        reviewer="researcher-1",
        role="RESEARCHER",
        rationale="local test review",
    )


class LiveStateChangingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server, cls.origin = _start_server()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _RecordingHandler.requests.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "live-state-changing",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        _policy_review(self.store, self.engagement_id, POLICY_ALL_METHODS)
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        self.engine = build_live_execution_engine(
            self.store, stack=self.stack, evidence_store=self.system["evidence"]
        )

    def _intent(
        self,
        *,
        method: str = "POST",
        path: str = "/items",
        body: bytes = b'{"name":"probe"}',
        purpose: str = "create test item",
        plan: str = "delete the created test item",
        headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/json"),),
    ) -> OperationIntent:
        return OperationIntent(
            engagement_id=self.engagement_id,
            method=method,
            url=self.origin + path,
            operation_class=OperationClass.STATE_CHANGING,
            purpose=purpose,
            request_headers=headers,
            request_body=body,
            rollback_plan=plan,
            agent_role="EXECUTION",
        )

    def _pending_approval_id(self, intent: OperationIntent) -> str:
        fingerprint = operation_fingerprint(intent)
        pending = [
            item
            for item in self.store.list_approvals(self.engagement_id)
            if item["operation_fingerprint"] == fingerprint
            and item["state"] == "PENDING"
        ]
        self.assertTrue(pending, "the blocked execution created no pending approval")
        return str(pending[-1]["approval_id"])

    def _approve(self, approval_id: str) -> None:
        self.store.decide_approval(
            approval_id, approved=True, approver="researcher-1"
        )

    # -- approval lifecycle ------------------------------------------------
    def test_state_changing_request_creates_pending_approval_and_sends_nothing(self) -> None:
        intent = self._intent()
        result = self.engine.execute(intent)
        self.assertEqual(result.status, ExecutionStatus.AWAITING_APPROVAL)
        self.assertIsNone(result.evidence_id)
        approval_id = self._pending_approval_id(intent)
        approval = self.store.get_approval(approval_id)
        self.assertEqual(approval["state"], "PENDING")
        self.assertEqual(_RecordingHandler.requests, [])

    def test_approved_post_delivers_exact_body_and_consumes_approval(self) -> None:
        intent = self._intent()
        pending = self.engine.execute(intent)
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(intent)
        self._approve(approval_id)

        completed = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(completed.status, ExecutionStatus.COMPLETED, completed.message)
        self.assertTrue(completed.evidence_id)
        self.assertEqual(len(_RecordingHandler.requests), 1)
        method, path, headers, body = _RecordingHandler.requests[0]
        self.assertEqual((method, path), ("POST", "/items"))
        self.assertEqual(body, b'{"name":"probe"}')
        self.assertEqual(headers.get("Content-Length"), str(len(body)))
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertEqual(self.store.get_approval(approval_id)["state"], "CONSUMED")

        raw = self.system["evidence"].read_verified(
            completed.evidence_id, accessor="researcher", purpose="test"
        )
        payload = json.loads(raw)
        self.assertEqual(payload["request"]["method"], "POST")
        self.assertEqual(payload["request"]["request_body_bytes"], len(body))
        self.assertEqual(
            payload["request"]["request_body_sha256"],
            __import__("hashlib").sha256(body).hexdigest(),
        )
        self.assertEqual(payload["response"]["status"], 200)
        self.assertEqual(self.store.get_execution_operation(completed.operation_id)["execution_status"], "COMPLETED")

        # Replaying the same approval is refused and sends nothing more.
        replay = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(replay.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(len(_RecordingHandler.requests), 1)

    def test_body_substitution_after_approval_is_refused(self) -> None:
        original = self._intent(body=b'{"name":"approved"}')
        self.assertEqual(self.engine.execute(original).status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(original)
        self._approve(approval_id)

        changed = self._intent(body=b'{"name":"different"}')
        result = self.engine.execute(changed, approval_id=approval_id)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(_RecordingHandler.requests, [])
        self.assertEqual(self.store.get_approval(approval_id)["state"], "APPROVED")

    def test_expired_approval_is_refused_before_send(self) -> None:
        intent = self._intent(body=b'{"name":"expires"}')
        self.assertEqual(self.engine.execute(intent).status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(intent)
        self._approve(approval_id)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
                ("2000-01-01T00:00:00+00:00", approval_id),
            )
        result = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(_RecordingHandler.requests, [])

    def test_state_change_without_recovery_plan_is_refused_before_send(self) -> None:
        intent = self._intent(plan="")
        self.assertEqual(self.engine.execute(intent).status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(intent)
        self._approve(approval_id)
        result = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertIn("rollback_plan_missing", result.message)
        self.assertEqual(_RecordingHandler.requests, [])

    def test_put_patch_and_delete_execute_with_their_own_approvals(self) -> None:
        for method in ("PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                intent = self._intent(
                    method=method,
                    path=f"/items/{method.lower()}",
                    body=b"{}" if method != "DELETE" else b"",
                    purpose=f"{method.lower()} test item",
                )
                self.assertEqual(
                    self.engine.execute(intent).status,
                    ExecutionStatus.AWAITING_APPROVAL,
                )
                approval_id = self._pending_approval_id(intent)
                self._approve(approval_id)
                result = self.engine.execute(intent, approval_id=approval_id)
                self.assertEqual(result.status, ExecutionStatus.COMPLETED, result.message)
        methods = [item[0] for item in _RecordingHandler.requests]
        self.assertEqual(methods, ["PUT", "PATCH", "DELETE"])
        self.assertEqual(_RecordingHandler.requests[-1][3], b"")

    # -- transport-level enforcement --------------------------------------
    def _synthetic_permit(
        self,
        intent: OperationIntent,
        *,
        effect_tier: str = "STATE_CHANGING",
        approval_id: str = "",
    ) -> EgressPermit:
        return EgressPermit(
            permit_id=f"permit-{id(intent)}",
            operation_id=f"op-{id(intent)}",
            engagement_id=self.engagement_id,
            method=intent.method.upper(),
            destination=f"{self.origin}",
            issued_at=time.monotonic(),
            ttl_seconds=30.0,
            fingerprint=operation_fingerprint(intent),
            effect_tier=effect_tier,
            approval_id=approval_id,
        )

    def _prepare(self, operation_id: str, intent: OperationIntent) -> None:
        self.store.record_execution(
            operation_id=operation_id,
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="transport effect-boundary test",
            evidence_id=None,
        )

    def test_transport_refuses_state_change_permit_without_bound_approval(self) -> None:
        intent = self._intent(method="POST", path="/direct")
        permit = self._synthetic_permit(intent, approval_id="")
        self._prepare(permit.operation_id, intent)
        with self.assertRaises(LiveTransportRefused) as caught:
            self.stack.transport.fetch(intent, permit=permit)
        self.assertEqual(caught.exception.reason, RefusalReason.APPROVAL_MISSING)
        self.assertEqual(_RecordingHandler.requests, [])

    def test_transport_refuses_effect_tier_mismatch(self) -> None:
        intent = self._intent(method="POST", path="/direct")
        permit = self._synthetic_permit(
            intent, effect_tier="DESTRUCTIVE", approval_id="approval-1"
        )
        self._prepare(permit.operation_id, intent)
        with self.assertRaises(LiveTransportRefused) as caught:
            self.stack.transport.fetch(intent, permit=permit)
        self.assertEqual(caught.exception.reason, RefusalReason.EFFECT_TIER_MISMATCH)
        self.assertEqual(_RecordingHandler.requests, [])

    def test_transport_refuses_read_only_body_and_oversized_body(self) -> None:
        get_intent = OperationIntent(
            self.engagement_id,
            "GET",
            self.origin + "/x",
            OperationClass.READ_ONLY,
            "read items",
            request_body=b"not allowed",
        )
        permit = self._synthetic_permit(
            get_intent, effect_tier="READ_ONLY", approval_id=""
        )
        self._prepare(permit.operation_id, get_intent)
        with self.assertRaises(LiveTransportRefused) as caught:
            self.stack.transport.fetch(get_intent, permit=permit)
        self.assertEqual(caught.exception.reason, RefusalReason.REQUEST_BODY_NOT_ALLOWED)

        big = self._intent(body=b"x" * (MAX_REQUEST_BODY_BYTES + 1))
        permit = self._synthetic_permit(big, approval_id="approval-1")
        self._prepare(permit.operation_id, big)
        with self.assertRaises(LiveTransportRefused) as caught:
            self.stack.transport.fetch(big, permit=permit)
        self.assertEqual(caught.exception.reason, RefusalReason.REQUEST_BODY_TOO_LARGE)
        self.assertEqual(_RecordingHandler.requests, [])

    def test_sender_owns_content_length_and_refuses_bad_bodies(self) -> None:
        request = types.SimpleNamespace(
            method="POST",
            scheme="http",
            host="127.0.0.1",
            port=int(self.origin.rsplit(":", 1)[1]),
            url=self.origin + "/sender-body",
            headers=(("Content-Length", "999"), ("Content-Type", "text/plain")),
            pinned_addresses=("127.0.0.1",),
            timeout_seconds=5.0,
            follow_redirects=False,
            body=b"hello",
        )
        status, _headers, _body = SocketSender()(request)
        self.assertEqual(status, 200)
        method, path, received_headers, received_body = _RecordingHandler.requests[-1]
        self.assertEqual((method, path, received_body), ("POST", "/sender-body", b"hello"))
        self.assertEqual(received_headers.get("Content-Length"), "5")

        get_body = types.SimpleNamespace(**{**vars(request), "method": "GET"})
        with self.assertRaises(SenderRefused):
            SocketSender()(get_body)
        too_big = types.SimpleNamespace(
            **{**vars(request), "body": b"x" * (SENDER_MAX_BODY + 1)}
        )
        with self.assertRaises(SenderRefused):
            SocketSender()(too_big)

    # -- policy and rate limiting -----------------------------------------
    def test_policy_engine_requires_approval_for_mutating_methods(self) -> None:
        engine = PolicyEngine(self.store)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                intent = self._intent(method=method)
                decision = engine.evaluate(intent)
                self.assertEqual(decision.outcome, PolicyOutcome.REQUIRE_APPROVAL)
        read_only_with_write = OperationIntent(
            self.engagement_id,
            "POST",
            self.origin + "/items",
            OperationClass.READ_ONLY,
            "read items",
        )
        self.assertEqual(
            engine.evaluate(read_only_with_write).outcome, PolicyOutcome.DENY
        )
        trace = OperationIntent(
            self.engagement_id, "TRACE", self.origin + "/", OperationClass.READ_ONLY, "trace"
        )
        self.assertEqual(engine.evaluate(trace).outcome, PolicyOutcome.DENY)

    def test_program_policy_method_allowlist_blocks_unpermitted_write(self) -> None:
        # Replace the policy with one that permits only GET and HEAD.
        _policy_review(
            self.store,
            self.engagement_id,
            "# GET only\n## In scope\n- 127.0.0.1\n## Rules\n"
            "- Only GET and HEAD requests are permitted\n- 600 requests per minute\n",
        )
        intent = self._intent(method="POST", path="/blocked")
        self.assertEqual(self.engine.execute(intent).status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(intent)
        self._approve(approval_id)
        result = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(_RecordingHandler.requests, [])

    def test_rate_limit_counts_real_live_dispatches(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "rate",
                [ScopeRule.from_origin(self.origin, source_reference="local")],
            )
            engagement_id = engagement.engagement_id
            store.activate_engagement(
                engagement_id, f"ACTIVATE {engagement_id}"
            )
            system = build_mock_system(store, root)
            _policy_review(
                store,
                engagement_id,
                "# Limited\n## In scope\n- 127.0.0.1\n## Rules\n"
                "- Only GET requests are permitted\n- 2 requests per minute\n",
            )
            stack = build_local_live_stack(
                store,
                engagement_id=engagement_id,
                origin=self.origin,
                resolver=StrictResolver(allow_private=True),
                sender=SocketSender(),
            )
            engine = build_live_execution_engine(
                store, stack=stack, evidence_store=system["evidence"]
            )
            for index in range(2):
                result = engine.execute(
                    OperationIntent(
                        engagement_id,
                        "GET",
                        self.origin + f"/rate/{index}",
                        OperationClass.READ_ONLY,
                        "read rate fixture",
                    )
                )
                self.assertEqual(result.status, ExecutionStatus.COMPLETED, result.message)
            blocked = engine.execute(
                OperationIntent(
                    engagement_id,
                    "GET",
                    self.origin + "/rate/over",
                    OperationClass.READ_ONLY,
                    "read rate fixture",
                )
            )
            self.assertEqual(blocked.status, ExecutionStatus.BLOCKED_BY_POLICY)
            self.assertIn("rate limit", blocked.message)
            self.assertEqual(len(_RecordingHandler.requests), 2)

    # -- uncertain effects and CLI ----------------------------------------
    def test_timeout_after_state_changing_dispatch_marks_recovery_required(self) -> None:
        intent = self._intent(method="POST", path="/slow", body=b'{"slow":true}')
        self.assertEqual(self.engine.execute(intent).status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(intent)
        self._approve(approval_id)
        with mock.patch("research_core.live_transport.REQUEST_TIMEOUT_SECONDS", 0.05):
            result = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(result.status, ExecutionStatus.RECOVERY_REQUIRED, result.message)
        self.assertTrue(result.evidence_id)
        self.assertEqual(self.stack.transport._poisoned_reason is not None, True)

    def test_sender_failure_after_state_changing_dispatch_is_recovery_required(self) -> None:
        intent = self._intent(method="POST", path="/sender-fail", body=b'{"x":1}')
        self.assertEqual(self.engine.execute(intent).status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self._pending_approval_id(intent)
        self._approve(approval_id)

        def failing_sender(request):
            raise RuntimeError("synthetic sender failure after dispatch")

        with mock.patch.object(self.stack.transport, "sender", failing_sender):
            result = self.engine.execute(intent, approval_id=approval_id)
        self.assertEqual(result.status, ExecutionStatus.RECOVERY_REQUIRED, result.message)
        self.assertIsNotNone(self.stack.transport._poisoned_reason)

    def test_cli_live_request_approval_flow_against_loopback(self) -> None:
        def run(argv: list[str]) -> tuple[int, dict]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(argv + ["--data-dir", str(self.root)])
            payload = json.loads(out.getvalue()) if out.getvalue().strip() else {}
            return code, payload

        base = [
            "live",
            "request",
            self.engagement_id,
            "--method",
            "POST",
            "--url",
            self.origin + "/cli-items",
            "--purpose",
            "create CLI test item",
            "--header",
            "Content-Type: application/json",
            "--body",
            '{"source":"cli"}',
            "--rollback-plan",
            "delete the CLI-created item",
            "--local-lab",
        ]
        code, first = run(base)
        self.assertEqual(code, 0)
        self.assertEqual(first["status"], "AWAITING_APPROVAL")
        approval_id = first["approval_id"]
        self.assertTrue(approval_id)
        self.assertEqual(_RecordingHandler.requests, [])

        code, decided = run(
            ["approvals", "approve", approval_id, "--approver", "researcher-1"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(decided["state"], "APPROVED")

        code, second = run(base + ["--approval-id", approval_id])
        self.assertEqual(code, 0, second)
        self.assertEqual(second["status"], "COMPLETED")
        self.assertEqual(second["operation_class"], "STATE_CHANGING")
        self.assertTrue(second["evidence_id"])
        self.assertEqual(len(_RecordingHandler.requests), 1)
        self.assertEqual(_RecordingHandler.requests[0][3], b'{"source":"cli"}')

        code, replay = run(base + ["--approval-id", approval_id])
        self.assertEqual(code, 2)
        self.assertEqual(replay["status"], "BLOCKED_BY_POLICY")
        self.assertEqual(len(_RecordingHandler.requests), 1)


    def test_cli_live_status_reports_state_changing_methods(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["live", "status", "--data-dir", str(self.root)])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["live_transport_enabled"])
        self.assertEqual(
            payload["state_changing_methods"], ["DELETE", "PATCH", "POST", "PUT"]
        )
        self.assertIn("approval", payload["state_changing_policy"])


if __name__ == "__main__":
    unittest.main()
