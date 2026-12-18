"""Governed loopback stateful/concurrent scenario execution tests."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.program_policy import ProgramPolicyIngestor
from research_core.scenario_runner import ScenarioExecutionService, ScenarioRefused
from research_core.store import Store

_POLICY = """# Scenario Lab
## In scope
- 127.0.0.1
## Rules
- GET, POST, PUT, PATCH, DELETE requests are permitted
- 6000 requests per minute
"""


class _ScenarioHandler(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    redeemed = False
    slot = 0

    def _send(self, status: int, body: dict):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        with type(self).lock:
            type(self).requests.append(("POST", self.path))
            if self.path == "/race-vuln":
                time.sleep(0.05)
                type(self).slot += 1
                slot = type(self).slot
                self._send(200, {"redeemed": True, "slot": slot})
                return
            if self.path == "/race-safe":
                time.sleep(0.05)
                if type(self).redeemed:
                    self._send(409, {"redeemed": False, "error": "already redeemed"})
                    return
                type(self).redeemed = True
                self._send(200, {"redeemed": True, "slot": 1})
                return
            if self.path == "/checkout/step/2":
                self._send(200, {"ok": True, "step": 2})
                return
            if self.path == "/checkout/price":
                self._send(200, {"order_id": "o-1", "total": -5})
                return
            if self.path == "/checkout/price-safe":
                self._send(200, {"order_id": "o-1", "total": 25})
                return
            if self.path == "/auth/revoke":
                self._send(200, {"revoked": True})
                return
            if self.path.startswith("/replay"):
                self._send(200, {"redeemed": True})
                return
            if self.path == "/logout":
                self._send(200, {"ok": True})
                return
        self._send(404, {"error": "not found"})

    def do_GET(self):  # noqa: N802
        with type(self).lock:
            type(self).requests.append(("GET", self.path))
        if self.path == "/auth/use":
            self._send(200, {"data": "used-after-revocation"})
            return
        self._send(200, {"ok": True, "checked": True})

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ScenarioRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingServer(("127.0.0.1", 0), _ScenarioHandler)
        cls.origin = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _ScenarioHandler.requests = []
        _ScenarioHandler.redeemed = False
        _ScenarioHandler.slot = 0
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "scenario-lab",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="scenario lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="scenario lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="scenario-test",
            role="RESEARCHER",
            rationale="loopback scenario lab",
        )
        self.service = ScenarioExecutionService(self.store, self.system["evidence"])

    def _steps(self, path: str) -> list[dict]:
        return [
            {
                "step_id": "race-1",
                "method": "POST",
                "url": self.origin + path,
                "purpose": "concurrent redemption attempt one",
                "body": b'{"coupon":"SAVE10"}',
                "headers": [("Content-Type", "application/json")],
                "rollback_plan": "reset the local hint/dummy fixture",
            },
            {
                "step_id": "race-2",
                "method": "POST",
                "url": self.origin + path,
                "purpose": "concurrent redemption attempt two",
                "body": b'{"coupon":"SAVE10"}',
                "headers": [("Content-Type", "application/json")],
                "rollback_plan": "reset the local hint/dummy fixture",
            },
        ]

    def _prepare_and_approve(self, steps: list[dict]) -> dict[str, str]:
        prepared = self.service.prepare(self.engagement_id, steps)
        self.assertEqual(prepared["status"], "PREPARED")
        self.assertEqual(_ScenarioHandler.requests, [])
        for approval_id in prepared["approvals"].values():
            self.store.decide_approval(
                approval_id, approved=True, approver="researcher-1"
            )
        return dict(prepared["approvals"])

    def test_concurrent_double_redemption_is_confirmed_from_live_evidence(self) -> None:
        steps = self._steps("/race-vuln")
        approvals = self._prepare_and_approve(steps)
        self.assertEqual(len(set(approvals.values())), 2)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            concurrent_group=["race-1", "race-2"],
            subclass_id="BL-03",
        )
        self.assertEqual(outcome["status"], "COMPLETED", outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertEqual(len(outcome["evidence_ids"]), 2)
        self.assertEqual(
            [item[1] for item in _ScenarioHandler.requests],
            ["/race-vuln", "/race-vuln"],
        )

    def test_serialized_one_time_redemption_is_not_vulnerable(self) -> None:
        steps = self._steps("/race-safe")
        approvals = self._prepare_and_approve(steps)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            concurrent_group=["race-1", "race-2"],
            subclass_id="BL-03",
        )
        self.assertEqual(outcome["status"], "COMPLETED", outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)
        self.assertEqual(len(outcome["evidence_ids"]), 2)

    def test_missing_approval_refuses_before_any_request(self) -> None:
        steps = self._steps("/race-vuln")
        prepared = self.service.prepare(self.engagement_id, steps)
        approvals = dict(prepared["approvals"])
        one = {"race-1": approvals["race-1"]}
        self.store.decide_approval(
            approvals["race-1"], approved=True, approver="researcher-1"
        )
        with self.assertRaises(ScenarioRefused):
            self.service.execute(
                self.engagement_id,
                steps,
                approvals=one,
                concurrent_group=["race-1", "race-2"],
                subclass_id="BL-03",
            )
        self.assertEqual(_ScenarioHandler.requests, [])

    def test_approval_replay_does_not_send_a_new_request(self) -> None:
        steps = self._steps("/race-vuln")
        approvals = self._prepare_and_approve(steps)
        first = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            concurrent_group=["race-1", "race-2"],
            subclass_id="BL-03",
        )
        self.assertEqual(first["status"], "COMPLETED")
        count = len(_ScenarioHandler.requests)
        second = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            concurrent_group=["race-1", "race-2"],
            subclass_id="BL-03",
        )
        self.assertNotEqual(second["status"], "COMPLETED")
        self.assertEqual(len(_ScenarioHandler.requests), count)

    def test_workflow_step_bypass_uses_approved_state_change(self) -> None:
        steps = [
            {
                "step_id": "skip-to-two",
                "method": "POST",
                "url": self.origin + "/checkout/step/2",
                "purpose": "test later workflow step without predecessor",
                "body": b"{}",
                "headers": [("Content-Type", "application/json")],
                "rollback_plan": "reset the lab workflow state",
            }
        ]
        approvals = self._prepare_and_approve(steps)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            subclass_id="BL-01",
        )
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)

    def test_negative_economic_total_is_confirmed(self) -> None:
        steps = [
            {
                "step_id": "price",
                "method": "POST",
                "url": self.origin + "/checkout/price",
                "purpose": "submit negative client-side price",
                "body": b'{"quantity":1,"price":-5}',
                "headers": [("Content-Type", "application/json")],
                "rollback_plan": "reset the lab order state",
            }
        ]
        approvals = self._prepare_and_approve(steps)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            subclass_id="BL-02",
        )
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)

    def test_safe_economic_total_is_not_confirmed(self) -> None:
        steps = [
            {
                "step_id": "price-safe",
                "method": "POST",
                "url": self.origin + "/checkout/price-safe",
                "purpose": "submit client-side price to secure endpoint",
                "body": b'{"quantity":1,"price":-5}',
                "headers": [("Content-Type", "application/json")],
                "rollback_plan": "reset the lab order state",
            }
        ]
        approvals = self._prepare_and_approve(steps)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            subclass_id="BL-02",
        )
        self.assertNotEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)

    def test_check_revoke_use_toctou_sequence_is_confirmed(self) -> None:
        steps = [
            {
                "step_id": "check",
                "method": "GET",
                "url": self.origin + "/auth/check",
                "purpose": "verify permission before revocation",
            },
            {
                "step_id": "revoke",
                "method": "POST",
                "url": self.origin + "/auth/revoke",
                "purpose": "revoke the checked permission",
                "body": b"{}",
                "headers": [("Content-Type", "application/json")],
                "rollback_plan": "restore the lab permission fixture",
            },
            {
                "step_id": "use",
                "method": "GET",
                "url": self.origin + "/auth/use",
                "purpose": "use the permission after revocation",
            },
        ]
        approvals = self._prepare_and_approve(steps)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            subclass_id="BL-04",
        )
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertEqual(len(outcome["evidence_ids"]), 3)

    def test_replayed_url_token_is_confirmed(self) -> None:
        steps = []
        for index in (1, 2):
            steps.append(
                {
                    "step_id": f"replay-{index}",
                    "method": "POST",
                    "url": self.origin + "/replay?nonce=token123",
                    "purpose": "reuse a single-use nonce",
                    "body": b"{}",
                    "headers": [("Content-Type", "application/json")],
                    "rollback_plan": "reset the lab replay fixture",
                }
            )
        approvals = self._prepare_and_approve(steps)
        outcome = self.service.execute(
            self.engagement_id,
            steps,
            approvals=approvals,
            subclass_id="BL-05",
        )
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)

    def test_non_loopback_scenario_is_refused(self) -> None:
        steps = [
            {
                "step_id": "remote",
                "method": "GET",
                "url": "https://app.example.test/checkout",
                "purpose": "remote scenario",
            }
        ]
        with self.assertRaises(ScenarioRefused):
            self.service.prepare(self.engagement_id, steps)

    def test_cli_scenario_prepare_and_execute_roundtrip(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        steps_file = self.root / "steps.json"
        steps_file.write_text(
            json.dumps(
                [
                    {
                        "step_id": "race-1",
                        "method": "POST",
                        "url": self.origin + "/race-vuln",
                        "purpose": "cli concurrent attempt one",
                        "body": '{"coupon":"SAVE10"}',
                        "headers": [["Content-Type", "application/json"]],
                        "rollback_plan": "reset the lab fixture",
                    },
                    {
                        "step_id": "race-2",
                        "method": "POST",
                        "url": self.origin + "/race-vuln",
                        "purpose": "cli concurrent attempt two",
                        "body": '{"coupon":"SAVE10"}',
                        "headers": [["Content-Type", "application/json"]],
                        "rollback_plan": "reset the lab fixture",
                    },
                ]
            ),
            encoding="utf-8",
        )

        def run(argv):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(argv + ["--data-dir", str(self.root)])
            return code, json.loads(out.getvalue())

        code, prepared = run(
            [
                "live",
                "scenario",
                "prepare",
                self.engagement_id,
                "--steps-file",
                str(steps_file),
            ]
        )
        self.assertEqual(code, 0, prepared)
        self.assertEqual(prepared["status"], "PREPARED")
        self.assertEqual(_ScenarioHandler.requests, [])
        for approval_id in prepared["approvals"].values():
            self.store.decide_approval(
                approval_id, approved=True, approver="researcher-1"
            )
        code, executed = run(
            [
                "live",
                "scenario",
                "execute",
                self.engagement_id,
                "--steps-file",
                str(steps_file),
                "--approval",
                f"race-1={prepared['approvals']['race-1']}",
                "--approval",
                f"race-2={prepared['approvals']['race-2']}",
                "--concurrent",
                "race-1",
                "--concurrent",
                "race-2",
                "--subclass-id",
                "BL-03",
            ]
        )
        self.assertEqual(code, 0, executed)
        self.assertEqual(executed["status"], "COMPLETED", executed)
        self.assertEqual(executed["verdict"]["verdict"], "VULNERABLE", executed)

    def test_concurrent_group_rejects_different_operations(self) -> None:
        steps = self._steps("/race-vuln")
        steps[1]["url"] = self.origin + "/other"
        approvals = self._prepare_and_approve(steps)
        with self.assertRaises(ScenarioRefused):
            self.service.execute(
                self.engagement_id,
                steps,
                approvals=approvals,
                concurrent_group=["race-1", "race-2"],
            )


if __name__ == "__main__":
    unittest.main()
