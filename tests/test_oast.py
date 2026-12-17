"""Controlled OAST callback receiver tests (loopback only)."""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.oast import OastError, OastService
from research_core.store import Store


class OastServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "oast",
            [ScopeRule.from_origin("https://app.example.test", source_reference="oast")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = OastService(
            self.store,
            evidence_store=self.system["evidence"],
            base_url="http://127.0.0.1:8888",
        )

    def _server(self):
        server = self.service.create_server(host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def _request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read().decode("utf-8", "replace")
            return response.status, payload
        finally:
            connection.close()

    def test_issue_token_and_receive_redacted_callback_evidence(self) -> None:
        issued = self.service.issue_token(
            self.engagement_id, label="ssrf probe", ttl_seconds=120
        )
        self.assertIn("/oast/", issued["callback_url"])
        server = self._server()
        port = server.server_address[1]
        status, body = self._request(
            port,
            "POST",
            f"/oast/{issued['token']}?marker=ssrf",
            body=b"probe=1",
            headers={
                "Authorization": "Bearer super-secret-token",
                "X-Callback-Test": "yes",
                "Content-Type": "text/plain",
            },
        )
        self.assertEqual((status, body), (200, "ok"))
        callback = self.service.wait_for_callback(
            str(issued["token_id"]), timeout_seconds=2
        )
        self.assertIsNotNone(callback)
        assert callback is not None
        self.assertEqual(callback["method"], "POST")
        self.assertEqual(callback["query"], "marker=ssrf")
        self.assertEqual(callback["body_preview"], "probe=1")
        self.assertEqual(callback["body_bytes"], 7)
        self.assertEqual(callback["headers"]["authorization"], "[redacted]")
        self.assertEqual(callback["headers"]["x-callback-test"], "yes")
        self.assertTrue(callback["evidence_id"])
        evidence = self.system["evidence"].read_verified(
            str(callback["evidence_id"]), accessor="test", purpose="oast"
        )
        payload = json.loads(evidence)
        self.assertEqual(payload["source"], "oast-callback")
        self.assertNotIn("super-secret-token", json.dumps(payload))
        events = [
            item["event_type"]
            for item in self.store.list_events(self.engagement_id)
        ]
        self.assertIn("OAST_TOKEN_ISSUED", events)
        self.assertIn("OAST_CALLBACK_RECEIVED", events)
        tokens = self.service.list_tokens(self.engagement_id)
        self.assertEqual(tokens[0]["callback_count"], 1)

    def test_unknown_and_expired_tokens_are_refused(self) -> None:
        server = self._server()
        port = server.server_address[1]
        status, _body = self._request(port, "GET", "/oast/not-a-token")
        self.assertEqual(status, 404)
        issued = self.service.issue_token(self.engagement_id, ttl_seconds=60)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE oast_tokens SET expires_at = ? WHERE token_id = ?",
                ("2000-01-01T00:00:00+00:00", issued["token_id"]),
            )
        status, _body = self._request(
            port, "GET", f"/oast/{issued['token']}"
        )
        self.assertEqual(status, 404)
        with self.assertRaises(OastError):
            self.service.record_callback(str(issued["token"]))
        self.assertEqual(self.service.list_callbacks(self.engagement_id), [])

    def test_oversized_callback_body_is_refused(self) -> None:
        issued = self.service.issue_token(self.engagement_id)
        server = self._server()
        port = server.server_address[1]
        status, _body = self._request(
            port,
            "POST",
            f"/oast/{issued['token']}",
            body=b"x" * 20_000,
        )
        self.assertEqual(status, 413)
        self.assertEqual(self.service.list_callbacks(self.engagement_id), [])

    def test_non_loopback_bind_requires_explicit_flag(self) -> None:
        with self.assertRaises(OastError):
            self.service.create_server(host="0.0.0.0", port=0)
        server = self.service.create_server(
            host="0.0.0.0", port=0, allow_non_loopback=True
        )
        server.server_close()

    def test_cli_issue_tokens_and_callbacks_roundtrip(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "oast",
                    "issue",
                    self.engagement_id,
                    "--label",
                    "cli probe",
                    "--base-url",
                    "http://127.0.0.1:8888",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        issued = json.loads(output.getvalue())
        self.assertTrue(issued["token"])
        self.assertTrue(issued["callback_url"].startswith("http://127.0.0.1:8888/oast/"))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                ["oast", "tokens", self.engagement_id, "--data-dir", str(self.root)]
            )
        self.assertEqual(code, 0)
        tokens = json.loads(output.getvalue())
        self.assertEqual(tokens[0]["label"], "cli probe")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                ["oast", "callbacks", self.engagement_id, "--data-dir", str(self.root)]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
