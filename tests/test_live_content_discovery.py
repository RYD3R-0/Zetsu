"""Bounded read-only content discovery via researcher-supplied path wordlists."""
from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.live_recon import LiveReconEngine, load_path_wordlist
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store


class _Handler(http.server.BaseHTTPRequestHandler):
    requests: list[str] = []
    lock = threading.Lock()

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        with self.lock:
            type(self).requests.append(self.path)
        if self.path == "/":
            status, body = 200, "<html><title>Discovery</title></html>"
        elif self.path == "/robots.txt":
            status, body = 200, "User-agent: *\n"
        elif self.path == "/hidden-admin":
            status, body = 200, "<html><title>Hidden admin</title></html>"
        elif self.path == "/gated-report":
            status, body = 403, "forbidden"
        elif self.path == "/missing":
            status, body = 404, "not found"
        else:
            status, body = 404, "not found"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class WordlistLoaderTests(unittest.TestCase):
    def test_loader_reads_safe_paths_and_skips_dangerous_ones(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "paths.txt"
            path.write_text(
                "# wordlist\n/health\n/admin/../etc/passwd\n/logout\n"
                "/hidden-admin\n/hidden-admin\n\n",
                encoding="utf-8",
            )
            entries = load_path_wordlist(path)
        self.assertEqual(entries, ("/health", "/hidden-admin"))

    def test_loader_refuses_query_credentials_and_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            for index, line in enumerate(
                (
                    "health",
                    "/health?x=1",
                    "/health#frag",
                    "https://example.test/x",
                    "/user@example",
                    "/has space",
                )
            ):
                with self.subTest(line=line):
                    path = Path(temp) / f"bad-{index}.txt"
                    path.write_text(line + "\n", encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_path_wordlist(path)

    def test_loader_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "many.txt"
            path.write_text(
                "\n".join(f"/path-{index}" for index in range(50)) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(len(load_path_wordlist(path, max_paths=5)), 5)
            with self.assertRaises(ValueError):
                load_path_wordlist(path, max_paths=0)


class LiveContentDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _Handler.requests.clear()
        cls.server = _ThreadingServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.origin = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _Handler.requests.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "wordlist",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Local",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local lab",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- Only GET and HEAD requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local wordlist test",
        )
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        from research_core.live_stack import build_live_execution_engine

        self.engine = build_live_execution_engine(
            self.store, stack=self.stack, evidence_store=self.system["evidence"]
        )

    def test_wordlist_probes_read_only_paths_and_records_features(self) -> None:
        recon = LiveReconEngine(
            self.store,
            self.system["evidence"],
            self.engine,
            wordlist_paths=("/hidden-admin", "/gated-report", "/missing"),
        )
        result = recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        features = [
            str(item["name"])
            for item in self.store.list_features(self.engagement_id)
        ]
        self.assertIn("Wordlist path: /hidden-admin", features)
        self.assertIn("Wordlist path: /gated-report", features)
        self.assertNotIn("Wordlist path: /missing", features)
        self.assertIn("/hidden-admin", _Handler.requests)
        self.assertIn("/gated-report", _Handler.requests)
        self.assertGreaterEqual(result.requests_made, 3)
        self.assertEqual(self.store.list_findings(self.engagement_id), [])

    def test_wordlist_does_not_repeat_well_known_paths(self) -> None:
        recon = LiveReconEngine(
            self.store,
            self.system["evidence"],
            self.engine,
            wordlist_paths=("/robots.txt", "/hidden-admin"),
        )
        recon.run(self.engagement_id, depth=ReconDepth.QUICK)
        self.assertEqual(_Handler.requests.count("/robots.txt"), 1)
        self.assertIn("/hidden-admin", _Handler.requests)

    def test_dangerous_wordlist_entries_are_filtered_before_any_request(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "paths.txt"
            path.write_text(
                "/logout\n/account/delete\n/admin/../etc/passwd\n/health\n",
                encoding="utf-8",
            )
            entries = load_path_wordlist(path)
        self.assertEqual(entries, ("/health",))
        recon = LiveReconEngine(
            self.store,
            self.system["evidence"],
            self.engine,
            wordlist_paths=("/logout", "/admin/../etc/passwd", "/health"),
        )
        recon.run(self.engagement_id, depth=ReconDepth.QUICK)
        for path in _Handler.requests:
            self.assertNotIn("logout", path)
            self.assertNotIn("..", path)


class _CatchAllHandler(http.server.BaseHTTPRequestHandler):
    requests: list[str] = []
    lock = threading.Lock()

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        with self.lock:
            type(self).requests.append(self.path)
        if self.path == "/":
            status, body = 200, "<html><title>Catch-all app</title></html>"
        elif self.path == "/distinct":
            status, body = 200, "<html><title>Real distinct page</title></html>"
        else:
            status = 200
            body = f"<html><body>Custom not-found page for {self.path}</body></html>"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class CatchAllCalibrationTests(unittest.TestCase):
    def setUp(self) -> None:
        _CatchAllHandler.requests.clear()
        self.server = _ThreadingServer(("127.0.0.1", 0), _CatchAllHandler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "catch-all",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Catch-all lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Catch-all lab",
            source_reference="local lab",
            text=(
                "# Local\n## In scope\n- 127.0.0.1\n"
                "## Rules\n- Only GET and HEAD requests are permitted\n"
                "- 6000 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local wordlist calibration test",
        )
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        from research_core.live_stack import build_live_execution_engine

        self.engine = build_live_execution_engine(
            self.store, stack=self.stack, evidence_store=self.system["evidence"]
        )

    def test_soft_404_catch_all_wordlist_noise_is_discarded(self) -> None:
        recon = LiveReconEngine(
            self.store,
            self.system["evidence"],
            self.engine,
            wordlist_paths=("/missing-one", "/missing-two", "/distinct"),
        )
        result = recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        feature_names = {
            str(item["name"])
            for item in self.store.list_features(self.engagement_id)
        }
        self.assertNotIn("Wordlist path: /missing-one", feature_names)
        self.assertNotIn("Wordlist path: /missing-two", feature_names)
        self.assertIn("Wordlist path: /distinct", feature_names)
        self.assertTrue(
            any("soft-404" in item for item in result.limitations),
            result.limitations,
        )
        self.assertEqual(self.store.list_findings(self.engagement_id), [])


if __name__ == "__main__":
    unittest.main()
