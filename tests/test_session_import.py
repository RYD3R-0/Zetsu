"""Origin-scoped browser cookie export import into owner-only header files."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.session_import import (
    build_cookie_header,
    cookie_matches_host,
    import_cookies_to_header_file,
    parse_cookie_export,
)
from research_core.store import Store


class CookieExportParsingTests(unittest.TestCase):
    def test_playwright_storage_state_json_filters_and_never_returns_values(self) -> None:
        document = {
            "cookies": [
                {
                    "name": "session",
                    "value": "SECRET_SESSION_A",
                    "domain": "app.example.test",
                    "path": "/",
                    "httpOnly": True,
                    "secure": True,
                    "sameSite": "Strict",
                    "expires": time.time() + 3600,
                },
                {
                    "name": "theme",
                    "value": "dark",
                    "domain": ".example.test",
                    "path": "/app",
                    "expires": -1,
                },
                {
                    "name": "other",
                    "value": "SECRET_OTHER",
                    "domain": "evil.example.test",
                    "path": "/",
                },
                {
                    "name": "expired",
                    "value": "old",
                    "domain": "app.example.test",
                    "path": "/",
                    "expires": 1,
                },
                {
                    "name": "bad name",
                    "value": "x",
                    "domain": "app.example.test",
                },
            ]
        }
        parsed = parse_cookie_export(json.dumps(document), name="cookies.json")
        self.assertEqual(parsed["format"], "json")
        names = {item["name"] for item in parsed["cookies"]}
        self.assertEqual(names, {"session", "theme", "other"})
        self.assertEqual(parsed["rejected_entries"], 2)
        header, selected = build_cookie_header(
            parsed["cookies"], host="api.example.test"
        )
        self.assertEqual(selected, ["theme"])
        self.assertEqual(header, "Cookie: theme=dark")
        app_header, app_names = build_cookie_header(
            parsed["cookies"], host="app.example.test"
        )
        self.assertEqual(sorted(app_names), ["session", "theme"])
        self.assertIn("session=SECRET_SESSION_A", app_header)
        self.assertNotIn("SECRET_OTHER", app_header)
        # Dot boundary: example.test cookies do not match notexample.test, and
        # cookies from evil.example.test do not match app.example.test.
        self.assertFalse(
            cookie_matches_host(
                {"domain": "example.test", "host_only": False}, "notexample.test"
            )
        )
        self.assertFalse(
            cookie_matches_host(
                {"domain": "evil.example.test", "host_only": False},
                "app.example.test",
            )
        )
        self.assertFalse(
            cookie_matches_host(
                {"domain": "example.test", "host_only": True},
                "sub.example.test",
            )
        )

    def test_netscape_cookies_txt_and_header_injection_refusal(self) -> None:
        future = int(time.time()) + 3600
        text = (
            "# Netscape HTTP Cookie File\n"
            f".example.test\tTRUE\t/\tTRUE\t{future}\tsession\tabc123\n"
            f"#HttpOnly_app.example.test\tFALSE\t/\tTRUE\t{future}\thttp_only\tok\n"
            "bad.example.test\tFALSE\t/\tFALSE\t0\tbad\tbad;value\n"
        )
        parsed = parse_cookie_export(text, name="cookies.txt")
        self.assertEqual(parsed["format"], "netscape")
        cookies = {item["name"]: item for item in parsed["cookies"]}
        self.assertIn("session", cookies)
        self.assertTrue(cookies["http_only"]["http_only"])
        self.assertNotIn("bad", cookies)
        header, names = build_cookie_header(
            list(parsed["cookies"]), host="app.example.test"
        )
        self.assertEqual(sorted(names), ["http_only", "session"])
        self.assertTrue(header.startswith("Cookie: "))

    def test_malformed_and_empty_exports_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_cookie_export(b"\x00\x01", name="bad.bin")
        with self.assertRaises(ValueError):
            parse_cookie_export("", name="empty.txt")
        with self.assertRaises(ValueError):
            parse_cookie_export("{broken", name="bad.json")
        with self.assertRaises(ValueError):
            parse_cookie_export(
                json.dumps([{"name": "x", "value": "v\nInjected: yes", "domain": "a.test"}]),
                name="inject.json",
            )


class CookieHeaderFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _export(self, name: str, content: str) -> Path:
        path = self.root / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_import_creates_owner_only_host_scoped_header_file(self) -> None:
        export = self._export(
            "cookies.json",
            json.dumps(
                {
                    "cookies": [
                        {
                            "name": "session",
                            "value": "SECRET_VALUE",
                            "domain": "app.example.test",
                            "path": "/",
                        },
                        {
                            "name": "cross",
                            "value": "CROSS_VALUE",
                            "domain": "other.example.test",
                            "path": "/",
                        },
                    ]
                }
            ),
        )
        output = self.root / "app.headers"
        summary = import_cookies_to_header_file(
            export, output_path=output, host="app.example.test", label="alice"
        )
        self.assertEqual(summary["cookie_count"], 1)
        self.assertEqual(summary["cookie_names"], ["session"])
        self.assertEqual(summary["permissions"], "0600")
        self.assertFalse(summary["raw_values_returned"])
        self.assertFalse(summary["network_request_sent"])
        self.assertNotIn("SECRET_VALUE", json.dumps(summary))
        self.assertNotIn("CROSS_VALUE", json.dumps(summary))
        self.assertEqual(
            stat.S_IMODE(output.stat().st_mode),
            0o600,
        )
        self.assertEqual(output.read_text(encoding="utf-8"), "Cookie: session=SECRET_VALUE\n")
        # Refuses to overwrite an existing file.
        with self.assertRaises(ValueError):
            import_cookies_to_header_file(
                export, output_path=output, host="app.example.test"
            )
        self.assertEqual(output.read_text(encoding="utf-8"), "Cookie: session=SECRET_VALUE\n")

    def test_symlinks_missing_parent_and_no_matching_cookie_refused(self) -> None:
        export = self._export(
            "cookies.json",
            json.dumps(
                [
                    {
                        "name": "only",
                        "value": "v",
                        "domain": "other.example.test",
                        "path": "/",
                    }
                ]
            ),
        )
        with self.assertRaises(ValueError):
            import_cookies_to_header_file(
                export, output_path=self.root / "out.headers", host="app.example.test"
            )
        with self.assertRaises(ValueError):
            import_cookies_to_header_file(
                export,
                output_path=self.root / "missing" / "out.headers",
                host="other.example.test",
            )
        symlink = self.root / "link.json"
        symlink.symlink_to(export)
        with self.assertRaises(PermissionError):
            import_cookies_to_header_file(
                symlink,
                output_path=self.root / "out.headers",
                host="other.example.test",
            )


class CookieImportCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "cookies",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.export = self.root / "cookies.json"
        self.export.write_text(
            json.dumps(
                [
                    {
                        "name": "session",
                        "value": "SECRET_COOKIE_VALUE",
                        "domain": "app.example.test",
                        "path": "/",
                    }
                ]
            ),
            encoding="utf-8",
        )

    def _run(self, *args: str) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(list(args) + ["--data-dir", str(self.root)])
        return code, output.getvalue()

    def test_cli_imports_in_scope_host_and_redacts_values(self) -> None:
        target = self.root / "headers.txt"
        code, output = self._run(
            "live",
            "session-import",
            self.engagement_id,
            "--origin",
            "https://app.example.test",
            "--export",
            str(self.export),
            "--output",
            str(target),
            "--label",
            "alice",
        )
        self.assertEqual(code, 0)
        summary = json.loads(output)
        self.assertEqual(summary["host"], "app.example.test")
        self.assertEqual(summary["cookie_names"], ["session"])
        self.assertNotIn("SECRET_COOKIE_VALUE", output)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_cli_refuses_out_of_scope_origin_without_writing(self) -> None:
        target = self.root / "headers.txt"
        code, output = self._run(
            "live",
            "session-import",
            self.engagement_id,
            "--origin",
            "https://evil.example.test",
            "--export",
            str(self.export),
            "--output",
            str(target),
        )
        self.assertEqual(code, 2)
        self.assertIn("outside the Engagement scope", output)
        self.assertFalse(target.exists())
        self.assertNotIn("SECRET_COOKIE_VALUE", output)


if __name__ == "__main__":
    unittest.main()
