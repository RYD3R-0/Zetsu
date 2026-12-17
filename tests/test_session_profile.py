"""Session profile validation and loading for multi-identity live hunts."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from research_core.session_profile import (
    MAX_PROFILE_BYTES,
    MAX_SESSIONS,
    load_session_profile,
    parse_session_profile,
)


def _profile(tmp: Path, name: str, document: object) -> Path:
    path = tmp / name
    path.write_text(json.dumps(document), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


class SessionProfileParsingTests(unittest.TestCase):
    def test_two_sessions_normalize_hosts_and_assign_contexts(self) -> None:
        specs = parse_session_profile(
            {
                "schema_version": 1,
                "sessions": [
                    {
                        "label": "alice",
                        "role": "USER",
                        "tenant": "tenant-a",
                        "headers_file": "alice.headers",
                        "hosts": ["APP.example.test", "app.example.test"],
                    },
                    {
                        "label": "bob",
                        "headers_file": "/abs/bob.headers",
                        "hosts": ["api.example.test"],
                    },
                ],
            }
        )
        self.assertEqual([item["account_context"] for item in specs], ["account-a", "account-b"])
        self.assertEqual(specs[0]["hosts"], ("app.example.test",))
        self.assertEqual(specs[0]["tenant"], "tenant-a")
        self.assertEqual(specs[0]["role"], "USER")
        self.assertEqual(specs[1]["role"], "USER")
        self.assertEqual(specs[1]["tenant"], "")

    def test_invalid_profiles_are_refused(self) -> None:
        base = {
            "label": "alice",
            "headers_file": "a.headers",
            "hosts": ["app.example.test"],
        }
        cases = [
            ([], "root"),
            ({"sessions": []}, "non-empty"),
            ({"sessions": [base, base]}, "distinct"),
            ({"sessions": [{**base, "extra": 1}]}, "unknown"),
            ({"sessions": [{**base, "label": ""}]}, "label"),
            ({"sessions": [{**base, "hosts": []}]}, "host"),
            ({"sessions": [{**base, "hosts": ["https://app.example.test"]}]}, "host"),
            ({"sessions": [{**base, "hosts": ["app.example.test/x"]}]}, "host"),
            ({"sessions": [{**base, "headers_file": ""}]}, "headers_file"),
            ({"sessions": [{**base, "role": "bad role!"}]}, "role"),
            ({"sessions": [{**base, "tenant": "x" * 65}]}, "tenant"),
            (
                {
                    "sessions": [
                        {**base, "label": f"user-{index}"}
                        for index in range(MAX_SESSIONS + 1)
                    ]
                },
                "at most",
            ),
            ({"schema_version": 2, "sessions": [base]}, "schema"),
            ({"unknown": 1, "sessions": [base]}, "unknown"),
        ]
        for document, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(ValueError) as caught:
                    parse_session_profile(document)
                self.assertIn(expected, str(caught.exception).lower())


class SessionProfileLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _header_file(self, name: str, value: str, mode: int = 0o600) -> Path:
        path = self.root / name
        path.write_text(f"Cookie: session={value}\n", encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_relative_headers_resolve_and_values_stay_in_memory(self) -> None:
        self._header_file("alice.headers", "alice-secret")
        self._header_file("bob.headers", "bob-secret")
        profile = _profile(
            self.root,
            "sessions.json",
            {
                "schema_version": 1,
                "sessions": [
                    {
                        "label": "alice",
                        "tenant": "tenant-a",
                        "headers_file": "alice.headers",
                        "hosts": ["app.example.test"],
                    },
                    {
                        "label": "bob",
                        "tenant": "tenant-b",
                        "headers_file": "bob.headers",
                        "hosts": ["app.example.test"],
                    },
                ],
            },
        )
        from research_core.cli import _read_session_headers

        loaded = load_session_profile(profile, header_reader=_read_session_headers)
        self.assertEqual(
            loaded[0]["headers"], (("Cookie", "session=alice-secret"),)
        )
        self.assertEqual(
            loaded[1]["headers"], (("Cookie", "session=bob-secret"),)
        )
        self.assertEqual(loaded[0]["hosts"], ("app.example.test",))
        self.assertEqual(str(loaded[0]["label"]), "alice")

    def test_loose_permissions_and_missing_headers_are_refused_without_secrets(
        self,
    ) -> None:
        self._header_file("loose.headers", "loose-secret", mode=0o644)
        profile = _profile(
            self.root,
            "sessions.json",
            {
                "sessions": [
                    {
                        "label": "alice",
                        "headers_file": "loose.headers",
                        "hosts": ["app.example.test"],
                    }
                ]
            },
        )
        from research_core.cli import _read_session_headers

        with self.assertRaises(ValueError) as caught:
            load_session_profile(profile, header_reader=_read_session_headers)
        self.assertNotIn("loose-secret", str(caught.exception))
        missing = _profile(
            self.root,
            "missing.json",
            {
                "sessions": [
                    {
                        "label": "alice",
                        "headers_file": "missing.headers",
                        "hosts": ["app.example.test"],
                    }
                ]
            },
        )
        with self.assertRaises(ValueError) as missing_caught:
            load_session_profile(missing, header_reader=_read_session_headers)
        self.assertNotIn("missing.headers", str(missing_caught.exception))

    def test_symlink_profile_and_oversized_profile_are_refused(self) -> None:
        real = _profile(
            self.root,
            "real.json",
            {
                "sessions": [
                    {
                        "label": "alice",
                        "headers_file": "a.headers",
                        "hosts": ["app.example.test"],
                    }
                ]
            },
        )
        link = self.root / "link.json"
        link.symlink_to(real)
        with self.assertRaises(PermissionError):
            load_session_profile(
                link, header_reader=lambda path: (("Cookie", "x=1"),)
            )
        huge = self.root / "huge.json"
        huge.write_text(" " * (MAX_PROFILE_BYTES + 1), encoding="utf-8")
        os.chmod(huge, 0o600)
        with self.assertRaises(ValueError):
            load_session_profile(
                huge, header_reader=lambda path: (("Cookie", "x=1"),)
            )
        self.assertTrue(real.is_file())

    def test_record_research_session_stores_role_and_tenant_metadata(self) -> None:
        from research_core.cli import _record_research_session
        from research_core.domain import ScopeRule
        from research_core.store import Store

        store = Store(self.root / "state.sqlite3")
        engagement = store.create_engagement(
            "profile-meta",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        _record_research_session(
            store,
            engagement.engagement_id,
            "alice",
            role="ADMIN",
            tenant="tenant-a",
        )
        sessions = store.list_account_sessions(engagement.engagement_id)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["label"], "alice")
        self.assertEqual(sessions[0]["role"], "ADMIN")
        self.assertEqual(sessions[0]["tenant"], "tenant-a")


if __name__ == "__main__":
    unittest.main()
