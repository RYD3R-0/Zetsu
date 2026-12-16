"""Safety-helper tests for the `live hunt` CLI.

The live path is composed from a reviewed scope. These tests pin the narrow-only
allowlist, the exact-host session binding, the type-only error surface, and the
limit validation that must happen before any network request.
"""
import unittest

from research_core.cli import (
    _host_covered,
    _narrow_allowlist,
    _safe_error,
    _session_tenant,
    _sweep_failed,
    _validate_browser_urls,
    _validate_live_limits,
)


class AllowlistTests(unittest.TestCase):
    def test_absent_request_keeps_the_scope(self) -> None:
        scope = ["linktr.ee", "*.plannthat.com"]
        self.assertEqual(_narrow_allowlist(scope, []), scope)

    def test_exact_host_in_scope_is_kept(self) -> None:
        self.assertEqual(
            _narrow_allowlist(["linktr.ee", "odesli.co"], ["linktr.ee"]),
            ["linktr.ee"],
        )

    def test_subdomain_under_scope_wildcard_is_kept(self) -> None:
        self.assertEqual(
            _narrow_allowlist(["*.example.com"], ["app.example.com"]),
            ["app.example.com"],
        )

    def test_apex_is_not_covered_by_a_wildcard(self) -> None:
        with self.assertRaises(ValueError):
            _narrow_allowlist(["*.example.com"], ["example.com"])

    def test_out_of_scope_host_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _narrow_allowlist(["victim.example"], ["attacker.example"])

    def test_broader_wildcard_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _narrow_allowlist(["app.example.com"], ["*.example.com"])

    def test_subset_wildcard_is_kept(self) -> None:
        self.assertEqual(
            _narrow_allowlist(["*.example.com"], ["*.sub.example.com"]),
            ["*.sub.example.com"],
        )

    def test_mixed_request_is_refused_not_silently_dropped(self) -> None:
        with self.assertRaises(ValueError):
            _narrow_allowlist(
                ["linktr.ee"], ["linktr.ee", "attacker.example"]
            )

    def test_malformed_wildcard_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _narrow_allowlist(["*.example.com"], ["*.*.example.com"])
        with self.assertRaises(ValueError):
            _narrow_allowlist(["*.example.com"], ["*..example.com"])


class HostCoverageTests(unittest.TestCase):
    def test_exact_and_wildcard(self) -> None:
        self.assertTrue(_host_covered("linktr.ee", ["linktr.ee"]))
        self.assertTrue(_host_covered("app.example.com", ["*.example.com"]))
        self.assertFalse(_host_covered("example.com", ["*.example.com"]))
        self.assertFalse(_host_covered("app.example.com", ["example.com"]))
        self.assertFalse(_host_covered("", ["example.com"]))

    def test_case_and_trailing_dot_are_normalised(self) -> None:
        self.assertTrue(_host_covered("LINKTR.EE", ["linktr.ee"]))
        self.assertTrue(_host_covered("linktr.ee.", ["linktr.ee"]))
        self.assertFalse(_host_covered("linktr.ee", ["*.linktr.ee"]))


class BrowserUrlTests(unittest.TestCase):
    def test_an_allowlisted_seed_is_accepted(self) -> None:
        self.assertEqual(
            _validate_browser_urls(
                ["https://linktr.ee/admin"], ["linktr.ee"]
            ),
            ("https://linktr.ee/admin",),
        )

    def test_a_non_http_seed_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _validate_browser_urls(["file:///etc/passwd"], ["linktr.ee"])

    def test_embedded_credentials_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            _validate_browser_urls(
                ["https://user:pass@linktr.ee/admin"], ["linktr.ee"]
            )

    def test_an_out_of_scope_seed_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _validate_browser_urls(
                ["https://attacker.example/admin"], ["linktr.ee"]
            )

    def test_a_fragment_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _validate_browser_urls(
                ["https://linktr.ee/admin#token"], ["linktr.ee"]
            )

    def test_a_query_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _validate_browser_urls(
                ["https://linktr.ee/admin?token=abc"], ["linktr.ee"]
            )

    def test_an_invalid_port_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            _validate_browser_urls(
                ["https://linktr.ee:99999/admin"], ["linktr.ee"]
            )


class ErrorSurfaceTests(unittest.TestCase):
    def test_error_label_is_only_the_type(self) -> None:
        exc = RuntimeError("Cookie: token-access=super-secret")
        self.assertEqual(_safe_error(exc), "RuntimeError")
        self.assertNotIn("super-secret", _safe_error(exc))


class LimitTests(unittest.TestCase):
    def test_negative_limits_are_refused(self) -> None:
        self.assertIsNotNone(_validate_live_limits(-1, 1))
        self.assertIsNotNone(_validate_live_limits(1, -1))

    def test_zero_and_positive_limits_are_allowed(self) -> None:
        self.assertIsNone(_validate_live_limits(0, 0))
        self.assertIsNone(_validate_live_limits(3, 25))


class SessionTenantTests(unittest.TestCase):
    def test_tenant_labels_are_trimmed_and_optional(self) -> None:
        import argparse

        self.assertEqual(_session_tenant(argparse.Namespace()), "")
        self.assertEqual(
            _session_tenant(argparse.Namespace(session_tenant=" tenant-a ")),
            "tenant-a",
        )
        self.assertEqual(
            _session_tenant(
                argparse.Namespace(session_tenant_b="tenant-b"), suffix="_b"
            ),
            "tenant-b",
        )

    def test_control_characters_and_oversized_labels_are_refused(self) -> None:
        import argparse

        with self.assertRaises(ValueError):
            _session_tenant(argparse.Namespace(session_tenant="tenant\n-a"))
        with self.assertRaises(ValueError):
            _session_tenant(argparse.Namespace(session_tenant="a" * 65))


class SweepResultTests(unittest.TestCase):
    def test_a_failed_status_is_a_failure(self) -> None:
        self.assertTrue(_sweep_failed({"status": "FAILED"}))
        self.assertTrue(_sweep_failed({"status": "failed"}))

    def test_an_error_or_transition_error_is_a_failure(self) -> None:
        self.assertTrue(_sweep_failed({"status": "COMPLETED", "error": "Timeout"}))
        self.assertTrue(
            _sweep_failed(
                {"status": "COMPLETED", "transition_error": "PermissionError"}
            )
        )

    def test_a_skipped_or_completed_sweep_is_not_a_failure(self) -> None:
        self.assertFalse(_sweep_failed({"status": "SKIPPED"}))
        self.assertFalse(_sweep_failed({"status": "COMPLETED"}))

    def test_a_stopped_engine_run_is_a_failure(self) -> None:
        self.assertTrue(_sweep_failed({"status": "STOPPED", "reason": "KILL_SWITCH"}))

    def test_a_non_mapping_is_a_failure(self) -> None:
        self.assertTrue(_sweep_failed(None))


if __name__ == "__main__":
    unittest.main()


class LiveHuntHandbackTests(unittest.TestCase):
    """A run that leaves the engagement ACTIVE must hand it back to the researcher."""

    class _Engagement:
        def __init__(self, state) -> None:
            self.state = state

    class _Store:
        def __init__(self, state) -> None:
            self.state = state
            self.awaited: list[str] = []

        def get_engagement(self, engagement_id):
            return LiveHuntHandbackTests._Engagement(self.state)

        def await_researcher(
            self,
            engagement_id,
            *,
            reason,
            stop_basis="EXPLICIT_TRANSITION",
        ):
            self.awaited.append(reason)

    def _run(self, store, **patch_kwargs):
        import argparse
        import contextlib
        import io
        from unittest.mock import patch

        from research_core.cli import _run_live_hunt

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
            io.StringIO()
        ):
            with patch(
                "research_core.cli._run_live_hunt_bounded", **patch_kwargs
            ):
                return _run_live_hunt(
                    store, argparse.Namespace(engagement_id="engagement")
                )

    def test_a_failed_run_hands_back_an_active_engagement(self) -> None:
        from research_core.domain import EngagementState

        store = self._Store(EngagementState.ACTIVE)
        code = self._run(store, side_effect=RuntimeError("secret=abc"))
        self.assertEqual(code, 2)
        self.assertTrue(store.awaited)

    def test_a_returned_failure_hands_back_an_active_engagement(self) -> None:
        from research_core.domain import EngagementState

        store = self._Store(EngagementState.ACTIVE)
        code = self._run(store, return_value=1)
        self.assertEqual(code, 1)
        self.assertTrue(store.awaited)

    def test_an_already_awaiting_engagement_is_not_awaited_again(self) -> None:
        from research_core.domain import EngagementState

        store = self._Store(EngagementState.AWAITING_RESEARCHER)
        code = self._run(store, return_value=0)
        self.assertEqual(code, 0)
        self.assertEqual(store.awaited, [])
