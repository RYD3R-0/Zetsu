"""The shared path policy that keeps a read-only probe from acting.

A GET is not automatically safe: logout links, email confirmations and one-click
delete paths mutate on a bare fetch. Recon and class probing both consult this
predicate before they request a path, so its false negatives are safety bugs and
its false positives are lost coverage. Both sides are tested.
"""
from __future__ import annotations

import unittest

from research_core.origin_policy import (
    is_loopback_origin,
    is_state_changing_path,
    is_traversal_path,
)


class StateChangingPathTests(unittest.TestCase):
    def test_a_state_changing_word_is_detected(self) -> None:
        for path in (
            "/logout",
            "/account/signout",
            "/account/log-out",
            "/account/log_out",
            "/settings/delete",
            "/users/1/reset",
            "/admin/users/1/disable-mfa",
            "/billing/checkout",
            "/transfer/confirm",
            "/newsletter/unsubscribe",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_state_changing_path(path))

    def test_a_compound_name_is_detected(self) -> None:
        for path in (
            "/admin/delete-user",
            "/admin/deleteUser",
            "/admin/users/1/resetPassword",
            "/admin/delete%2Fuser",
            "/admin/delete%41ccount",
            "/admin/users?action=delete",
            "/admin/users?action=deleteAccount",
            "/%256c%256f%2567%256f%2575%2574",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_state_changing_path(path))

    def test_a_verb_in_a_host_does_not_make_a_safe_path_state_changing(self) -> None:
        self.assertFalse(
            is_state_changing_path("https://logout.example.test/account")
        )

    def test_ambiguous_commerce_words_are_deliberately_filtered(self) -> None:
        """A GET on these usually renders a form, but creates an order on some apps."""
        for path in (
            "/checkout",
            "/purchase-history",
            "/reset-password",
            "/close-up",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_state_changing_path(path))

    def test_a_traversal_path_is_detected_after_decoding(self) -> None:
        for path in (
            "/files/../../etc/passwd",
            "/files/%2e%2e/%2e%2e/etc/passwd",
            "/files/%252e%252e/etc/passwd",
            "/..",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_traversal_path(path))
        for path in ("/..hidden", "/files/a..b", "/account"):
            with self.subTest(path=path):
                self.assertFalse(is_traversal_path(path))

    def test_an_ordinary_word_is_not_detected(self) -> None:
        for path in (
            "/admin/deletion-report",
            "/billing/purchases",
            "/docs/confirmations",
            "/status/closed-incidents",
            "/search?q=account-help",
            "/admin/users",
        ):
            with self.subTest(path=path):
                self.assertFalse(is_state_changing_path(path))

    def test_an_empty_or_non_string_value_is_not_state_changing(self) -> None:
        self.assertFalse(is_state_changing_path(""))
        self.assertFalse(is_state_changing_path(None))  # type: ignore[arg-type]

    def test_loopback_policy_still_fails_closed(self) -> None:
        self.assertTrue(is_loopback_origin("http://127.0.0.1:8000"))
        self.assertTrue(is_loopback_origin("http://[::1]:8000"))
        self.assertFalse(is_loopback_origin("https://example.test"))
        self.assertFalse(is_loopback_origin("not-an-origin"))
