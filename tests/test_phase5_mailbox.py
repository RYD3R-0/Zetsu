"""Phase 5 WP-05 researcher identity, mailbox, and account lifecycle tests."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.mailbox import (
    ImapAdapterConfig,
    ImapMailboxAdapter,
    MailboxDenied,
    MailboxDisabled,
    MailboxSecretUnavailable,
)
from research_core.store import Store


class MailboxAndAccountLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-mailbox",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 mailbox"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.identities = self.system["identities"]
        self.mailbox = self.system["mailbox"]
        self.lifecycle = self.system["test_account_lifecycle"]
        self.accounts = self.system["test_accounts"]
        self.identity = self.identities.add_identity(
            principal_id="phase5-researcher",
            platform="hackerone",
            external_id="phase5-handle",
            display_name="Phase 5 Researcher",
        )
        self.alias = self.identities.add_alias(
            str(self.identity["identity_id"]),
            self.engagement.engagement_id,
            address="phase5-researcher@example.test",
            purpose="registration",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_identity_and_alias_rules_are_explicit(self) -> None:
        self.assertEqual(
            self.identities.resolve_identity("hackerone", "phase5-handle")[
                "identity_id"
            ],
            self.identity["identity_id"],
        )
        with self.assertRaises(ValueError):
            self.identities.add_alias(
                str(self.identity["identity_id"]),
                self.engagement.engagement_id,
                address="*.example.test",
                purpose="registration",
            )
        with self.assertRaises(ValueError):
            self.identities.add_alias(
                str(self.identity["identity_id"]),
                self.engagement.engagement_id,
                address="other@example.test",
                purpose="guessing",
            )
        with self.assertRaises(MailboxDenied):
            self.mailbox.issue_verification(
                self.engagement.engagement_id,
                alias_address="unregistered@example.test",
                account_id="missing",
                kind="OTP",
                secret="123456",
            )

    def test_synthetic_registration_and_verification_end_to_end(self) -> None:
        registration = self.lifecycle.register(
            self.engagement.engagement_id,
            label="phase5-controlled-account",
            role="USER",
            tenant="tenant-a",
            alias_address="phase5-researcher@example.test",
        )
        account = registration["account"]
        self.assertEqual(account["state"], "PENDING_VERIFICATION")
        self.assertIn("credential", account)
        messages = self.mailbox.list_messages(
            self.engagement.engagement_id,
            alias_address="phase5-researcher@example.test",
        )
        self.assertEqual(len(messages), 1)
        serialized = repr(messages)
        self.assertNotIn("token=", serialized)
        self.assertNotIn(account["credential"], serialized)
        self.assertNotIn(
            "verification-link-value", serialized
        )
        verified = self.lifecycle.verify(str(account["account_id"]))
        self.assertEqual(verified["account"]["state"], "ACTIVE")
        self.assertIsNotNone(verified["account"]["verified_at"])
        with self.assertRaises(MailboxSecretUnavailable):
            self.mailbox.consume_verification(
                self.engagement.engagement_id,
                alias_address="phase5-researcher@example.test",
                accessor="phase5-test",
                purpose="double-consumption",
            )
        session = self.accounts.authenticate(
            str(account["account_id"]), credential=str(account["credential"])
        )
        self.assertEqual(session["auth_state"], "AUTHENTICATED")
        events = self.mailbox.access_events(self.engagement.engagement_id)
        self.assertTrue(any(item["outcome"] == "GRANTED" for item in events))
        lifecycle_actions = {
            item["action"]
            for item in self.accounts.lifecycle_events(str(account["account_id"]))
        }
        self.assertIn("CREATED", lifecycle_actions)
        self.assertIn("ACTIVATED", lifecycle_actions)

    def test_profile_role_session_rotation_disable_and_cleanup(self) -> None:
        registration = self.lifecycle.register(
            self.engagement.engagement_id,
            label="phase5-lifecycle-account",
            role="USER",
            tenant="tenant-a",
            alias_address="phase5-researcher@example.test",
        )
        account_id = str(registration["account"]["account_id"])
        self.lifecycle.verify(account_id)
        updated = self.accounts.change_profile(
            account_id, updates={"display_name": "Controlled Tester"}
        )
        self.assertIn("Controlled Tester", updated["profile_json"])
        changed = self.accounts.change_role(account_id, role="ADMIN")
        self.assertEqual(changed["role"], "ADMIN")
        session = self.accounts.issue_session(account_id)
        rotated = self.accounts.rotate_session(
            account_id, session_id=str(session["session_id"])
        )
        self.assertNotEqual(
            rotated["previous"], rotated["replacement"]["session_id"]
        )
        self.assertEqual(
            self.store.get_account_session(str(session["session_id"]))[
                "auth_state"
            ],
            "ROTATED",
        )
        disabled = self.accounts.disable(account_id)
        self.assertEqual(disabled["state"], "DISABLED")
        with self.assertRaises(PermissionError):
            self.accounts.authenticate(
                account_id, credential=str(registration["account"]["credential"])
            )
        cleaned = self.accounts.cleanup(account_id)
        self.assertEqual(cleaned["state"], "DELETED")
        public = self.accounts.list_accounts(self.engagement.engagement_id)
        self.assertTrue(all("credential_hash" not in item for item in public))

    def test_expired_and_used_secrets_are_rejected(self) -> None:
        registration = self.lifecycle.register(
            self.engagement.engagement_id,
            label="phase5-expiry-account",
            role="USER",
            tenant="tenant-a",
            alias_address="phase5-researcher@example.test",
        )
        message = registration["verification_message"]
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE mailbox_messages SET expires_at = ? WHERE message_id = ?",
                (
                    (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
                    message["message_id"],
                ),
            )
        with self.assertRaises(MailboxSecretUnavailable):
            self.mailbox.retrieve_secret(
                str(message["message_id"]),
                accessor="phase5-test",
                purpose="expired-verification",
                consume=True,
            )
        row = self.mailbox.get_message_row(str(message["message_id"]))
        self.assertEqual(row["status"], "EXPIRED")

    def test_cross_engagement_access_is_denied(self) -> None:
        other = self.store.create_engagement(
            "phase5-mailbox-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other"
                )
            ],
        )
        with self.assertRaises(MailboxDenied):
            self.mailbox.issue_verification(
                other.engagement_id,
                alias_address="phase5-researcher@example.test",
                account_id="missing",
                kind="OTP",
                secret="123456",
            )
        self.assertEqual(
            self.mailbox.list_messages(other.engagement_id), []
        )

    def test_imap_contract_is_disabled_and_fails_closed(self) -> None:
        adapter = ImapMailboxAdapter(
            ImapAdapterConfig(
                host="imap.example.test",
                port=993,
                username_secret_ref="secret://researcher-mailbox/user",
                password_secret_ref="secret://researcher-mailbox/password",
                use_tls=True,
            )
        )
        self.assertEqual(adapter.health()["state"], "DISABLED")
        self.assertEqual(
            adapter.capabilities()["mode"],
            "REAL_ADAPTER_AVAILABLE_BUT_DISABLED",
        )
        with self.assertRaises(MailboxDisabled):
            adapter.connect()
        with self.assertRaises(ValueError):
            ImapAdapterConfig(
                host="",
                port=993,
                username_secret_ref="secret://user",
                password_secret_ref="secret://password",
            ).validate()
        with self.assertRaises(ValueError):
            ImapAdapterConfig(
                host="imap.example.test",
                port=993,
                username_secret_ref="",
                password_secret_ref="secret://password",
            ).validate()


if __name__ == "__main__":
    unittest.main()
