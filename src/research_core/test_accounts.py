"""Synthetic test-account lifecycle for authorised local mock testing.

Credentials are generated locally, returned once, and stored only as salted
PBKDF2 hashes. This module never contacts a mailbox or external identity system.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid
from dataclasses import dataclass

from research_core.store import Store


@dataclass(frozen=True)
class TestAccount:
    account_id: str
    engagement_id: str
    label: str
    role: str
    tenant: str
    state: str


def _hash_credential(credential: str, salt: bytes) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", credential.encode("utf-8"), salt, 200_000)
    return f"{salt.hex()}${digest.hex()}"


def _verify_credential(credential: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
    except ValueError:
        return False
    candidate = _hash_credential(credential, bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, stored)


class TestAccountManager:
    def __init__(self, store: Store):
        self.store = store

    def create(
        self,
        engagement_id: str,
        *,
        label: str,
        role: str,
        tenant: str,
        permissions: list[str] | None = None,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Test-account Engagement does not exist")
        if not label.strip() or not role.strip() or not tenant.strip():
            raise ValueError("Test account requires label, role, and tenant")
        credential = secrets.token_urlsafe(24)
        salt = os.urandom(16)
        account_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO test_accounts
                    (account_id, engagement_id, label, role, tenant,
                     credential_hash, state, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
                (
                    account_id,
                    engagement_id,
                    label.strip(),
                    role.strip(),
                    tenant.strip(),
                    _hash_credential(credential, salt),
                    _now(),
                    _now(),
                ),
            )
            for permission in permissions or ["*"]:
                connection.execute(
                    "INSERT OR IGNORE INTO test_account_permissions "
                    "(account_id, permission) VALUES (?, ?)",
                    (account_id, permission),
                )
            self.store._insert_event(
                connection,
                engagement_id,
                "TEST_ACCOUNT_CREATED",
                {"account_id": account_id, "label": label, "role": role},
            )
        return {
            "account_id": account_id,
            "label": label.strip(),
            "role": role.strip(),
            "tenant": tenant.strip(),
            "credential": credential,
            "state": "ACTIVE",
        }

    def authenticate(
        self,
        account_id: str,
        *,
        credential: str,
    ) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        if account["state"] != "ACTIVE":
            raise PermissionError("Test account is not active")
        if not _verify_credential(credential, str(account["credential_hash"])):
            raise PermissionError("Test-account credential is invalid")
        permissions = [
            item["permission"]
            for item in self.store.list_test_account_permissions(account_id)
        ]
        session = self.store.create_account_session(
            str(account["engagement_id"]),
            label=f"{account['label']}:{uuid.uuid4().hex[:8]}",
            role=str(account["role"]),
            tenant=str(account["tenant"]),
            permissions=permissions,
        )
        return session

    def rotate_credential(self, account_id: str) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        credential = secrets.token_urlsafe(24)
        salt = os.urandom(16)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET credential_hash = ?, updated_at = ? "
                "WHERE account_id = ?",
                (_hash_credential(credential, salt), _now(), account_id),
            )
            self.store._insert_event(
                connection,
                str(account["engagement_id"]),
                "TEST_ACCOUNT_CREDENTIAL_ROTATED",
                {"account_id": account_id},
            )
        return {
            "account_id": account_id,
            "credential": credential,
            "state": account["state"],
        }

    def set_state(self, account_id: str, *, state: str) -> dict[str, object]:
        if state not in {"ACTIVE", "DISABLED"}:
            raise ValueError("Unsupported test-account state")
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET state = ?, updated_at = ? WHERE account_id = ?",
                (state, _now(), account_id),
            )
            self.store._insert_event(
                connection,
                str(account["engagement_id"]),
                "TEST_ACCOUNT_STATE_CHANGED",
                {"account_id": account_id, "state": state},
            )
        return self.store.get_test_account(account_id)  # type: ignore[return-value]

    def list_accounts(self, engagement_id: str) -> list[dict[str, object]]:
        return self.store.list_test_accounts(engagement_id)


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
