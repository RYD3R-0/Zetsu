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
        email: str = "",
        state: str = "ACTIVE",
        profile: dict | None = None,
        registration_source: str = "DIRECT",
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Test-account Engagement does not exist")
        if not label.strip() or not role.strip() or not tenant.strip():
            raise ValueError("Test account requires label, role, and tenant")
        if state not in {"PENDING_VERIFICATION", "ACTIVE"}:
            raise ValueError("A new test account must be pending or active")
        credential = secrets.token_urlsafe(24)
        salt = os.urandom(16)
        account_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO test_accounts
                    (account_id, engagement_id, label, role, tenant,
                     credential_hash, state, created_at, updated_at,
                     email, verified_at, profile_json, registration_source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    account_id,
                    engagement_id,
                    label.strip(),
                    role.strip(),
                    tenant.strip(),
                    _hash_credential(credential, salt),
                    state,
                    _now(),
                    _now(),
                    email.strip().lower(),
                    _json_dump(profile or {}),
                    registration_source,
                ),
            )
            for permission in permissions or ["*"]:
                connection.execute(
                    "INSERT OR IGNORE INTO test_account_permissions "
                    "(account_id, permission) VALUES (?, ?)",
                    (account_id, permission),
                )
            self._lifecycle_event(
                connection,
                engagement_id,
                account_id,
                "CREATED",
                {"label": label, "state": state, "email": email},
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
            "email": email.strip().lower(),
            "credential": credential,
            "state": state,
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
        accounts = self.store.list_test_accounts(engagement_id)
        return [
            {
                key: value
                for key, value in account.items()
                if key != "credential_hash"
            }
            for account in accounts
        ]

    def activate(self, account_id: str) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        if account["state"] not in {"PENDING_VERIFICATION", "ACTIVE"}:
            raise PermissionError("Test account cannot be activated from its state")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET state = 'ACTIVE', verified_at = ?, "
                "updated_at = ? WHERE account_id = ?",
                (_now(), _now(), account_id),
            )
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "ACTIVATED",
                {"verified_at": _now()},
            )
        return self.store.get_test_account(account_id)  # type: ignore[return-value]

    def change_profile(
        self, account_id: str, *, updates: dict[str, object]
    ) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        allowed = {"display_name", "locale", "timezone"}
        if not updates or set(updates) - allowed:
            raise ValueError("Unsupported controlled test-account profile fields")
        profile = _json_load(str(account.get("profile_json") or "{}"))
        profile.update(updates)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET profile_json = ?, updated_at = ? "
                "WHERE account_id = ?",
                (_json_dump(profile), _now(), account_id),
            )
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "PROFILE_UPDATED",
                {"fields": sorted(updates)},
            )
        return self.store.get_test_account(account_id)  # type: ignore[return-value]

    def change_role(self, account_id: str, *, role: str) -> dict[str, object]:
        if not role.strip():
            raise ValueError("Test-account role is required")
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET role = ?, updated_at = ? WHERE account_id = ?",
                (role.strip(), _now(), account_id),
            )
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "ROLE_CHANGED",
                {"from": account["role"], "to": role.strip()},
            )
        return self.store.get_test_account(account_id)  # type: ignore[return-value]

    def issue_session(self, account_id: str) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        if account["state"] != "ACTIVE":
            raise PermissionError("Only an active controlled account can issue a session")
        permissions = [
            str(item["permission"])
            for item in self.store.list_test_account_permissions(account_id)
        ]
        session = self.store.create_account_session(
            str(account["engagement_id"]),
            label=f"{account['label']}:{uuid.uuid4().hex[:8]}",
            role=str(account["role"]),
            tenant=str(account["tenant"]),
            permissions=permissions,
        )
        with self.store._connect(immediate=True) as connection:
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "SESSION_ISSUED",
                {"session_id": session["session_id"]},
            )
        return session

    def rotate_session(
        self, account_id: str, *, session_id: str
    ) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        previous = self.store.get_account_session(session_id)
        if previous is None or previous["engagement_id"] != account["engagement_id"]:
            raise KeyError("Session does not belong to the controlled account Engagement")
        if previous["auth_state"] != "AUTHENTICATED":
            raise PermissionError("Only an authenticated session can be rotated")
        replacement = self.issue_session(account_id)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE account_sessions SET auth_state = 'ROTATED' "
                "WHERE session_id = ?",
                (session_id,),
            )
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "SESSION_ROTATED",
                {
                    "previous_session_id": session_id,
                    "replacement_session_id": replacement["session_id"],
                },
            )
        return {"previous": previous["session_id"], "replacement": replacement}

    def disable(self, account_id: str) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET state = 'DISABLED', updated_at = ? "
                "WHERE account_id = ?",
                (_now(), account_id),
            )
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "DISABLED",
                {},
            )
        return self.store.get_test_account(account_id)  # type: ignore[return-value]

    def cleanup(self, account_id: str) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        if account["state"] != "DISABLED":
            raise PermissionError("Only a disabled account can be cleaned up")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_accounts SET state = 'DELETED', deleted_at = ?, "
                "updated_at = ? WHERE account_id = ?",
                (_now(), _now(), account_id),
            )
            self._lifecycle_event(
                connection,
                str(account["engagement_id"]),
                account_id,
                "CLEANED_UP",
                {},
            )
        return self.store.get_test_account(account_id)  # type: ignore[return-value]

    def lifecycle_events(self, account_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM test_account_lifecycle_events "
                "WHERE account_id = ? ORDER BY created_at, event_id",
                (account_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _lifecycle_event(
        self,
        connection,
        engagement_id: str,
        account_id: str,
        action: str,
        detail: dict[str, object],
    ) -> None:
        connection.execute(
            """
            INSERT INTO test_account_lifecycle_events
                (event_id, engagement_id, account_id, action, detail_json,
                 created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                engagement_id,
                account_id,
                action,
                _json_dump(detail),
                _now(),
            ),
        )


class TestAccountLifecycleService:
    """Registration/verification/account lifecycle over the synthetic mailbox."""

    def __init__(
        self,
        store: Store,
        accounts: TestAccountManager,
        mailbox: object,
    ):
        self.store = store
        self.accounts = accounts
        self.mailbox = mailbox

    def register(
        self,
        engagement_id: str,
        *,
        label: str,
        role: str,
        tenant: str,
        alias_address: str,
        permissions: list[str] | None = None,
    ) -> dict[str, object]:
        account = self.accounts.create(
            engagement_id,
            label=label,
            role=role,
            tenant=tenant,
            permissions=permissions,
            email=alias_address,
            state="PENDING_VERIFICATION",
            registration_source="SYNTHETIC_MAILBOX",
        )
        message = self.mailbox.issue_verification(
            engagement_id,
            alias_address=alias_address,
            account_id=str(account["account_id"]),
            kind="VERIFICATION_LINK",
            secret=f"https://app.example.test/verify?token={uuid.uuid4().hex}",
        )
        return {
            "account": account,
            "verification_message": message,
            "credential_returned_once": True,
        }

    def verify(
        self,
        account_id: str,
        *,
        accessor: str = "account-lifecycle",
        purpose: str = "controlled-account-verification",
    ) -> dict[str, object]:
        account = self.store.get_test_account(account_id)
        if account is None:
            raise KeyError("Test account does not exist")
        if not str(account.get("email") or "").strip():
            raise ValueError("Controlled account has no approved alias")
        if account["state"] != "PENDING_VERIFICATION":
            raise PermissionError("Controlled account is not pending verification")
        secret = self.mailbox.consume_verification(
            str(account["engagement_id"]),
            alias_address=str(account["email"]),
            accessor=accessor,
            purpose=purpose,
        )
        activated = self.accounts.activate(account_id)
        return {"account": activated, "kind": secret["kind"]}

    def account_messages(
        self, engagement_id: str, *, alias_address: str
    ) -> list[dict[str, object]]:
        return self.mailbox.list_messages(
            engagement_id, alias_address=alias_address
        )


def _json_dump(value: object) -> str:
    import json

    return json.dumps(value, sort_keys=True)


def _json_load(value: str) -> dict[str, object]:
    import json

    try:
        parsed = json.loads(value or "{}")
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
