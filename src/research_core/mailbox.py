"""Researcher identity, alias rules, and the synthetic mailbox contract.

The synthetic mailbox exercises the authorized verification workflow locally.
The IMAP adapter is a configuration-only contract: it is disabled in this phase
and fails closed instead of opening a network connection or falling back to an
unrestricted mailbox.

Secret values (verification links, OTPs, account credentials) are returned only
through an explicit secret-retrieval call with an accessor and purpose. Message
listings expose metadata and a secret handle, never the value.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from research_core.store import Store

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+\Z")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dump(value: object) -> str:
    import json

    return json.dumps(value, sort_keys=True)


def _load(value: object) -> object:
    import json

    try:
        return json.loads(str(value or "{}"))
    except json.JSONDecodeError:
        return {}


class MailboxDenied(PermissionError):
    pass


class MailboxSecretUnavailable(MailboxDenied):
    pass


class MailboxDisabled(RuntimeError):
    pass


class ResearcherIdentityService:
    """Explicit identities and alias rules; aliases are never guessed."""

    def __init__(self, store: Store):
        self.store = store

    def add_identity(
        self,
        *,
        principal_id: str,
        platform: str,
        external_id: str,
        display_name: str,
    ) -> dict[str, object]:
        if not principal_id.strip() or not platform.strip() or not external_id.strip():
            raise ValueError("Researcher identity requires principal, platform, and external ID")
        identity_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO researcher_identities
                    (identity_id, principal_id, platform, external_id,
                     display_name, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    identity_id,
                    principal_id.strip(),
                    platform.strip().upper(),
                    external_id.strip(),
                    display_name.strip() or principal_id.strip(),
                    _now(),
                ),
            )
        return self.get_identity(identity_id)  # type: ignore[return-value]

    def get_identity(self, identity_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_identities WHERE identity_id = ?",
                (identity_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def resolve_identity(
        self, platform: str, external_id: str
    ) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_identities "
                "WHERE platform = ? AND external_id = ?",
                (platform.strip().upper(), external_id.strip()),
            ).fetchone()
        return dict(row) if row is not None else None

    def add_alias(
        self,
        identity_id: str,
        engagement_id: str,
        *,
        address: str,
        purpose: str,
    ) -> dict[str, object]:
        if self.get_identity(identity_id) is None:
            raise KeyError("Researcher identity does not exist")
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Alias Engagement does not exist")
        normalized = address.strip().lower()
        if not _EMAIL.match(normalized):
            raise ValueError("Alias must be a concrete email address")
        if "*" in normalized or purpose.strip().lower() not in {
            "registration",
            "verification",
            "account",
        }:
            raise ValueError("Alias rules require a concrete address and approved purpose")
        alias_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO researcher_aliases
                    (alias_id, identity_id, engagement_id, address, purpose,
                     active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    alias_id,
                    identity_id,
                    engagement_id,
                    normalized,
                    purpose.strip().lower(),
                    _now(),
                ),
            )
        return self.get_alias(alias_id)  # type: ignore[return-value]

    def get_alias(self, alias_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_aliases WHERE alias_id = ?",
                (alias_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def require_alias(
        self, engagement_id: str, address: str
    ) -> dict[str, object]:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_aliases "
                "WHERE engagement_id = ? AND address = ? AND active = 1",
                (engagement_id, address.strip().lower()),
            ).fetchone()
        if row is None:
            raise MailboxDenied(
                "Address is not a researcher-approved alias for this Engagement"
            )
        return dict(row)

    def list_aliases(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM researcher_aliases WHERE engagement_id = ? "
                "ORDER BY created_at, alias_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]


class SyntheticMailbox:
    """Local mailbox adapter with explicit secret handles and access audit."""

    adapter_id = "synthetic-mailbox"
    mode = "MOCK_ENABLED"

    def __init__(
        self, store: Store, identities: ResearcherIdentityService | None = None
    ):
        self.store = store
        self.identities = identities or ResearcherIdentityService(store)

    def issue_verification(
        self,
        engagement_id: str,
        *,
        alias_address: str,
        account_id: str,
        kind: str,
        secret: str,
        ttl_seconds: int = 900,
        subject: str = "Verify your account",
    ) -> dict[str, object]:
        if kind not in {"VERIFICATION_LINK", "OTP", "PASSWORD_RESET"}:
            raise ValueError("Unsupported verification secret kind")
        if not secret or ttl_seconds <= 0:
            raise ValueError("Verification secret and positive TTL are required")
        alias = self.identities.require_alias(engagement_id, alias_address)
        account = self.store.get_test_account(account_id)
        if account is None or account["engagement_id"] != engagement_id:
            raise MailboxDenied("Verification message requires a controlled account")
        if str(account.get("email") or "").strip().lower() != str(alias["address"]):
            raise MailboxDenied(
                "Controlled account email does not match the approved alias"
            )
        message_id = str(uuid.uuid4())
        secret_handle = f"mailbox-secret-{uuid.uuid4()}"
        issued = datetime.now(timezone.utc)
        expires = issued + timedelta(seconds=ttl_seconds)
        preview = (
            "Verification message for a controlled test account. "
            "Secret values are available only through an authorized handle."
        )
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO mailbox_messages
                    (message_id, engagement_id, alias_id, to_address, subject,
                     message_type, body_preview, status, secret_handle,
                     provenance, issued_at, expires_at, used_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'UNUSED', ?, ?, ?, ?, NULL)
                """,
                (
                    message_id,
                    engagement_id,
                    alias["alias_id"],
                    alias["address"],
                    subject.strip(),
                    kind,
                    preview,
                    secret_handle,
                    f"synthetic-mailbox;account:{account_id}",
                    issued.isoformat(),
                    expires.isoformat(),
                ),
            )
            connection.execute(
                """
                INSERT INTO mailbox_secrets
                    (secret_handle, message_id, kind, secret_value, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (secret_handle, message_id, kind, secret, _now()),
            )
            connection.execute(
                """
                INSERT INTO mailbox_access_events
                    (event_id, message_id, secret_handle, accessor, purpose,
                     outcome, created_at)
                VALUES (?, ?, ?, 'synthetic-mailbox', 'issue-verification',
                        'ISSUED', ?)
                """,
                (str(uuid.uuid4()), message_id, secret_handle, _now()),
            )
            self.store._insert_event(
                connection,
                engagement_id,
                "MAILBOX_VERIFICATION_ISSUED",
                {
                    "message_id": message_id,
                    "account_id": account_id,
                    "kind": kind,
                    "expires_at": expires.isoformat(),
                },
            )
        return self._message_metadata(self.get_message_row(message_id))

    def issue_notification(
        self,
        engagement_id: str,
        *,
        alias_address: str,
        subject: str,
        preview: str,
        account_id: str | None = None,
    ) -> dict[str, object]:
        alias = self.identities.require_alias(engagement_id, alias_address)
        message_id = str(uuid.uuid4())
        secret_handle = f"mailbox-notification-{uuid.uuid4()}"
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO mailbox_messages
                    (message_id, engagement_id, alias_id, to_address, subject,
                     message_type, body_preview, status, secret_handle,
                     provenance, issued_at, expires_at, used_at)
                VALUES (?, ?, ?, ?, ?, 'ACCOUNT_NOTIFICATION', ?, 'NO_SECRET', ?,
                        ?, ?, ?, NULL)
                """,
                (
                    message_id,
                    engagement_id,
                    alias["alias_id"],
                    alias["address"],
                    subject.strip(),
                    preview.strip(),
                    secret_handle,
                    f"synthetic-mailbox;account:{account_id or ''}",
                    _now(),
                    (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                ),
            )
        return self._message_metadata(self.get_message_row(message_id))

    def get_message_row(self, message_id: str) -> dict[str, object]:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM mailbox_messages WHERE message_id = ?",
                (message_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Mailbox message does not exist")
        return dict(row)

    @staticmethod
    def _message_metadata(row: dict[str, object]) -> dict[str, object]:
        return {
            "message_id": row["message_id"],
            "engagement_id": row["engagement_id"],
            "to_address": row["to_address"],
            "subject": row["subject"],
            "message_type": row["message_type"],
            "body_preview": row["body_preview"],
            "status": row["status"],
            "secret_handle": row["secret_handle"],
            "provenance": row["provenance"],
            "issued_at": row["issued_at"],
            "expires_at": row["expires_at"],
            "used_at": row["used_at"],
        }

    def list_messages(
        self,
        engagement_id: str,
        *,
        alias_address: str | None = None,
    ) -> list[dict[str, object]]:
        query = "SELECT * FROM mailbox_messages WHERE engagement_id = ?"
        parameters: list[object] = [engagement_id]
        if alias_address is not None:
            query += " AND to_address = ?"
            parameters.append(alias_address.strip().lower())
        query += " ORDER BY issued_at, message_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, tuple(parameters)).fetchall()
        return [self._message_metadata(dict(row)) for row in rows]

    def retrieve_secret(
        self,
        message_id: str,
        *,
        accessor: str,
        purpose: str,
        consume: bool = False,
    ) -> dict[str, object]:
        if not accessor.strip() or not purpose.strip():
            raise MailboxDenied("Secret retrieval requires an accessor and purpose")
        row = self.get_message_row(message_id)
        handle = str(row["secret_handle"])
        now = datetime.now(timezone.utc)
        outcome = "GRANTED"
        if row["status"] in {"USED", "EXPIRED"}:
            outcome = row["status"]
            self._audit(handle, message_id, accessor, purpose, outcome)
            raise MailboxSecretUnavailable(
                f"Mailbox secret is {row['status'].lower()} and cannot be reused"
            )
        expires = datetime.fromisoformat(str(row["expires_at"]))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if now >= expires:
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    "UPDATE mailbox_messages SET status = 'EXPIRED' "
                    "WHERE message_id = ?",
                    (message_id,),
                )
            self._audit(handle, message_id, accessor, purpose, "EXPIRED")
            raise MailboxSecretUnavailable("Mailbox secret has expired")
        with self.store._connect() as connection:
            secret_row = connection.execute(
                "SELECT * FROM mailbox_secrets WHERE secret_handle = ?",
                (handle,),
            ).fetchone()
        if secret_row is None:
            self._audit(handle, message_id, accessor, purpose, "MISSING")
            raise MailboxSecretUnavailable("Mailbox secret is unavailable")
        if consume:
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    "UPDATE mailbox_messages SET status = 'USED', used_at = ? "
                    "WHERE message_id = ? AND status = 'UNUSED'",
                    (now.isoformat(), message_id),
                )
                connection.execute(
                    "UPDATE mailbox_secrets SET secret_value = '' "
                    "WHERE secret_handle = ?",
                    (handle,),
                )
        self._audit(handle, message_id, accessor, purpose, outcome)
        self.store.publish_event(
            str(row["engagement_id"]),
            event_type="MAILBOX_SECRET_ACCESSED",
            aggregate_type="mailbox_message",
            aggregate_id=message_id,
            payload={
                "accessor": accessor,
                "purpose": purpose,
                "kind": secret_row["kind"],
                "consumed": consume,
            },
        )
        return {
            "message_id": message_id,
            "kind": secret_row["kind"],
            "secret": secret_row["secret_value"],
            "consumed": consume,
        }

    def consume_verification(
        self,
        engagement_id: str,
        *,
        alias_address: str,
        accessor: str,
        purpose: str,
        kind: str | None = None,
    ) -> dict[str, object]:
        messages = [
            item
            for item in self.list_messages(
                engagement_id, alias_address=alias_address
            )
            if item["status"] == "UNUSED"
            and item["message_type"] != "ACCOUNT_NOTIFICATION"
            and (kind is None or item["message_type"] == kind)
        ]
        if not messages:
            raise MailboxSecretUnavailable(
                "No unused verification message exists for this alias"
            )
        return self.retrieve_secret(
            str(messages[0]["message_id"]),
            accessor=accessor,
            purpose=purpose,
            consume=True,
        )

    def access_events(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT event.* FROM mailbox_access_events AS event "
                "JOIN mailbox_messages AS message "
                "ON message.message_id = event.message_id "
                "WHERE message.engagement_id = ? "
                "ORDER BY event.created_at, event.event_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _audit(
        self,
        secret_handle: str,
        message_id: str,
        accessor: str,
        purpose: str,
        outcome: str,
    ) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO mailbox_access_events
                    (event_id, message_id, secret_handle, accessor, purpose,
                     outcome, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    message_id,
                    secret_handle,
                    accessor.strip(),
                    purpose.strip(),
                    outcome,
                    _now(),
                ),
            )


@dataclass(frozen=True)
class ImapAdapterConfig:
    host: str
    port: int
    username_secret_ref: str
    password_secret_ref: str
    use_tls: bool = True

    def validate(self) -> None:
        if not self.host.strip() or not (1 <= int(self.port) <= 65535):
            raise ValueError("IMAP host and port are required")
        if not self.username_secret_ref.strip() or not self.password_secret_ref.strip():
            raise ValueError("IMAP credentials must be secret references, not values")
        if not self.use_tls:
            raise ValueError("IMAP adapter requires TLS")


class ImapMailboxAdapter:
    """Disabled production-facing contract; never opens a connection."""

    adapter_id = "imap-mailbox"
    mode = "REAL_ADAPTER_AVAILABLE_BUT_DISABLED"

    def __init__(self, config: ImapAdapterConfig | None = None):
        self.config = config
        if config is not None:
            config.validate()

    def capabilities(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "mode": self.mode,
            "external_network": False,
            "contract": "MAILBOX_v1",
            "supports": ["find_verification", "retrieve_link", "retrieve_otp"],
        }

    def health(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "state": "DISABLED",
            "reason": "Strict Mock-Only phase; IMAP connectivity is not enabled.",
        }

    def connect(self):
        raise MailboxDisabled(
            "IMAP adapter is disabled and fails closed; no external mailbox "
            "connection is permitted in this phase."
        )


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def synthetic_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"
