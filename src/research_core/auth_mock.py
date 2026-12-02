"""Deterministic synthetic authentication, recovery, MFA, and session state.

Credentials, MFA codes, session tokens, and reset tokens are inert synthetic
fixtures. Only hashes are persisted. Raw values are returned only to the local
caller that requested them and are never placed in ordinary API responses.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from research_core.store import Store


SYNTHETIC_ACCOUNTS = {
    "account-a": {
        "role": "USER",
        "tenant": "tenant-a",
        "email": "alice@example.test",
        "password": "Synthetic-A!",
        "mfa_enabled": False,
        "mfa_code": "",
    },
    "account-b": {
        "role": "USER",
        "tenant": "tenant-b",
        "email": "bob@example.test",
        "password": "Synthetic-B!",
        "mfa_enabled": False,
        "mfa_code": "",
    },
    "account-admin": {
        "role": "ADMIN",
        "tenant": "tenant-a",
        "email": "admin@example.test",
        "password": "Synthetic-Admin!",
        "mfa_enabled": True,
        "mfa_code": "246810",
    },
    "account-mfa": {
        "role": "USER",
        "tenant": "tenant-a",
        "email": "mfa@example.test",
        "password": "Synthetic-MFA!",
        "mfa_enabled": True,
        "mfa_code": "135790",
    },
}
SESSION_TTL_SECONDS = 3600
RESET_TTL_SECONDS = 900


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_secret(value: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}:{digest.hex()}"


def _verify_secret(value: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split(":", 1)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", value.encode("utf-8"), bytes.fromhex(salt_hex), 120_000
    )
    return secrets.compare_digest(candidate.hex(), digest_hex)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _token_ref(token: str) -> str:
    return _token_hash(token)[:16]


class SyntheticAuthDomain:
    def __init__(self, store: Store):
        self.store = store

    def seed_engagement(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Authentication fixture Engagement does not exist")
        now = _now()
        with self.store._connect(immediate=True) as connection:
            for label, fixture in SYNTHETIC_ACCOUNTS.items():
                account_id = f"auth-{label}"
                connection.execute(
                    """
                    INSERT OR IGNORE INTO synthetic_auth_accounts
                        (engagement_id, account_id, label, role, tenant, email,
                         state, credential_hash, mfa_enabled, mfa_code_hash,
                         failed_attempts, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        engagement_id,
                        account_id,
                        label,
                        fixture["role"],
                        fixture["tenant"],
                        fixture["email"],
                        _hash_secret(str(fixture["password"])),
                        1 if fixture["mfa_enabled"] else 0,
                        _hash_secret(str(fixture["mfa_code"]))
                        if fixture["mfa_enabled"]
                        else "",
                        now,
                        now,
                    ),
                )
        return {
            "engagement_id": engagement_id,
            "accounts": len(self.list_accounts(engagement_id)),
        }

    def ensure_seeded(self, engagement_id: str) -> None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM synthetic_auth_accounts WHERE engagement_id = ? LIMIT 1",
                (engagement_id,),
            ).fetchone()
        if row is None:
            self.seed_engagement(engagement_id)

    def _raw_account(self, engagement_id: str, label: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM synthetic_auth_accounts "
                "WHERE engagement_id = ? AND label = ?",
                (engagement_id, label),
            ).fetchone()
        return dict(row) if row is not None else None

    def get_account(self, engagement_id: str, label: str) -> dict[str, object] | None:
        raw = self._raw_account(engagement_id, label)
        if raw is None:
            return None
        return {
            key: raw[key]
            for key in (
                "account_id",
                "label",
                "role",
                "tenant",
                "email",
                "state",
                "mfa_enabled",
                "failed_attempts",
                "created_at",
                "updated_at",
            )
        }

    def list_accounts(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT account_id, label, role, tenant, email, state, "
                "mfa_enabled, failed_attempts, created_at, updated_at "
                "FROM synthetic_auth_accounts WHERE engagement_id = ? "
                "ORDER BY label",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _record_attempt(
        self,
        engagement_id: str,
        *,
        label: str,
        stage: str,
        outcome: str,
        reason: str = "",
        detail: dict[str, object] | None = None,
    ) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO synthetic_auth_attempts
                    (attempt_id, engagement_id, account_label, stage, outcome,
                     reason, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    engagement_id,
                    label,
                    stage,
                    outcome,
                    reason,
                    json.dumps(detail or {}, sort_keys=True),
                    _now(),
                ),
            )

    def list_attempts(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthetic_auth_attempts WHERE engagement_id = ? "
                "ORDER BY created_at, attempt_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(str(item.pop("detail_json")))
            result.append(item)
        return result

    def _create_session(
        self,
        engagement_id: str,
        account: dict[str, object],
        *,
        auth_level: str,
        secure: bool,
        rotated_from: str | None = None,
    ) -> tuple[str, dict[str, object]]:
        token = secrets.token_urlsafe(24)
        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO synthetic_auth_sessions
                    (session_id, engagement_id, account_id, account_label,
                     auth_level, role, tenant, state, token_hash, rotated_from,
                     created_at, expires_at, last_activity_at, revoked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?, NULL)
                """,
                (
                    session_id,
                    engagement_id,
                    account["account_id"],
                    account["label"],
                    auth_level,
                    account["role"],
                    account["tenant"],
                    _token_hash(token),
                    rotated_from,
                    now.isoformat(),
                    (now + timedelta(seconds=SESSION_TTL_SECONDS)).isoformat(),
                    now.isoformat(),
                ),
            )
            connection.execute(
                """
                INSERT INTO synthetic_auth_session_events
                    (event_id, engagement_id, session_id, event, detail_json,
                     created_at)
                VALUES (?, ?, ?, 'CREATED', ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    engagement_id,
                    session_id,
                    json.dumps(
                        {"auth_level": auth_level, "rotated_from": rotated_from},
                        sort_keys=True,
                    ),
                    now.isoformat(),
                ),
            )
        return token, {
            "session_id": session_id,
            "session_ref": _token_ref(token),
            "auth_level": auth_level,
            "role": account["role"],
            "tenant": account["tenant"],
            "expires_at": (now + timedelta(seconds=SESSION_TTL_SECONDS)).isoformat(),
            "cookie_attributes": {
                "Secure": secure,
                "HttpOnly": secure,
                "SameSite": "Lax" if secure else "None",
            },
        }

    @staticmethod
    def _public_session(session: dict[str, object]) -> dict[str, object]:
        return {
            key: value
            for key, value in session.items()
            if key != "session_id"
        }

    def _session_by_token(self, token: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM synthetic_auth_sessions "
                "WHERE token_hash = ?",
                (_token_hash(token),),
            ).fetchone()
        return dict(row) if row is not None else None

    def _revoke_session(self, session_id: str, *, reason: str) -> None:
        now = _now()
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE synthetic_auth_sessions SET state = 'REVOKED', "
                "revoked_at = ? WHERE session_id = ?",
                (now, session_id),
            )
            row = connection.execute(
                "SELECT engagement_id FROM synthetic_auth_sessions "
                "WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is not None:
                connection.execute(
                    """
                    INSERT INTO synthetic_auth_session_events
                        (event_id, engagement_id, session_id, event, detail_json,
                         created_at)
                    VALUES (?, ?, ?, 'REVOKED', ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        row["engagement_id"],
                        session_id,
                        json.dumps({"reason": reason}, sort_keys=True),
                        now,
                    ),
                )

    def create_pre_auth_session(
        self, engagement_id: str, *, label: str
    ) -> dict[str, object]:
        self.ensure_seeded(engagement_id)
        account = self._raw_account(engagement_id, label)
        if account is None:
            raise KeyError("Synthetic authentication account does not exist")
        token, session = self._create_session(
            engagement_id, account, auth_level="NONE", secure=False
        )
        return {**self._public_session(session), "session_token": token}

    def login(
        self,
        engagement_id: str,
        *,
        label: str,
        credential: str,
        mfa_code: str | None = None,
        secure: bool = True,
        pre_auth_session_token: str | None = None,
    ) -> dict[str, object]:
        self.ensure_seeded(engagement_id)
        account = self._raw_account(engagement_id, label)
        if account is None:
            self._record_attempt(
                engagement_id,
                label=label,
                stage="PRIMARY",
                outcome="REJECTED",
                reason="unknown_account" if not secure else "invalid_credentials",
            )
            body = {
                "authenticated": False,
                "auth_stage": "ANONYMOUS",
                "mfa_required": False,
                "mfa_bypassed": False,
                "session_created": False,
                "error_code": (
                    "UNKNOWN_ACCOUNT" if not secure else "INVALID_CREDENTIALS"
                ),
                "synthetic": True,
            }
            if not secure:
                body["account_exists"] = False
            return {"status": 401, "body": body, "session_token": None}
        if str(account["state"]) != "ACTIVE":
            self._record_attempt(
                engagement_id,
                label=label,
                stage="PRIMARY",
                outcome="REJECTED",
                reason="account_disabled",
            )
            return {
                "status": 403,
                "body": {
                    "authenticated": False,
                    "auth_stage": "ANONYMOUS",
                    "mfa_required": False,
                    "mfa_bypassed": False,
                    "session_created": False,
                    "error_code": "ACCOUNT_DISABLED",
                    "synthetic": True,
                },
                "session_token": None,
            }
        if not _verify_secret(credential, str(account["credential_hash"])):
            self._record_attempt(
                engagement_id,
                label=label,
                stage="PRIMARY",
                outcome="REJECTED",
                reason="invalid_password" if not secure else "invalid_credentials",
            )
            body = {
                "authenticated": False,
                "auth_stage": "ANONYMOUS",
                "mfa_required": False,
                "mfa_bypassed": False,
                "session_created": False,
                "error_code": (
                    "INVALID_PASSWORD" if not secure else "INVALID_CREDENTIALS"
                ),
                "synthetic": True,
            }
            if not secure:
                body["account_exists"] = True
            return {"status": 401, "body": body, "session_token": None}
        mfa_enabled = bool(account["mfa_enabled"])
        if mfa_enabled and mfa_code is None:
            if secure:
                self._record_attempt(
                    engagement_id,
                    label=label,
                    stage="MFA",
                    outcome="CHALLENGE",
                    reason="mfa_required",
                )
                return {
                    "status": 401,
                    "body": {
                        "authenticated": False,
                        "auth_stage": "MFA_REQUIRED",
                        "mfa_required": True,
                        "mfa_bypassed": False,
                        "session_created": False,
                        "error_code": "MFA_REQUIRED",
                        "synthetic": True,
                    },
                    "session_token": None,
                }
            self._record_attempt(
                engagement_id,
                label=label,
                stage="MFA",
                outcome="BYPASSED",
                reason="primary_authentication_completed_session",
            )
            token, session = self._create_session(
                engagement_id,
                account,
                auth_level="PRIMARY",
                secure=secure,
            )
            return {
                "status": 200,
                "body": {
                    "authenticated": True,
                    "auth_stage": "AUTHENTICATED",
                    "mfa_required": False,
                    "mfa_bypassed": True,
                    "session_created": True,
                    "error_code": "",
                    **self._public_session(session),
                    "synthetic": True,
                },
                "session_token": token,
            }
        if mfa_enabled and mfa_code is not None and not _verify_secret(
            mfa_code, str(account["mfa_code_hash"])
        ):
            self._record_attempt(
                engagement_id,
                label=label,
                stage="MFA",
                outcome="REJECTED",
                reason="invalid_mfa",
            )
            return {
                "status": 401,
                "body": {
                    "authenticated": False,
                    "auth_stage": "MFA_REQUIRED",
                    "mfa_required": True,
                    "mfa_bypassed": False,
                    "session_created": False,
                    "error_code": "INVALID_MFA",
                    "synthetic": True,
                },
                "session_token": None,
            }
        auth_level = "MFA" if mfa_enabled else "PRIMARY"
        rotated = False
        pre_auth = None
        if pre_auth_session_token:
            pre_auth = self._session_by_token(pre_auth_session_token)
            if pre_auth is not None and str(pre_auth["engagement_id"]) == engagement_id:
                if secure:
                    self._revoke_session(
                        str(pre_auth["session_id"]), reason="session_rotation"
                    )
                    rotated = True
                else:
                    token = pre_auth_session_token
                    with self.store._connect(immediate=True) as connection:
                        connection.execute(
                            "UPDATE synthetic_auth_sessions SET auth_level = ?, "
                            "state = 'ACTIVE', expires_at = ?, last_activity_at = ? "
                            "WHERE session_id = ?",
                            (
                                auth_level,
                                (
                                    datetime.now(timezone.utc)
                                    + timedelta(seconds=SESSION_TTL_SECONDS)
                                ).isoformat(),
                                _now(),
                                str(pre_auth["session_id"]),
                            ),
                        )
                    self._record_attempt(
                        engagement_id,
                        label=label,
                        stage="SESSION",
                        outcome="FIXATION_REUSED",
                        reason="pre_auth_session_reused",
                    )
                    return {
                        "status": 200,
                        "body": {
                            "authenticated": True,
                            "auth_stage": "AUTHENTICATED",
                            "mfa_required": False,
                            "mfa_bypassed": False,
                            "session_created": False,
                            "session_rotated": False,
                            "session_ref": _token_ref(token),
                            "auth_level": auth_level,
                            "role": account["role"],
                            "tenant": account["tenant"],
                            "error_code": "",
                            "synthetic": True,
                        },
                        "session_token": token,
                    }
        token, session = self._create_session(
            engagement_id,
            account,
            auth_level=auth_level,
            secure=secure,
            rotated_from=str(pre_auth["session_id"]) if pre_auth else None,
        )
        self._record_attempt(
            engagement_id,
            label=label,
            stage="SESSION",
            outcome="AUTHENTICATED",
            reason="session_created",
            detail={"auth_level": auth_level},
        )
        return {
            "status": 200,
            "body": {
                "authenticated": True,
                "auth_stage": "AUTHENTICATED",
                "mfa_required": False,
                "mfa_bypassed": False,
                "session_created": True,
                "session_rotated": rotated,
                **self._public_session(session),
                "error_code": "",
                "synthetic": True,
            },
            "session_token": token,
        }

    def resolve_session(self, token: str) -> dict[str, object]:
        if not token:
            return {"valid": False, "reason": "missing_token"}
        session = self._session_by_token(token)
        if session is None:
            return {"valid": False, "reason": "unknown_session"}
        if str(session["state"]) != "ACTIVE":
            return {"valid": False, "reason": "revoked_session"}
        if datetime.fromisoformat(str(session["expires_at"])) < datetime.now(timezone.utc):
            self._revoke_session(str(session["session_id"]), reason="expired")
            return {"valid": False, "reason": "expired_session"}
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE synthetic_auth_sessions SET last_activity_at = ? "
                "WHERE session_id = ?",
                (_now(), session["session_id"]),
            )
        return {
            "valid": True,
            "session_id": str(session["session_id"]),
            "session_ref": _token_ref(token),
            "account_label": str(session["account_label"]),
            "account_id": str(session["account_id"]),
            "auth_level": str(session["auth_level"]),
            "role": str(session["role"]),
            "tenant": str(session["tenant"]),
        }

    def logout(
        self, engagement_id: str, token: str, *, secure: bool = True
    ) -> dict[str, object]:
        session = self._session_by_token(token)
        if session is None or str(session["engagement_id"]) != engagement_id:
            return {"status": 401, "body": {"session_valid": False, "reason": "unknown_session"}}
        if secure:
            self._revoke_session(str(session["session_id"]), reason="logout")
        return {
            "status": 200,
            "body": {
                "session_valid": not secure,
                "logout_completed": secure,
                "session_ref": _token_ref(token),
                "reason": "" if secure else "logout_not_enforced",
                "synthetic": True,
            },
        }

    def rotate_session(self, engagement_id: str, token: str, *, secure: bool) -> dict[str, object]:
        resolved = self.resolve_session(token)
        if not resolved.get("valid"):
            return {"status": 401, "body": {"session_rotated": False, "reason": resolved["reason"]}}
        account = self._raw_account(engagement_id, str(resolved["account_label"]))
        if account is None:
            return {"status": 401, "body": {"session_rotated": False, "reason": "unknown_account"}}
        if not secure:
            return {
                "status": 200,
                "body": {
                    "session_rotated": False,
                    "session_ref": resolved["session_ref"],
                    "reason": "rotation_not_enforced",
                    "synthetic": True,
                },
            }
        self._revoke_session(str(resolved["session_id"]), reason="rotation")
        new_token, session = self._create_session(
            engagement_id,
            account,
            auth_level=str(resolved["auth_level"]),
            secure=True,
            rotated_from=str(resolved["session_id"]),
        )
        return {
            "status": 200,
            "body": {
                "session_rotated": True,
                **self._public_session(session),
                "synthetic": True,
            },
            "session_token": new_token,
        }

    def list_sessions(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT session_id, account_label, auth_level, role, tenant, state, "
                "created_at, expires_at, last_activity_at, revoked_at "
                "FROM synthetic_auth_sessions WHERE engagement_id = ? "
                "ORDER BY created_at, session_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            session_id = str(item.pop("session_id"))
            item["session_ref"] = hashlib.sha256(
                session_id.encode("utf-8")
            ).hexdigest()[:16]
            result.append(item)
        return result

    def request_password_reset(
        self, engagement_id: str, *, label: str, secure: bool = True
    ) -> dict[str, object]:
        self.ensure_seeded(engagement_id)
        account = self._raw_account(engagement_id, label)
        token = None
        if account is not None:
            token = "reset_" + secrets.token_urlsafe(20)
            now = datetime.now(timezone.utc)
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    """
                    INSERT INTO synthetic_reset_tokens
                        (token_id, engagement_id, account_id, token_hash,
                         expires_at, single_use, used_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        engagement_id,
                        account["account_id"],
                        _token_hash(token),
                        (
                            now
                            + timedelta(
                                seconds=RESET_TTL_SECONDS if secure else 31_536_000
                            )
                        ).isoformat(),
                        1 if secure else 0,
                        now.isoformat(),
                    ),
                )
        self._record_attempt(
            engagement_id,
            label=label,
            stage="RESET_REQUEST",
            outcome="INITIATED" if token else "UNIFORM",
            reason="" if secure else "account_existence_observation",
        )
        body = {
            "reset_initiated": True,
            "delivery": "SYNTHETIC_MAILBOX",
            "token_reuse_allowed": not secure,
            "synthetic": True,
        }
        if not secure:
            body["account_exists"] = account is not None
        return {"status": 200, "body": body, "token": token}

    def _reset_token_record(
        self, engagement_id: str, label: str, token: str
    ) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                """
                SELECT reset.*, account.label
                FROM synthetic_reset_tokens AS reset
                JOIN synthetic_auth_accounts AS account
                  ON account.account_id = reset.account_id
                 AND account.engagement_id = reset.engagement_id
                WHERE reset.engagement_id = ? AND account.label = ?
                  AND reset.token_hash = ?
                """,
                (engagement_id, label, _token_hash(token)),
            ).fetchone()
        return dict(row) if row is not None else None

    def validate_reset_token(
        self, engagement_id: str, *, label: str, token: str, secure: bool = True
    ) -> dict[str, object]:
        record = self._reset_token_record(engagement_id, label, token)
        if record is None:
            return {
                "status": 400,
                "body": {
                    "token_valid": False,
                    "token_reused": False,
                    "token_expired": False,
                    "reason": "unknown_token",
                    "synthetic": True,
                },
            }
        expired = datetime.fromisoformat(str(record["expires_at"])) < datetime.now(
            timezone.utc
        )
        reused = record["used_at"] is not None
        valid = not expired and not (secure and reused and int(record["single_use"]) == 1)
        return {
            "status": 200 if valid else 400,
            "body": {
                "token_valid": valid,
                "token_reused": reused,
                "token_expired": expired,
                "token_ref": _token_ref(token),
                "synthetic": True,
            },
        }

    def reset_password(
        self,
        engagement_id: str,
        *,
        label: str,
        token: str,
        new_password: str,
        secure: bool = True,
    ) -> dict[str, object]:
        validation = self.validate_reset_token(
            engagement_id, label=label, token=token, secure=secure
        )
        if not validation["body"]["token_valid"]:
            self._record_attempt(
                engagement_id,
                label=label,
                stage="RESET",
                outcome="REJECTED",
                reason=str(validation["body"].get("reason") or "invalid_token"),
            )
            return {
                "status": 400,
                "body": {
                    "password_reset": False,
                    **validation["body"],
                    "sessions_invalidated": False,
                },
            }
        account = self._raw_account(engagement_id, label)
        now = _now()
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE synthetic_auth_accounts SET credential_hash = ?, "
                "updated_at = ? WHERE engagement_id = ? AND label = ?",
                (_hash_secret(new_password), now, engagement_id, label),
            )
            connection.execute(
                "UPDATE synthetic_reset_tokens SET used_at = ? "
                "WHERE engagement_id = ? AND token_hash = ?",
                (now, engagement_id, _token_hash(token)),
            )
        invalidated = 0
        if secure:
            with self.store._connect(immediate=True) as connection:
                rows = connection.execute(
                    "SELECT session_id FROM synthetic_auth_sessions "
                    "WHERE engagement_id = ? AND account_label = ? "
                    "AND state = 'ACTIVE'",
                    (engagement_id, label),
                ).fetchall()
            for row in rows:
                self._revoke_session(str(row["session_id"]), reason="password_reset")
                invalidated += 1
        self._record_attempt(
            engagement_id,
            label=label,
            stage="RESET",
            outcome="COMPLETED",
            reason="password_reset",
        )
        return {
            "status": 200,
            "body": {
                "password_reset": True,
                "token_valid": True,
                "token_reused": bool(validation["body"]["token_reused"]),
                "token_expired": False,
                "sessions_invalidated": invalidated,
                "synthetic": True,
            },
        }

    def apply_property_update(
        self,
        engagement_id: str,
        *,
        label: str,
        property_name: str,
        value: str,
        secure: bool,
    ) -> dict[str, object]:
        account = self._raw_account(engagement_id, label)
        if account is None:
            return {"status": 404, "body": {"property_authorized": False, "reason": "unknown_account"}}
        allowed = {"email"}
        if property_name not in allowed and secure:
            return {
                "status": 403,
                "body": {
                    "property_authorized": False,
                    "mass_assignment_applied": False,
                    "property": property_name,
                    "reason": "property_not_authorized",
                    "synthetic": True,
                },
            }
        if property_name == "email":
            column = "email"
        elif property_name == "role":
            column = "role"
        else:
            return {
                "status": 400,
                "body": {
                    "property_authorized": False,
                    "mass_assignment_applied": False,
                    "property": property_name,
                    "reason": "unsupported_property",
                    "synthetic": True,
                },
            }
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                f"UPDATE synthetic_auth_accounts SET {column} = ?, updated_at = ? "
                "WHERE engagement_id = ? AND label = ?",
                (value, _now(), engagement_id, label),
            )
        return {
            "status": 200,
            "body": {
                "property_authorized": property_name in allowed,
                "mass_assignment_applied": not secure and property_name == "role",
                "property": property_name,
                "value": value,
                "synthetic": True,
            },
        }

    def authorization_matrix(self, engagement_id: str) -> list[dict[str, object]]:
        accounts = self.list_accounts(engagement_id)
        rows = []
        for account in accounts:
            account_tenant = str(account["tenant"])
            rows.append(
                {
                    "principal": account["label"],
                    "role": account["role"],
                    "tenant": account_tenant,
                    "operation": "GET /api/rest/accounts/account-a",
                    "object_owner": "account-a",
                    "expected_access": account["label"] == "account-a",
                }
            )
            rows.append(
                {
                    "principal": account["label"],
                    "role": account["role"],
                    "tenant": account_tenant,
                    "operation": "GET /api/rest/admin/users",
                    "object_owner": "admin",
                    "expected_access": account["role"] == "ADMIN",
                }
            )
            rows.append(
                {
                    "principal": account["label"],
                    "role": account["role"],
                    "tenant": account_tenant,
                    "operation": "GET /api/rest/orgs/tenant-a/members",
                    "object_owner": "tenant-a",
                    "expected_access": account["role"] == "ADMIN"
                    and account_tenant == "tenant-a",
                }
            )
        return rows
