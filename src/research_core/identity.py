"""Local researcher/approver identity assertions.

Tokens are HMAC-SHA256 signed with a local owner-only key. This is a real local
authentication mechanism for approval decisions; it does not contact an identity
provider and is not a substitute for external SSO.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from research_core.store import Store, _require_private_path

_KEY_BYTES = 32


class IdentityDenied(PermissionError):
    pass


@dataclass(frozen=True)
class IdentityClaims:
    principal_id: str
    role: str
    engagement_id: str | None
    issued_at: int
    expires_at: int


class LocalIdentityAuthority:
    def __init__(self, key_dir: Path):
        self.key_dir = Path(key_dir).expanduser().resolve()
        self._key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        self.key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(self.key_dir, "Identity key directory", directory=True)
        key_path = self.key_dir / "identity.key"
        if key_path.is_symlink():
            raise PermissionError("Identity key file must not be a symlink")
        if key_path.exists():
            _require_private_path(key_path, "Identity key file", directory=False)
            key = key_path.read_bytes()
            if len(key) != _KEY_BYTES:
                raise IdentityDenied("Identity key has an invalid length")
            return key
        key = os.urandom(_KEY_BYTES)
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            key_path.unlink(missing_ok=True)
            raise
        return key

    @staticmethod
    def _b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    @staticmethod
    def _unb64(value: str) -> bytes:
        padding = "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value + padding)

    def issue(
        self,
        *,
        principal_id: str,
        role: str,
        engagement_id: str | None = None,
        ttl_seconds: int = 900,
    ) -> str:
        if not principal_id.strip() or not role.strip():
            raise ValueError("Principal and role are required")
        if ttl_seconds <= 0:
            raise ValueError("Identity TTL must be positive")
        now = int(time.time())
        claims = {
            "principal_id": principal_id.strip(),
            "role": role.strip(),
            "engagement_id": engagement_id,
            "issued_at": now,
            "expires_at": now + ttl_seconds,
        }
        payload = self._b64(json.dumps(claims, sort_keys=True).encode("utf-8"))
        signature = self._b64(
            hmac.new(self._key, payload.encode("ascii"), hashlib.sha256).digest()
        )
        return f"{payload}.{signature}"

    def verify(self, token: str) -> IdentityClaims:
        try:
            payload, signature = token.split(".", 1)
        except ValueError as exc:
            raise IdentityDenied("Malformed identity token") from exc
        expected = self._b64(
            hmac.new(self._key, payload.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(signature, expected):
            raise IdentityDenied("Identity token signature is invalid")
        try:
            claims = json.loads(self._unb64(payload))
        except Exception as exc:
            raise IdentityDenied("Identity token payload is invalid") from exc
        if int(claims["expires_at"]) < int(time.time()):
            raise IdentityDenied("Identity token has expired")
        return IdentityClaims(
            principal_id=str(claims["principal_id"]),
            role=str(claims["role"]),
            engagement_id=claims.get("engagement_id"),
            issued_at=int(claims["issued_at"]),
            expires_at=int(claims["expires_at"]),
        )


class ApprovalIdentityService:
    def __init__(self, store: Store, authority: LocalIdentityAuthority):
        self.store = store
        self.authority = authority

    def decide(self, approval_id: str, *, token: str, approved: bool) -> dict[str, object]:
        claims = self.authority.verify(token)
        if claims.role != "APPROVER":
            raise IdentityDenied("Identity does not have the APPROVER role")
        approval = self.store.get_approval(approval_id)
        if approval is None:
            raise KeyError("Approval does not exist")
        if (
            claims.engagement_id is not None
            and claims.engagement_id != approval["engagement_id"]
        ):
            raise IdentityDenied("Identity is bound to another Engagement")
        return self.store.decide_approval(
            approval_id,
            approved=approved,
            approver=claims.principal_id,
        )
