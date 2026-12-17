"""Controlled OAST callback receiver for blind SSRF/XXE/deserialization proofs.

The receiver is an **explicitly created** local service, not an implicit egress
path. It binds loopback by default; binding a non-loopback interface requires
the caller to pass ``allow_non_loopback=True``. A callback is addressed to an
unguessable per-Engagement token, so an arbitrary scanner cannot flood a known
path with useful records; requests to unknown or expired tokens are refused and
never stored.

Captured requests are target-controlled input. Sensitive headers are redacted
before persistence, header values are bounded, and the body is stored only as a
bounded preview plus length/SHA-256. When an Evidence store is supplied, the
callback observation is also saved as encrypted ``OAST_CALLBACK`` Evidence and
linked from the callback row. Callback data proves that a request arrived; it
does not by itself prove which server-side input caused it.
"""
from __future__ import annotations

import hashlib
import http.server
import ipaddress
import json
import secrets
import socketserver
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from research_core.store import EvidenceStore, Store

_MAX_BODY_BYTES = 16_384
_MAX_QUERY_CHARS = 4_096
_REDACTED_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-jwt",
        "x-id-token",
    }
)


class OastError(ValueError):
    """Raised when a token or callback request is invalid."""


@dataclass(frozen=True)
class OastToken:
    token_id: str
    token: str
    engagement_id: str
    label: str
    created_at: str
    expires_at: str
    callback_path: str

    def to_dict(self, *, base_url: str = "") -> dict[str, object]:
        url = f"{base_url.rstrip('/')}{self.callback_path}" if base_url else self.callback_path
        return {
            "token_id": self.token_id,
            "token": self.token,
            "engagement_id": self.engagement_id,
            "label": self.label,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "callback_path": self.callback_path,
            "callback_url": url,
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _is_loopback_host(host: str) -> bool:
    text = str(host or "").strip().strip("[]").lower()
    if text in {"localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _redact_headers(headers: list[tuple[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in headers:
        key = str(name).strip().lower()
        if not key:
            continue
        text = str(value).strip()
        if key in _REDACTED_HEADERS:
            result[key] = "[redacted]"
        else:
            result[key] = text[:1_024]
        if len(result) >= 64:
            break
    return result


def validate_callback_base_url(value: str) -> str:
    """Validate and normalise the public base URL for callback links.

    The receiver always serves callbacks at ``/oast/<token>``. A base URL with
    credentials, a query, a fragment, or a path prefix would make the link
    ambiguous or leak a secret into the URL, so it is refused rather than
    silently rewritten.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    if any(character.isspace() or ord(character) < 0x20 for character in text):
        raise OastError("OAST base URL contains whitespace or control characters")
    parsed = urlsplit(text)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise OastError("OAST base URL must be an absolute http(s) URL")
    try:
        parsed.port
    except ValueError as exc:
        raise OastError("OAST base URL has an invalid port") from exc
    if parsed.username or parsed.password:
        raise OastError("OAST base URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise OastError("OAST base URL must not contain a query or fragment")
    if parsed.path not in {"", "/"}:
        raise OastError("OAST base URL must not contain a path prefix")
    return f"{parsed.scheme.lower()}://{parsed.netloc}".rstrip("/")


class OastService:
    """Issue callback tokens and persist received callbacks."""

    def __init__(
        self,
        store: Store,
        *,
        evidence_store: EvidenceStore | None = None,
        base_url: str = "",
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.base_url = validate_callback_base_url(base_url)

    # -- token lifecycle ----------------------------------------------------
    def issue_token(
        self,
        engagement_id: str,
        *,
        label: str = "",
        ttl_seconds: int = 3_600,
        base_url: str | None = None,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise OastError("OAST token requires an existing Engagement")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise OastError("ttl_seconds must be an integer")
        if ttl_seconds < 1 or ttl_seconds > 7 * 24 * 3600:
            raise OastError("ttl_seconds must be between 1 second and 7 days")
        chosen_base = validate_callback_base_url(
            str(base_url if base_url is not None else self.base_url)
        )
        clean_label = " ".join(str(label or "").split())[:120]
        token = "oast_" + secrets.token_urlsafe(18)
        token_id = str(uuid.uuid4())
        now = _now()
        expires = now + timedelta(seconds=ttl_seconds)
        callback_path = f"/oast/{token}"
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO oast_tokens
                    (token_id, token, engagement_id, label, created_at, expires_at,
                     callback_count)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    token_id,
                    token,
                    engagement_id,
                    clean_label,
                    _iso(now),
                    _iso(expires),
                ),
            )
            self.store._insert_event(
                connection,
                engagement_id,
                "OAST_TOKEN_ISSUED",
                {
                    "token_id": token_id,
                    "label": clean_label,
                    "expires_at": _iso(expires),
                    "token_hint": token[:9] + "...",
                },
            )
        return OastToken(
            token_id=token_id,
            token=token,
            engagement_id=engagement_id,
            label=clean_label,
            created_at=_iso(now),
            expires_at=_iso(expires),
            callback_path=callback_path,
        ).to_dict(base_url=chosen_base)

    def token_for_id(self, token_id: str) -> dict[str, object] | None:
        """Return the token material needed to correlate one callback record."""
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM oast_tokens WHERE token_id = ?",
                (str(token_id),),
            ).fetchone()
        if row is None:
            return None
        return {
            "token_id": str(row["token_id"]),
            "token": str(row["token"]),
            "engagement_id": str(row["engagement_id"]),
            "created_at": str(row["created_at"]),
            "expires_at": str(row["expires_at"]),
            "callback_count": int(row["callback_count"]),
            "callback_path": f"/oast/{row['token']}",
        }

    def list_tokens(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM oast_tokens WHERE engagement_id = ? "
                "ORDER BY created_at, token_id",
                (engagement_id,),
            ).fetchall()
        return [
            {
                "token_id": str(row["token_id"]),
                "token": str(row["token"]),
                "label": str(row["label"]),
                "created_at": str(row["created_at"]),
                "expires_at": str(row["expires_at"]),
                "callback_count": int(row["callback_count"]),
                "callback_path": f"/oast/{row['token']}",
            }
            for row in rows
        ]

    # -- callbacks ----------------------------------------------------------
    def _token_row(self, token: str) -> dict[str, Any]:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM oast_tokens WHERE token = ?", (str(token),)
            ).fetchone()
        if row is None:
            raise OastError("unknown OAST token")
        try:
            expires = datetime.fromisoformat(str(row["expires_at"]))
        except ValueError as exc:
            raise OastError("stored OAST token expiry is malformed") from exc
        if expires < _now():
            raise OastError("OAST token has expired")
        return dict(row)

    def record_callback(
        self,
        token: str,
        *,
        method: str = "GET",
        path: str = "/",
        query: str = "",
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes = b"",
        source_address: str = "",
    ) -> dict[str, object]:
        token_row = self._token_row(token)
        if not isinstance(body, (bytes, bytearray)):
            raise OastError("callback body must be bytes")
        raw_body = bytes(body)
        if len(raw_body) > _MAX_BODY_BYTES:
            raise OastError("callback body exceeds the bound")
        if isinstance(headers, dict):
            header_items = [(str(k), str(v)) for k, v in headers.items()]
        else:
            header_items = list(headers or [])
        redacted_headers = _redact_headers(header_items)
        body_preview = raw_body.decode("utf-8", errors="replace")[:_MAX_BODY_BYTES]
        body_sha256 = hashlib.sha256(raw_body).hexdigest()
        callback_id = str(uuid.uuid4())
        received_at = _iso(_now())
        clean_method = str(method or "GET").upper()[:16]
        clean_path = str(path or "/")[:2_048]
        clean_query = str(query or "")[:_MAX_QUERY_CHARS]
        clean_source = str(source_address or "")[:128]
        evidence_id: str | None = None
        if self.evidence_store is not None:
            evidence_payload = json.dumps(
                {
                    "source": "oast-callback",
                    "callback_id": callback_id,
                    "token_id": str(token_row["token_id"]),
                    "engagement_id": str(token_row["engagement_id"]),
                    "method": clean_method,
                    "path": clean_path,
                    "query": clean_query,
                    "headers": redacted_headers,
                    "body_preview": body_preview,
                    "body_bytes": len(raw_body),
                    "body_sha256": body_sha256,
                    "source_address": clean_source,
                    "received_at": received_at,
                },
                sort_keys=True,
            ).encode("utf-8")
            evidence_id, _digest = self.evidence_store.save(
                engagement_id=str(token_row["engagement_id"]),
                evidence_type="OAST_CALLBACK",
                raw_bytes=evidence_payload,
                metadata={
                    "callback_id": callback_id,
                    "token_id": str(token_row["token_id"]),
                    "oast": True,
                    "untrusted_callback_input": True,
                },
            )
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO oast_callbacks
                    (callback_id, token_id, token, engagement_id, method, path,
                     query, headers_json, body_preview, body_bytes, body_sha256,
                     source_address, received_at, evidence_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    callback_id,
                    str(token_row["token_id"]),
                    str(token_row["token"]),
                    str(token_row["engagement_id"]),
                    clean_method,
                    clean_path,
                    clean_query,
                    json.dumps(redacted_headers, sort_keys=True),
                    body_preview,
                    len(raw_body),
                    body_sha256,
                    clean_source,
                    received_at,
                    evidence_id,
                ),
            )
            connection.execute(
                "UPDATE oast_tokens SET callback_count = callback_count + 1 "
                "WHERE token_id = ?",
                (str(token_row["token_id"]),),
            )
            self.store._insert_event(
                connection,
                str(token_row["engagement_id"]),
                "OAST_CALLBACK_RECEIVED",
                {
                    "callback_id": callback_id,
                    "token_id": str(token_row["token_id"]),
                    "method": clean_method,
                    "path": clean_path,
                    "body_bytes": len(raw_body),
                    "evidence_id": evidence_id,
                },
            )
            self.store.publish_event(
                str(token_row["engagement_id"]),
                event_type="OAST_CALLBACK_RECEIVED",
                aggregate_type="oast_callback",
                aggregate_id=callback_id,
                payload={
                    "token_id": str(token_row["token_id"]),
                    "method": clean_method,
                    "path": clean_path,
                    "body_bytes": len(raw_body),
                    "evidence_id": evidence_id,
                },
            )
        return {
            "callback_id": callback_id,
            "token_id": str(token_row["token_id"]),
            "engagement_id": str(token_row["engagement_id"]),
            "method": clean_method,
            "path": clean_path,
            "query": clean_query,
            "headers": redacted_headers,
            "body_preview": body_preview,
            "body_bytes": len(raw_body),
            "body_sha256": body_sha256,
            "source_address": clean_source,
            "received_at": received_at,
            "evidence_id": evidence_id,
        }

    def list_callbacks(
        self,
        engagement_id: str,
        *,
        token_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, object]]:
        query = (
            "SELECT * FROM oast_callbacks WHERE engagement_id = ?"
        )
        params: list[object] = [engagement_id]
        if token_id:
            query += " AND token_id = ?"
            params.append(token_id)
        query += " ORDER BY received_at, callback_id LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self.store._connect() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()
        callbacks = []
        for row in rows:
            try:
                headers = json.loads(str(row["headers_json"]))
            except (TypeError, ValueError):
                headers = {}
            callbacks.append(
                {
                    "callback_id": str(row["callback_id"]),
                    "token_id": str(row["token_id"]),
                    "engagement_id": str(row["engagement_id"]),
                    "method": str(row["method"]),
                    "path": str(row["path"]),
                    "query": str(row["query"]),
                    "headers": headers,
                    "body_preview": str(row["body_preview"]),
                    "body_bytes": int(row["body_bytes"]),
                    "body_sha256": str(row["body_sha256"]),
                    "source_address": str(row["source_address"]),
                    "received_at": str(row["received_at"]),
                    "evidence_id": row["evidence_id"],
                }
            )
        return callbacks

    def wait_for_callback(
        self,
        token_id: str,
        *,
        timeout_seconds: float = 5.0,
        poll_interval: float = 0.05,
    ) -> dict[str, object] | None:
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        while True:
            with self.store._connect() as connection:
                row = connection.execute(
                    "SELECT engagement_id FROM oast_tokens WHERE token_id = ?",
                    (str(token_id),),
                ).fetchone()
                callback = (
                    connection.execute(
                        "SELECT callback_id FROM oast_callbacks WHERE token_id = ? "
                        "ORDER BY received_at, callback_id LIMIT 1",
                        (str(token_id),),
                    ).fetchone()
                    if row is not None
                    else None
                )
            if callback is not None and row is not None:
                matches = self.list_callbacks(
                    str(row["engagement_id"]), token_id=str(token_id), limit=1
                )
                if matches:
                    return matches[0]
            if time.monotonic() >= deadline:
                return None
            time.sleep(max(0.01, poll_interval))

    # -- HTTP receiver ------------------------------------------------------
    def create_server(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        allow_non_loopback: bool = False,
    ):
        if not _is_loopback_host(host) and not allow_non_loopback:
            raise OastError(
                "OAST receiver defaults to loopback; pass allow_non_loopback=True "
                "for an explicit non-loopback bind"
            )
        service = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self) -> None:
                parsed = urlsplit(self.path)
                parts = [part for part in parsed.path.split("/") if part]
                token = parts[1] if len(parts) >= 2 and parts[0] == "oast" else ""
                if not token:
                    self._respond(404, b"unknown token")
                    return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    self._respond(400, b"malformed content length")
                    return
                if length < 0 or length > _MAX_BODY_BYTES:
                    self._respond(413, b"callback body too large")
                    return
                body = self.rfile.read(length) if length else b""
                header_items = [(name, value) for name, value in self.headers.items()]
                try:
                    service.record_callback(
                        token,
                        method=self.command,
                        path=parsed.path,
                        query=parsed.query,
                        headers=header_items,
                        body=body,
                        source_address=str(self.client_address[0]),
                    )
                except OastError as exc:
                    message = str(exc)
                    code = 404 if "unknown" in message or "expired" in message else 400
                    self._respond(code, message.encode("utf-8", "replace"))
                    return
                self._respond(200, b"ok")

            def _respond(self, status: int, payload: bytes) -> None:
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    return

            do_GET = _handle
            do_HEAD = _handle
            do_POST = _handle
            do_PUT = _handle
            do_PATCH = _handle
            do_DELETE = _handle
            do_OPTIONS = _handle

            def log_message(self, *args: object) -> None:
                return

        class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        return _Server((host, int(port)), _Handler)


__all__ = [
    "OastError",
    "OastService",
    "OastToken",
    "validate_callback_base_url",
]
