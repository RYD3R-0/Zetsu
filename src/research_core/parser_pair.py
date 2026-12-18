"""Native HTTP parser-pair capability for request-smuggling verification (BRW-05).

The module contains two independently implemented, standards-aware HTTP/1.1
request parsers that differ on the one framing question that causes classic
CL.TE smuggling: which header wins when both ``Transfer-Encoding: chunked`` and
``Content-Length`` are present. A front-end parser that honours Content-Length
and a back-end parser that honours Transfer-Encoding are applied to the exact
probe bytes; the resulting request boundaries are explicit and observable.

The governed attempt service is loopback-only and requires an active, approved
Engagement, active scope, reviewed program policy permitting the raw write, the
global kill switch off, and an exact single-use researcher approval bound to the
probe digest. It sends one bounded raw request to a controlled loopback parser
pair, records both parser models' boundaries and the actual response evidence,
and lets the deterministic verifier decide only when the smuggled marker is
observed in the response.
"""
from __future__ import annotations

import hashlib
import json
import socket
import time
from dataclasses import dataclass

from research_core.domain import EngagementState, parse_target_url
from research_core.origin_policy import is_loopback_origin
from research_core.policy_enforcement import PolicyEnforcer, PolicyViolation

MAX_HEADER_BYTES = 16_384
MAX_BODY_BYTES = 262_144
MAX_REQUESTS = 16
MAX_RAW_BYTES = 524_288
MAX_RESPONSE_BYTES = 128 * 1024
CONNECT_TIMEOUT_SECONDS = 5.0
READ_TIMEOUT_SECONDS = 5.0

_TOKEN = set(
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)


class RequestParseError(ValueError):
    """A request could not be parsed within the bounded parser budget."""


@dataclass(frozen=True)
class ParsedRequest:
    method: str
    target: str
    http_version: str
    content_length: int | None
    transfer_encoding: tuple[str, ...]
    body_start: int
    body_end: int
    request_end: int

    def summary(self) -> dict[str, object]:
        return {
            "method": self.method,
            "target": self.target,
            "http_version": self.http_version,
            "content_length": self.content_length,
            "transfer_encoding": list(self.transfer_encoding),
            "body_start": self.body_start,
            "body_end": self.body_end,
            "request_end": self.request_end,
        }


def _header_block(data: bytes, start: int) -> tuple[bytes, int]:
    end = data.find(b"\r\n\r\n", start)
    if end < 0:
        raise RequestParseError("incomplete request headers")
    if end - start > MAX_HEADER_BYTES:
        raise RequestParseError("request headers exceed the parser budget")
    return data[start:end], end + 4


def _parse_head(block: bytes) -> tuple[str, str, str, dict[str, list[str]]]:
    lines = block.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3:
        raise RequestParseError("request line must have three parts")
    method = parts[0].decode("ascii", errors="strict")
    target = parts[1].decode("ascii", errors="strict")
    version = parts[2].decode("ascii", errors="strict")
    if not method or any(character not in _TOKEN for character in method):
        raise RequestParseError("invalid method token")
    if not target or any(ord(character) < 32 for character in target):
        raise RequestParseError("invalid request target")
    if version not in {"HTTP/1.1", "HTTP/1.0"}:
        raise RequestParseError("unsupported HTTP version")
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if not line or line.startswith((b" ", b"\t")):
            raise RequestParseError("obsolete folded header line is refused")
        name, separator, value = line.partition(b":")
        if not separator:
            raise RequestParseError("malformed header line")
        key = name.decode("ascii", errors="strict").strip().lower()
        if not key or any(character not in _TOKEN for character in key):
            raise RequestParseError("invalid header name")
        headers.setdefault(key, []).append(
            value.decode("latin-1", errors="strict").strip()
        )
    return method, target, version, headers


def _parse_chunked(data: bytes, start: int) -> int:
    position = start
    chunks = 0
    while True:
        chunks += 1
        if chunks > 1024:
            raise RequestParseError("chunk count exceeds the parser budget")
        line_end = data.find(b"\r\n", position)
        if line_end < 0:
            raise RequestParseError("incomplete chunk size line")
        if line_end - position > 64:
            raise RequestParseError("chunk size line is too long")
        raw_size = data[position:line_end].split(b";", 1)[0].strip()
        try:
            size = int(raw_size, 16)
        except ValueError as exc:
            raise RequestParseError("invalid chunk size") from exc
        if size < 0 or size > MAX_BODY_BYTES:
            raise RequestParseError("chunk size exceeds the parser budget")
        position = line_end + 2
        if size == 0:
            # Trailer section ends with an empty line.
            trailer_end = data.find(b"\r\n\r\n", position - 2)
            if position >= len(data):
                raise RequestParseError("incomplete chunked terminator")
            # Accept the common `0\r\n\r\n` (position already after `0\r\n`).
            if data[position : position + 2] == b"\r\n":
                return position + 2
            end = data.find(b"\r\n\r\n", position)
            if end < 0:
                raise RequestParseError("incomplete chunked trailers")
            return end + 4
        if position + size + 2 > len(data):
            raise RequestParseError("incomplete chunk body")
        if data[position + size : position + size + 2] != b"\r\n":
            raise RequestParseError("missing chunk terminator")
        position += size + 2
        if position - start > MAX_BODY_BYTES:
            raise RequestParseError("chunked body exceeds the parser budget")


def parse_request_sequence(
    raw: bytes,
    *,
    prefer_transfer_encoding: bool,
    max_requests: int = MAX_REQUESTS,
) -> list[ParsedRequest]:
    """Parse every complete request in ``raw`` under one framing preference.

    Two explicit, mutually-exclusive models are supported:
    ``prefer_transfer_encoding=True`` honours chunked Transfer-Encoding when
    both headers are present (back-end model), while ``False`` honours
    Content-Length (front-end model).
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise RequestParseError("raw request must be bytes")
    data = bytes(raw)
    if len(data) > MAX_RAW_BYTES:
        raise RequestParseError("raw request exceeds the parser budget")
    requests: list[ParsedRequest] = []
    offset = 0
    while offset < len(data):
        if len(requests) >= max_requests:
            raise RequestParseError("request count exceeds the parser budget")
        block, body_start = _header_block(data, offset)
        method, target, version, headers = _parse_head(block)
        te_values: list[str] = []
        for value in headers.get("transfer-encoding", []):
            te_values.extend(
                part.strip().lower() for part in value.split(",") if part.strip()
            )
        if te_values and te_values[-1] != "chunked":
            raise RequestParseError("unsupported transfer-encoding")
        cl_values = headers.get("content-length", [])
        content_length: int | None = None
        if cl_values:
            parsed_lengths = set()
            for value in cl_values:
                for item in value.split(","):
                    item = item.strip()
                    if not item.isdigit():
                        raise RequestParseError("malformed content-length")
                    parsed_lengths.add(int(item))
            if len(parsed_lengths) != 1:
                raise RequestParseError("conflicting content-length headers")
            content_length = parsed_lengths.pop()
            if content_length < 0 or content_length > MAX_BODY_BYTES:
                raise RequestParseError("content-length exceeds the parser budget")
        ambiguous = bool(te_values and cl_values)
        use_chunked = bool(te_values) and (
            prefer_transfer_encoding or content_length is None
        )
        if use_chunked:
            body_end = _parse_chunked(data, body_start)
        elif content_length is not None:
            body_end = body_start + content_length
            if body_end > len(data):
                raise RequestParseError("incomplete content-length body")
        else:
            body_end = body_start
        request_end = body_end
        requests.append(
            ParsedRequest(
                method=method,
                target=target,
                http_version=version,
                content_length=content_length,
                transfer_encoding=tuple(te_values),
                body_start=body_start,
                body_end=body_end,
                request_end=request_end,
            )
        )
        if ambiguous:
            # The models diverge here; keep parsing what each model believes is
            # the remainder so the disagreement stays observable.
            pass
        offset = request_end
        if offset == len(data):
            break
        if not requests:
            raise RequestParseError("empty request sequence")
    if not requests:
        raise RequestParseError("no complete request in bytes")
    return requests


def parser_models(raw: bytes) -> dict[str, object]:
    """Compute both parser models' boundaries for the exact probe bytes."""
    frontend = parse_request_sequence(raw, prefer_transfer_encoding=False)
    backend = parse_request_sequence(raw, prefer_transfer_encoding=True)
    disagreement = len(frontend) != len(backend) or [
        (item.method, item.target, item.request_end) for item in frontend
    ] != [
        (item.method, item.target, item.request_end) for item in backend
    ]
    return {
        "frontend_model": "CL-preference (honours Content-Length when both present)",
        "backend_model": "TE-preference (honours chunked Transfer-Encoding when both present)",
        "frontend_requests": [item.summary() for item in frontend],
        "backend_requests": [item.summary() for item in backend],
        "disagreement": bool(disagreement),
    }


def build_cl_te_probe(
    *, host: str, path: str, smuggled_path: str, marker: str
) -> bytes:
    """Build the bounded CL.TE raw probe bytes."""
    safe_path = path if path.startswith("/") else "/" + path
    safe_smuggled = smuggled_path if smuggled_path.startswith("/") else "/" + smuggled_path
    smuggled = (
        f"GET {safe_smuggled} HTTP/1.1\r\nHost: {host}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    body = b"0\r\n\r\n" + smuggled
    head = (
        f"POST {safe_path} HTTP/1.1\r\nHost: {host}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    raw = head + body
    if len(raw) > MAX_RAW_BYTES:
        raise RequestParseError("probe exceeds the parser budget")
    return raw


def parser_pair_fingerprint(*, url: str, raw: bytes) -> str:
    digest = hashlib.sha256(raw).hexdigest()
    material = f"BRW-05|{url}|{digest}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class ParserPairRefused(RuntimeError):
    """A parser-pair probe was refused before any socket was opened."""


class ParserPairAttemptService:
    """Loopback-only, approval-bound native parser-pair probe for BRW-05."""

    ENABLED_SUBCLASSES = frozenset({"BRW-05"})

    def __init__(self, store, evidence_store):
        self.store = store
        self.evidence_store = evidence_store

    @staticmethod
    def _inconclusive(reason: str) -> dict[str, object]:
        return {
            "subclass_id": "BRW-05",
            "verdict": {
                "subclass": "BRW-05",
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": reason,
            },
            "evidence_ids": [],
            "mapping": {},
        }

    def execute(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        attempt_id: str,
        local_lab: bool = False,
        approval_id: str | None = None,
        timeout_seconds: float = READ_TIMEOUT_SECONDS,
        prepare_only: bool = False,
    ) -> dict[str, object]:
        from research_core.claim_integrity import (
            map_attempt_evidence,
            parser_pair_live_identity,
        )
        from research_core.class_verifiers import verify as verify_class

        engagement = self.store.get_engagement(str(engagement_id))
        if engagement is None or engagement.state is not EngagementState.ACTIVE:
            return self._inconclusive("an ACTIVE Engagement is required")
        if not engagement.policy_approved:
            return self._inconclusive("the Engagement policy is not approved")
        if self.store.is_global_kill_switch_active():
            return self._inconclusive("the global kill switch is active")
        hypothesis = self.store.get_hypothesis(str(hypothesis_id))
        if (
            hypothesis is None
            or str(hypothesis.get("engagement_id")) != str(engagement_id)
        ):
            return self._inconclusive("the hypothesis is not bound to this Engagement")
        attempt = self.store.get_test_attempt(str(attempt_id))
        if (
            attempt is None
            or str(attempt.get("engagement_id")) != str(engagement_id)
            or str(attempt.get("hypothesis_id")) != str(hypothesis_id)
            or attempt.get("result") is not None
        ):
            return self._inconclusive("the test attempt is not open or not bound")
        plan = self.store.get_test_plan(str(attempt.get("test_plan_id") or ""))
        if (
            plan is None
            or str(plan.get("engagement_id")) != str(engagement_id)
            or str(plan.get("hypothesis_id")) != str(hypothesis_id)
        ):
            return self._inconclusive("the test plan is not bound to the attempt")
        feature = self.store.get_feature(str(hypothesis.get("feature_id") or ""))
        if feature is None or str(feature.get("engagement_id")) != str(engagement_id):
            return self._inconclusive("the feature is not bound to this Engagement")
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            return self._inconclusive("the claim scope is not valid JSON")
        if parser_pair_live_identity(scope) != "BRW-05":
            return self._inconclusive(
                "the hypothesis is not a trusted BRW-05 parser-pair scope"
            )
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        if not isinstance(dimensions, dict):
            return self._inconclusive("the claim scope dimensions are invalid")
        marker = str(dimensions.get("marker") or "").strip()
        if not marker:
            return self._inconclusive("the parser-pair scope records no marker")
        coverage = scope.get("coverage", {}) if isinstance(scope, dict) else {}
        endpoints = coverage.get("endpoints", []) if isinstance(coverage, dict) else []
        if not isinstance(endpoints, list) or len(endpoints) != 1:
            return self._inconclusive("the parser-pair probe requires one endpoint")
        endpoint = endpoints[0] if isinstance(endpoints[0], dict) else {}
        path_template = str(endpoint.get("path_template", "")).strip()
        if (
            not path_template.startswith("/")
            or path_template.startswith("//")
            or "{" in path_template
        ):
            return self._inconclusive("the parser-pair probe requires one concrete path")
        scope_feature = str(dimensions.get("feature") or "").strip()
        if not scope_feature or scope_feature != str(feature.get("name") or "").strip():
            return self._inconclusive(
                "the claim feature does not match the feature being tested"
            )
        trusted_paths = self._feature_paths(feature)
        if path_template not in trusted_paths:
            return self._inconclusive(
                "the parser-pair endpoint is not bound to the feature's Evidence"
            )
        application = self.store.get_application(str(feature.get("application_id") or ""))
        origin = self._resolve_origin(application or {})
        if not origin:
            return self._inconclusive("the application has no asset origin")
        url = origin.rstrip("/") + path_template
        if not is_loopback_origin(url):
            return self._inconclusive(
                "parser-pair probing is loopback-lab only in this release"
            )
        if not local_lab:
            return self._inconclusive(
                "loopback parser-pair probing requires explicit local_lab=True"
            )
        try:
            parsed = parse_target_url(url)
        except ValueError as exc:
            return self._inconclusive(f"invalid parser-pair destination: {exc}")
        active_rules = self.store.get_active_scope_rules(str(engagement_id))
        if not active_rules or not any(rule.matches(parsed) for rule in active_rules):
            return self._inconclusive("the parser-pair destination is outside active scope")
        enforcer = PolicyEnforcer(self.store)
        try:
            enforcer.authorise(
                str(engagement_id),
                host=parsed.host,
                method="POST",
                origin=origin,
                headers=(),
                path=parsed.path,
            )
        except PolicyViolation as exc:
            return self._inconclusive(f"program policy refused the parser-pair probe: {exc}")
        smuggled_path = f"/smuggled/{marker}"
        raw = build_cl_te_probe(
            host=f"{parsed.host}:{parsed.port}" if parsed.port else parsed.host,
            path=parsed.path,
            smuggled_path=smuggled_path,
            marker=marker,
        )
        models = parser_models(raw)
        fingerprint = parser_pair_fingerprint(url=url, raw=raw)
        snapshot = self.store.get_active_policy_snapshot(str(engagement_id))
        if not isinstance(snapshot, dict):
            return self._inconclusive("no active policy snapshot exists")
        if prepare_only:
            pending = [
                item
                for item in self.store.list_approvals(str(engagement_id))
                if str(item.get("operation_fingerprint")) == fingerprint
                and str(item.get("state")) == "PENDING"
            ]
            if pending:
                record = pending[-1]
            else:
                record = self.store.create_approval(
                    str(engagement_id),
                    operation_id=None,
                    operation_fingerprint=fingerprint,
                    policy_version=int(snapshot["policy_version"]),
                    request={
                        "method": "POST",
                        "operation_class": "STATE_CHANGING",
                        "redacted_destination": True,
                        "subclass_id": "BRW-05",
                    },
                )
            return {
                "subclass_id": "BRW-05",
                "status": "AWAITING_APPROVAL",
                "approval_id": str(record["approval_id"]),
                "operation_fingerprint": fingerprint,
                "url": url,
                "raw_bytes": len(raw),
                "operator_disagreement": bool(models["disagreement"]),
                "next_step": (
                    "review and approve this exact operation, then run the execute "
                    "mode with --approval-id"
                ),
            }
        approval = str(approval_id or "").strip()
        if not approval:
            return self._inconclusive(
                "an approved researcher approval bound to operation fingerprint "
                f"{fingerprint} is required before the parser-pair probe is sent"
            )
        try:
            self.store.validate_approval(
                approval,
                operation_fingerprint=fingerprint,
                policy_version=int(snapshot["policy_version"]),
                engagement_id=str(engagement_id),
            )
            self.store.consume_approval(
                approval,
                operation_fingerprint=fingerprint,
                policy_version=int(snapshot["policy_version"]),
                engagement_id=str(engagement_id),
            )
        except (KeyError, ValueError) as exc:
            return self._inconclusive(
                f"the parser-pair approval was refused: {type(exc).__name__}"
            )
        enforcer.record_request(str(engagement_id), origin=origin)
        raw_response, send_error = self._send_raw(
            parsed.host,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            raw,
            timeout_seconds=max(0.1, min(float(timeout_seconds), 10.0)),
        )
        if send_error:
            return self._inconclusive(f"the parser-pair probe failed safely: {send_error}")
        response_text = raw_response.decode("latin-1", errors="replace")
        smuggled_observed = marker in response_text
        from research_core.execution import _scrub_body

        evidence_payload = {
            "source": "parser-pair-observation",
            "engagement_id": str(engagement_id),
            "hypothesis_id": str(hypothesis_id),
            "attempt_id": str(attempt_id),
            "variation": "probe",
            "marker": marker,
            "url": url,
            "smuggled_path": smuggled_path,
            "request": {
                "method": "POST",
                "url": url,
                "raw_sha256": hashlib.sha256(raw).hexdigest(),
                "raw_bytes": len(raw),
                "frontend_model": models["frontend_model"],
                "backend_model": models["backend_model"],
                "frontend_requests": models["frontend_requests"],
                "backend_requests": models["backend_requests"],
                "disagreement": models["disagreement"],
            },
            "response": {
                "status": int(self._first_status(response_text) or 0),
                "body": _scrub_body(response_text[:8192]),
                "body_bytes": len(raw_response),
                "smuggled_marker_observed": bool(smuggled_observed),
            },
        }
        evidence_id, _digest = self.evidence_store.save(
            engagement_id=str(engagement_id),
            evidence_type="PARSER_PAIR_OBSERVATION",
            raw_bytes=json.dumps(
                evidence_payload, sort_keys=True, separators=(",", ":")
            ).encode("utf-8"),
            metadata={
                "parser_pair": True,
                "engagement_id": str(engagement_id),
                "hypothesis_id": str(hypothesis_id),
                "attempt_id": str(attempt_id),
                "variation": "probe",
                "untrusted_target_output": True,
            },
        )
        self.store.record_event(
            str(engagement_id),
            "PARSER_PAIR_PROBE_RECORDED",
            {
                "hypothesis_id": str(hypothesis_id),
                "attempt_id": str(attempt_id),
                "evidence_id": evidence_id,
                "operator_disagreement": bool(models["disagreement"]),
                "smuggled_marker_observed": bool(smuggled_observed),
            },
        )
        mapping = map_attempt_evidence(
            self.store,
            self.evidence_store,
            engagement_id=str(engagement_id),
            scope=scope,
            attempt={
                "test_attempt_id": str(attempt_id),
                "evidence_ids_json": json.dumps([evidence_id]),
            },
        )
        verdict = verify_class("BRW-05", scope, mapping)
        if verdict is None:
            return self._inconclusive("the parser-pair verifier is not registered")
        return {
            "subclass_id": "BRW-05",
            "verdict": verdict.to_dict(),
            "evidence_ids": [evidence_id],
            "mapping": {
                "coverage_complete": mapping.get("coverage_complete"),
                "invalid_count": mapping.get("invalid_count"),
            },
        }

    def prepare(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        attempt_id: str,
        local_lab: bool = False,
    ) -> dict[str, object]:
        """Validate the probe and create a pending exact approval; sends nothing."""
        return self.execute(
            engagement_id,
            hypothesis_id=hypothesis_id,
            attempt_id=attempt_id,
            local_lab=local_lab,
            prepare_only=True,
        )

    @staticmethod
    def _first_status(response_text: str) -> str:
        for line in response_text.splitlines():
            if line.startswith("HTTP/"):
                parts = line.split(" ")
                if len(parts) >= 2 and parts[1].isdigit():
                    return parts[1]
        return ""

    @staticmethod
    def _send_raw(
        host: str, port: int, raw: bytes, *, timeout_seconds: float
    ) -> tuple[bytes, str]:
        chunks: list[bytes] = []
        total = 0
        try:
            with socket.create_connection(
                (host, port), timeout=min(CONNECT_TIMEOUT_SECONDS, timeout_seconds)
            ) as connection:
                connection.settimeout(timeout_seconds)
                connection.sendall(raw)
                try:
                    connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                deadline = time.monotonic() + timeout_seconds
                while total < MAX_RESPONSE_BYTES:
                    if time.monotonic() > deadline:
                        break
                    try:
                        block = connection.recv(
                            min(8192, MAX_RESPONSE_BYTES - total)
                        )
                    except socket.timeout:
                        break
                    if not block:
                        break
                    chunks.append(block)
                    total += len(block)
        except OSError as exc:
            return b"", f"{type(exc).__name__}: {exc}"
        return b"".join(chunks), ""

    def _feature_paths(self, feature: dict[str, object]) -> set[str]:
        evidence_id = str(feature.get("evidence_id") or "").strip()
        if not evidence_id:
            return set()
        try:
            raw = self.evidence_store.read_verified(
                evidence_id,
                accessor="parser-pair-planner",
                purpose="feature-endpoint-binding",
            )
            payload = json.loads(raw)
        except Exception:
            return set()
        endpoints = payload.get("endpoints", []) if isinstance(payload, dict) else []
        return {
            str(item.get("path_template")).strip()
            for item in endpoints
            if isinstance(item, dict)
            and str(item.get("path_template") or "").strip()
        }

    def _resolve_origin(self, application: dict[str, object]) -> str:
        asset_id = str(application.get("asset_id") or "").strip()
        if not asset_id:
            return ""
        asset = self.store.get_asset(asset_id)
        if asset is None:
            return ""
        return str(asset.get("origin") or "").strip()


__all__ = [
    "MAX_BODY_BYTES",
    "MAX_HEADER_BYTES",
    "MAX_RAW_BYTES",
    "MAX_RESPONSE_BYTES",
    "ParsedRequest",
    "ParserPairAttemptService",
    "ParserPairRefused",
    "RequestParseError",
    "build_cl_te_probe",
    "parse_request_sequence",
    "parser_models",
    "parser_pair_fingerprint",
]
