"""One exact policy-gated live request, shared by the CLI and dashboard.

Both entry points must execute the same path: active Engagement, reviewed program
policy, scope-derived allowlist, single-use permit, effect classification and (for
state-changing methods) exact researcher approval consumed at the effect boundary.
Keeping that composition here means the dashboard cannot drift into a weaker copy of
the CLI flow.
"""
from __future__ import annotations

from typing import Iterable

from research_core.domain import EngagementState, OperationClass, OperationIntent
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import (
    build_live_execution_engine,
    build_live_stack,
)
from research_core.live_transport import (
    MAX_REQUEST_BODY_BYTES,
    READ_ONLY_METHODS,
    STATE_CHANGING_METHODS,
)
from research_core.store import EvidenceStore, Store

__all__ = [
    "execute_live_request",
    "narrow_allowlist",
    "parse_header_lines",
    "scope_allowlist",
]


def scope_allowlist(store: Store, engagement_id: str) -> list[str]:
    """The transport allowlist a reviewed Engagement already authorises."""
    entries: list[str] = []
    for rule in store.get_active_scope_rules(engagement_id):
        pattern = str(getattr(rule, "host_pattern", "") or "").strip()
        if pattern.startswith("*."):
            entries.append(pattern)
            continue
        host = str(getattr(rule, "host", "") or "").strip()
        if host:
            entries.append(host)
    return entries


def _host_covered(host: str, entries: list[str]) -> bool:
    wanted = str(host).strip().lower().rstrip(".")
    if not wanted:
        return False
    for entry in entries:
        text = str(entry).strip().lower()
        if not text:
            continue
        if text.startswith("*."):
            suffix = text[2:].rstrip(".")
            if suffix and "*" not in suffix and wanted.endswith("." + suffix):
                return True
        elif wanted == text.rstrip("."):
            return True
    return False


def narrow_allowlist(
    scope_entries: Iterable[str], requested: Iterable[str]
) -> list[str]:
    """Keep only requested destinations the reviewed scope already covers."""
    scope = [str(item).strip() for item in scope_entries if str(item).strip()]
    wanted = [str(item).strip() for item in requested if str(item).strip()]
    if not wanted:
        return list(scope)
    kept: list[str] = []
    refused: list[str] = []
    for entry in wanted:
        text = entry.lower()
        if text.startswith("*."):
            suffix = text[2:].rstrip(".")
            if (
                not suffix
                or "*" in suffix
                or suffix.startswith(".")
                or ".." in suffix
            ):
                refused.append(entry)
                continue
            covered = False
            for scoped in scope:
                scoped_text = scoped.lower()
                if not scoped_text.startswith("*."):
                    continue
                scoped_suffix = scoped_text[2:].rstrip(".")
                if (
                    scoped_suffix
                    and "*" not in scoped_suffix
                    and (
                        suffix == scoped_suffix
                        or suffix.endswith("." + scoped_suffix)
                    )
                ):
                    covered = True
                    break
            if covered:
                kept.append(entry)
            else:
                refused.append(entry)
        elif _host_covered(text, scope):
            kept.append(entry)
        else:
            refused.append(entry)
    if refused:
        raise ValueError(
            "requested host(s) are not covered by the Engagement scope: "
            + ", ".join(sorted(refused))
        )
    if not kept:
        raise ValueError("no requested host is covered by the Engagement scope")
    return kept


def parse_header_lines(text: str) -> tuple[tuple[str, str], ...]:
    """Parse a textarea of ``Name: value`` lines without echoing values."""
    headers: list[tuple[str, str]] = []
    for number, raw in enumerate(str(text or "").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(":")
        name = name.strip()
        if not separator or not name:
            raise ValueError(f"header line {number} is not 'Name: value'")
        if any(character in value for character in ("\r", "\n")):
            raise ValueError(f"header line {number} contains a line break")
        headers.append((name, value.strip()))
    return tuple(headers)


def execute_live_request(
    *,
    store: Store,
    evidence_store: EvidenceStore,
    engagement_id: str,
    method: str,
    url: str,
    purpose: str,
    headers: tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    rollback_plan: str = "",
    approval_id: str | None = None,
    allow_hosts: Iterable[str] = (),
    local_lab: bool = False,
    agent_role: str = "EXECUTION",
    response_observer: object | None = None,
) -> dict[str, object]:
    """Execute one exact live request through the composed policy-gated stack."""
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise ValueError("unknown engagement")
    if engagement.state is not EngagementState.ACTIVE:
        raise ValueError("live request requires an ACTIVE engagement")
    cleaned_method = str(method or "").strip().upper()
    if cleaned_method not in (READ_ONLY_METHODS | STATE_CHANGING_METHODS):
        raise ValueError("method must be GET, HEAD, POST, PUT, PATCH or DELETE")
    operation_class = (
        OperationClass.STATE_CHANGING
        if cleaned_method in STATE_CHANGING_METHODS
        else OperationClass.READ_ONLY
    )
    cleaned_purpose = str(purpose or "").strip()
    if not cleaned_purpose:
        raise ValueError("purpose is required")
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("request body must be bytes")
    body_bytes = bytes(body)
    if len(body_bytes) > MAX_REQUEST_BODY_BYTES:
        raise ValueError("request body exceeds the live transport budget")
    if cleaned_method in READ_ONLY_METHODS and body_bytes:
        raise ValueError("GET/HEAD live requests must not carry a body")
    if operation_class is OperationClass.STATE_CHANGING and not str(
        rollback_plan or ""
    ).strip():
        raise ValueError("a recovery plan is required for state-changing live operations")
    allowlist = narrow_allowlist(
        scope_allowlist(store, engagement_id), allow_hosts
    )
    if not allowlist:
        raise ValueError("no destination allowlist could be derived")
    if not str(url or "").strip():
        raise ValueError("destination URL is required")
    stack = build_live_stack(
        store,
        engagement_id=engagement_id,
        allowed_cidrs_or_hosts=allowlist,
        allow_private_addresses=bool(local_lab),
        resolver=StrictResolver(allow_private=bool(local_lab)),
        sender=SocketSender(),
    )
    engine = build_live_execution_engine(
        store,
        stack=stack,
        evidence_store=evidence_store,
        response_observer=response_observer,
    )
    intent = OperationIntent(
        engagement_id=engagement_id,
        method=cleaned_method,
        url=str(url),
        operation_class=operation_class,
        purpose=cleaned_purpose,
        request_headers=tuple(headers),
        rollback_plan=str(rollback_plan or ""),
        request_body=body_bytes,
        agent_role=agent_role,
    )
    approval = str(approval_id or "").strip() or None
    result = engine.execute(intent, approval_id=approval)
    pending_id = None
    if result.status.value == "AWAITING_APPROVAL":
        from research_core.authority import operation_fingerprint

        fingerprint = operation_fingerprint(intent)
        pending = [
            item
            for item in store.list_approvals(engagement_id)
            if item["operation_fingerprint"] == fingerprint
            and item["state"] == "PENDING"
        ]
        if pending:
            pending_id = str(pending[-1]["approval_id"])
    payload: dict[str, object] = {
        "engagement_id": engagement_id,
        "operation_id": result.operation_id,
        "method": cleaned_method,
        "operation_class": operation_class.value,
        "status": result.status.value,
        "policy_outcome": result.policy_decision.outcome.value,
        "policy_reason": result.policy_decision.reason,
        "message": result.message,
        "evidence_id": result.evidence_id,
        "evidence_sha256": result.evidence_sha256,
        "approval_id": pending_id or approval,
        "state_changing": operation_class is OperationClass.STATE_CHANGING,
        "network_request_sent": result.status.value == "COMPLETED",
    }
    if pending_id:
        payload["next_step"] = (
            "review and approve the request with `zetsu approvals approve "
            f"{pending_id}`, then re-run with `--approval-id {pending_id}`"
        )
    return payload
