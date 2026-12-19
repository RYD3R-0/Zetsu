"""Governed GraphQL introspection convenience over the existing live path.

GraphQL schema intelligence already accepted an introspection document and could
import one from a stored approved ``RUNTIME_EXCHANGE`` record. The missing
convenience was building and executing the standard bounded introspection query
without hand-crafting JSON: the query itself is a POST, so it must still go
through Zetsu's scope, reviewed program policy, single-use permit, effect
authoriser, exact researcher approval consumed at the effect boundary and
Encrypted Evidence. This module adds:

* a deterministic, bounded standard introspection query + request builder,
* ``prepare_introspection`` (no network/approval side effects; emits the exact
  body digest and request metadata for review),
* ``execute_introspection`` (one exact POST through ``execute_live_request``;
  first call creates a pending approval, the approved second call executes
  once), and on completion imports the response body into the existing
  ApiIntelligenceService GraphQL pipeline.
"""
from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit

from research_core.graphql_protocol import (
    GRAPHQL_INTROSPECTION_OPERATION,
    GRAPHQL_INTROSPECTION_QUERY,
)
from research_core.live_request import execute_live_request
from research_core.store import EvidenceStore, Store

MAX_INTROSPECTION_QUERY_CHARS = 8 * 1024


def build_introspection_body() -> bytes:
    """Deterministic JSON body for the standard introspection query."""
    payload = {
        "operationName": GRAPHQL_INTROSPECTION_OPERATION,
        "query": GRAPHQL_INTROSPECTION_QUERY,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _request_plan(
    url: str,
    *,
    purpose: str = "GraphQL introspection schema discovery",
    headers: tuple[tuple[str, str], ...] = (),
) -> dict[str, object]:
    raw_url = str(url or "").strip()
    if not raw_url:
        raise ValueError("GraphQL introspection target URL is required")
    try:
        split = urlsplit(raw_url)
    except ValueError as exc:
        raise ValueError("GraphQL introspection target URL is invalid") from exc
    if split.scheme not in {"http", "https"} or not split.netloc:
        raise ValueError("GraphQL introspection requires an absolute HTTP(S) URL")
    clean_headers = [
        (str(name).strip(), str(value))
        for name, value in headers
        if str(name).strip()
    ]
    if not any(name.lower() == "content-type" for name, _value in clean_headers):
        clean_headers.insert(0, ("Content-Type", "application/json"))
    if not any(name.lower() == "accept" for name, _value in clean_headers):
        clean_headers.append(("Accept", "application/json"))
    body = build_introspection_body()
    return {
        "method": "POST",
        "url": raw_url,
        "path": split.path or "/",
        "origin": f"{split.scheme}://{split.netloc}",
        "purpose": str(purpose or "").strip(),
        "headers": clean_headers,
        "body": body,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_bytes": len(body),
        "operation_name": GRAPHQL_INTROSPECTION_OPERATION,
        "query_sha256": hashlib.sha256(
            GRAPHQL_INTROSPECTION_QUERY.encode("utf-8")
        ).hexdigest(),
        "network_request_sent": False,
        "approval_created": False,
        "note": (
            "Introspection is an HTTP POST. It requires STATE_CHANGING scope, a "
            "reviewed program policy permitting POST, a recovery plan and exact "
            "researcher approval consumed at send."
        ),
    }


def prepare_introspection(
    url: str,
    *,
    purpose: str = "GraphQL introspection schema discovery",
    headers: tuple[tuple[str, str], ...] = (),
) -> dict[str, object]:
    """Return a credential-safe request plan without sending or recording state."""
    plan = _request_plan(url, purpose=purpose, headers=headers)
    plan["headers"] = [
        {"name": name, "value_present": bool(value)}
        for name, value in plan["headers"]  # type: ignore[union-attr]
    ]
    # The plan is JSON-renderable; internal execution keeps the raw body bytes.
    plan["body"] = plan["body"].decode("utf-8")  # type: ignore[union-attr]
    return plan


class GraphQLIntrospectionService:
    """Prepare, execute (once approved) and import standard introspection."""

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        *,
        research_reentry: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.research_reentry = research_reentry

    def prepare(
        self,
        *,
        url: str,
        purpose: str = "GraphQL introspection schema discovery",
        headers: tuple[tuple[str, str], ...] = (),
    ) -> dict[str, object]:
        return prepare_introspection(url, purpose=purpose, headers=headers)

    def execute(
        self,
        engagement_id: str,
        *,
        url: str,
        purpose: str = "GraphQL introspection schema discovery",
        headers: tuple[tuple[str, str], ...] = (),
        rollback_plan: str = "",
        approval_id: str | None = None,
        allow_hosts: tuple[str, ...] | list[str] = (),
        local_lab: bool = False,
        label: str = "",
    ) -> dict[str, object]:
        plan = _request_plan(url, purpose=purpose, headers=headers)
        reentry_baseline = None
        if self.research_reentry is not None:
            try:
                reentry_baseline = self.research_reentry.snapshot(engagement_id)
            except (ValueError, KeyError, AttributeError):
                reentry_baseline = None
        recovery = str(rollback_plan or "").strip() or (
            "GraphQL introspection is a read-only query sent as HTTP POST; no "
            "server-side mutation is intended. If the target reports an effect, "
            "stop and reconcile manually."
        )
        live_result = execute_live_request(
            store=self.store,
            evidence_store=self.evidence_store,
            engagement_id=engagement_id,
            method="POST",
            url=str(plan["url"]),
            purpose=str(plan["purpose"] or purpose),
            headers=tuple(plan["headers"]),  # type: ignore[arg-type]
            body=plan["body"],  # type: ignore[arg-type]
            rollback_plan=recovery,
            approval_id=approval_id,
            allow_hosts=tuple(allow_hosts),
            local_lab=bool(local_lab),
        )
        result: dict[str, object] = {
            **live_result,
            "operation_name": GRAPHQL_INTROSPECTION_OPERATION,
            "body_sha256": plan["body_sha256"],
            "schema_imported": False,
        }
        if str(live_result.get("status")) == "COMPLETED":
            evidence_id = str(live_result.get("evidence_id") or "")
            try:
                from research_core.api_intelligence import ApiIntelligenceService

                origin = str(plan["origin"])
                endpoint_path = str(plan["path"])
                api = ApiIntelligenceService(self.store, self.evidence_store)
                imported = api.ingest_evidence_artifact(
                    engagement_id,
                    evidence_id,
                    base_url=origin,
                    label=str(label or "live-graphql-introspection"),
                    endpoint_path=endpoint_path,
                )
            except (ValueError, KeyError, PermissionError) as exc:
                result["schema_import_error"] = type(exc).__name__
                result["schema_import_message"] = str(exc)[:300]
            else:
                result["schema_imported"] = True
                result["introspection_import"] = imported
                if (
                    reentry_baseline is not None
                    and self.research_reentry is not None
                ):
                    try:
                        result["research_reentry"] = self.research_reentry.apply(
                            engagement_id,
                            reentry_baseline,
                            reason="GRAPHQL_INTROSPECTION_NEW_SURFACE",
                            max_features=10,
                        )
                    except (ValueError, KeyError, PermissionError) as exc:
                        result["research_reentry"] = {
                            "applied": False,
                            "reason": f"re-entry deferred ({type(exc).__name__})",
                        }
                self.store.publish_event(
                    engagement_id,
                    event_type="GRAPHQL_INTROSPECTION_COMPLETED",
                    aggregate_type="evidence",
                    aggregate_id=evidence_id,
                    payload={
                        "evidence_id": evidence_id,
                        "endpoint_path": endpoint_path,
                        "operation_count": int(
                            imported.get("endpoints_imported") or 0
                        ),
                        "features_mapped": int(imported.get("features_mapped") or 0),
                        "schema_imported": True,
                    },
                )
        return result


__all__ = [
    "GRAPHQL_INTROSPECTION_OPERATION",
    "GRAPHQL_INTROSPECTION_QUERY",
    "GraphQLIntrospectionService",
    "build_introspection_body",
    "prepare_introspection",
]
