"""Deterministic, SQLite-backed synthetic workflow and file fixtures.

The module models application state only. It never executes uploaded content,
invokes shell/parsers, performs network or filesystem I/O, or contacts an
external service. Raw file bytes are never accepted or stored: uploads are
inert descriptors with declared and detected metadata only.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from urllib.parse import urlparse

from research_core.domain import OperationIntent
from research_core.store import Store


SERVER_PRICES = {"widget": 25.0, "gadget": 40.0}
INVENTORY_SKU = "widget"
COUPON_CODE = "SAVE10"
COUPON_PERCENT = 10
ORDER_TRANSITIONS = {
    "created": {"pay": "paid", "cancel": "cancelled"},
    "paid": {"cancel": "cancelled", "refund": "refunded"},
    "cancelled": {},
    "refunded": {},
}
SIGNATURE_MIME = {
    "PDF": "application/pdf",
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "JPG": "image/jpeg",
    "ZIP": "application/zip",
    "TEXT": "text/plain",
    "HTML": "text/html",
}
EXTENSION_MIME = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".zip": "application/zip",
    ".txt": "text/plain",
    ".html": "text/html",
}
MAX_FILE_BYTES = 1_000_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dump(value: object) -> str:
    return json.dumps(value, sort_keys=True)


def _load(value: str | None) -> object:
    return json.loads(str(value or "{}"))


def _headers(intent: OperationIntent) -> dict[str, str]:
    return {str(name).lower(): str(value) for name, value in intent.request_headers}


def _safe_int(value: object, default: int) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _safe_float(value: object, default: float) -> float:
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return default


class StatefulMockDomain:
    """Engagement-scoped synthetic workflow and file state machines."""

    def __init__(self, store: Store):
        self.store = store

    # ------------------------------------------------------------------
    # Seeding and isolation
    # ------------------------------------------------------------------
    def seed_engagement(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Synthetic fixture Engagement does not exist")
        now = _now()
        with self.store._connect(immediate=True) as connection:
            for owner, tenant in (("account-a", "tenant-a"), ("account-b", "tenant-b")):
                cart_id = f"cart-{owner}"
                connection.execute(
                    """
                    INSERT OR IGNORE INTO synthetic_workflow_resources
                        (engagement_id, resource_id, resource_type, owner_context,
                         tenant, state, data_json, version, created_at, updated_at)
                    VALUES (?, ?, 'CART', ?, ?, 'open', ?, 1, ?, ?)
                    """,
                    (
                        engagement_id,
                        cart_id,
                        owner,
                        tenant,
                        _dump(
                            {
                                "items": [],
                                "coupons": [],
                                "last_order_id": None,
                                "processed_actions": [],
                            }
                        ),
                        now,
                        now,
                    ),
                )
                order_id = f"order-{owner}-1"
                connection.execute(
                    """
                    INSERT OR IGNORE INTO synthetic_workflow_resources
                        (engagement_id, resource_id, resource_type, owner_context,
                         tenant, state, data_json, version, created_at, updated_at)
                    VALUES (?, ?, 'ORDER', ?, ?, 'created', ?, 1, ?, ?)
                    """,
                    (
                        engagement_id,
                        order_id,
                        owner,
                        tenant,
                        _dump(
                            {
                                "items": [
                                    {
                                        "sku": INVENTORY_SKU,
                                        "quantity": 1,
                                        "unit_price": SERVER_PRICES[INVENTORY_SKU],
                                    }
                                ],
                                "total": SERVER_PRICES[INVENTORY_SKU],
                                "payment_status": "unpaid",
                                "processed_actions": [],
                            }
                        ),
                        now,
                        now,
                    ),
                )
            connection.execute(
                """
                INSERT OR IGNORE INTO synthetic_workflow_resources
                    (engagement_id, resource_id, resource_type, owner_context,
                     tenant, state, data_json, version, created_at, updated_at)
                VALUES (?, 'inventory-widget', 'INVENTORY', 'system', 'system',
                        'available', ?, 1, ?, ?)
                """,
                (
                    engagement_id,
                    _dump(
                        {
                            "sku": INVENTORY_SKU,
                            "stock": 10,
                            "unit_price": SERVER_PRICES[INVENTORY_SKU],
                        }
                    ),
                    now,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO synthetic_workflow_resources
                    (engagement_id, resource_id, resource_type, owner_context,
                     tenant, state, data_json, version, created_at, updated_at)
                VALUES (?, ?, 'COUPON', 'system', 'system', 'active', ?, 1, ?, ?)
                """,
                (
                    engagement_id,
                    f"coupon-{COUPON_CODE}",
                    _dump(
                        {
                            "code": COUPON_CODE,
                            "percent": COUPON_PERCENT,
                            "max_uses": 1,
                            "uses": 0,
                        }
                    ),
                    now,
                    now,
                ),
            )
            for owner, tenant in (("account-a", "tenant-a"), ("account-b", "tenant-b")):
                file_id = f"file-{owner}-invoice"
                connection.execute(
                    """
                    INSERT OR IGNORE INTO synthetic_files
                        (engagement_id, file_id, owner_context, tenant, filename,
                         declared_mime, detected_mime, size_bytes, storage_key,
                         storage_namespace, state, processing_status,
                         metadata_json, version, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'invoice.pdf', 'application/pdf',
                            'application/pdf', 1024, ?, ?, 'STORED', 'COMPLETED',
                            ?, 1, ?, ?)
                    """,
                    (
                        engagement_id,
                        file_id,
                        owner,
                        tenant,
                        f"{tenant}/{owner}/{file_id}/invoice.pdf",
                        f"{tenant}/{owner}",
                        _dump(
                            {
                                "signature": "PDF",
                                "validation_decision": "ACCEPTED_VALID",
                                "validation_bypassed": False,
                                "content_descriptor_sha256": hashlib.sha256(
                                    f"{engagement_id}:{file_id}".encode("utf-8")
                                ).hexdigest(),
                                "inert_content": True,
                            }
                        ),
                        now,
                        now,
                    ),
                )
        return {
            "engagement_id": engagement_id,
            "resources": len(self.list_resources(engagement_id)),
            "files": len(self.list_files(engagement_id)),
        }

    def reset_engagement(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Synthetic fixture Engagement does not exist")
        with self.store._connect(immediate=True) as connection:
            for table in (
                "synthetic_workflow_resources",
                "synthetic_workflow_events",
                "synthetic_files",
                "synthetic_file_events",
                "synthetic_processing_jobs",
                "synthetic_download_tokens",
            ):
                connection.execute(
                    f"DELETE FROM {table} WHERE engagement_id = ?",
                    (engagement_id,),
                )
        return self.seed_engagement(engagement_id)

    def ensure_seeded(self, engagement_id: str) -> None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM synthetic_workflow_resources "
                "WHERE engagement_id = ? LIMIT 1",
                (engagement_id,),
            ).fetchone()
        if row is None:
            self.seed_engagement(engagement_id)

    # ------------------------------------------------------------------
    # Read models
    # ------------------------------------------------------------------
    def get_resource(self, engagement_id: str, resource_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM synthetic_workflow_resources "
                "WHERE engagement_id = ? AND resource_id = ?",
                (engagement_id, resource_id),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["data"] = _load(str(result.pop("data_json")))
        return result

    def list_resources(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthetic_workflow_resources "
                "WHERE engagement_id = ? ORDER BY resource_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["data"] = _load(str(item.pop("data_json")))
            result.append(item)
        return result

    def list_workflow_events(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthetic_workflow_events "
                "WHERE engagement_id = ? ORDER BY created_at, event_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = _load(str(item.pop("detail_json")))
            result.append(item)
        return result

    def get_file(self, engagement_id: str, file_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM synthetic_files "
                "WHERE engagement_id = ? AND file_id = ?",
                (engagement_id, file_id),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["metadata"] = _load(str(result.pop("metadata_json")))
        return result

    def list_files(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthetic_files WHERE engagement_id = ? "
                "ORDER BY created_at, file_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["metadata"] = _load(str(item.pop("metadata_json")))
            result.append(item)
        return result

    def list_file_events(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthetic_file_events WHERE engagement_id = ? "
                "ORDER BY created_at, event_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = _load(str(item.pop("detail_json")))
            result.append(item)
        return result

    def get_processing_job(
        self, engagement_id: str, job_id: str
    ) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM synthetic_processing_jobs "
                "WHERE engagement_id = ? AND job_id = ?",
                (engagement_id, job_id),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["result"] = _load(str(result.pop("result_json")))
        return result

    def list_processing_jobs(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthetic_processing_jobs WHERE engagement_id = ? "
                "ORDER BY created_at, job_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["result"] = _load(str(item.pop("result_json")))
            result.append(item)
        return result

    # ------------------------------------------------------------------
    # Workflow state machine
    # ------------------------------------------------------------------
    def _actor(self, intent: OperationIntent) -> tuple[str, str, str]:
        session = None
        if intent.session_id:
            session = self.store.get_account_session(intent.session_id)
            if session is None or session["engagement_id"] != intent.engagement_id:
                raise PermissionError("Synthetic fixture session is not in this Engagement")
            if str(session["auth_state"]) != "AUTHENTICATED":
                raise PermissionError("Synthetic fixture session is not authenticated")
        actor = str(intent.account_context or "anonymous")
        role = str(session["role"]) if session is not None else "USER"
        if session is not None:
            tenant = str(session["tenant"])
        elif actor == "account-a":
            tenant = "tenant-a"
        elif actor == "account-b":
            tenant = "tenant-b"
        else:
            tenant = "tenant-unknown"
        return actor, role, tenant

    def _record_workflow_event(
        self,
        connection,
        intent: OperationIntent,
        *,
        resource_id: str,
        action: str,
        actor: str,
        tenant: str,
        from_state: str,
        to_state: str,
        decision: str,
        detail: dict[str, object],
    ) -> None:
        connection.execute(
            """
            INSERT INTO synthetic_workflow_events
                (event_id, engagement_id, resource_id, action, actor_context,
                 actor_tenant, from_state, to_state, decision, detail_json,
                 created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                intent.engagement_id,
                resource_id,
                action,
                actor,
                tenant,
                from_state,
                to_state,
                decision,
                _dump(detail),
                _now(),
            ),
        )

    def _resource_body(
        self,
        resource: dict[str, object],
        *,
        intent: OperationIntent,
        actor: str,
        role: str,
        tenant: str,
        action: str,
        state_before: str,
        state_after: str,
        transition_applied: bool,
        state_owner: str,
        authorized: bool,
        reason: str = "",
        extra: dict[str, object] | None = None,
    ) -> dict[str, object]:
        resource_owner = str(resource["owner_context"])
        resource_tenant = str(resource["tenant"])
        body = {
            "fixture": "stateful-business-logic",
            "workflow": "checkout",
            "resource_id": str(resource["resource_id"]),
            "resource_type": str(resource["resource_type"]),
            "action": action,
            "method": intent.method.upper(),
            "actor_context": actor,
            "actor_role": role,
            "actor_tenant": tenant,
            "resource_owner": resource_owner,
            "resource_tenant": resource_tenant,
            "state_before": state_before,
            "state_after": state_after,
            "transition_applied": transition_applied,
            "state_owner": state_owner,
            "actor_authorized": authorized,
            "cross_user_access": actor != resource_owner,
            "cross_tenant_access": tenant != resource_tenant,
            "server_price_authority": True,
            "simulated_state_change": intent.method.upper() == "POST",
            "synthetic": True,
            "network": "not-used",
            "reason": reason,
        }
        if extra:
            body.update(extra)
        return body

    def apply_workflow(
        self,
        intent: OperationIntent,
        *,
        secure: bool,
        enforce_idempotency: bool = True,
        enforce_expected_version: bool = True,
    ) -> dict[str, object]:
        """Apply one deterministic workflow action and return status + body."""
        self.ensure_seeded(intent.engagement_id)
        actor, role, tenant = self._actor(intent)
        path = urlparse(intent.url).path or "/"
        headers = _headers(intent)
        method = intent.method.upper()

        cart_owner_hint = headers.get("x-mock-resource-owner", "").strip() or actor
        if path == "/api/orders/checkout":
            resource_id = f"cart-{cart_owner_hint}"
            action = "checkout"
        else:
            order_match = re.fullmatch(
                r"/api/orders/([^/]+)(?:/(pay|cancel|refund))?", path
            )
            if order_match:
                order_id = order_match.group(1)
                if order_id == "checkout":
                    resource_id = f"cart-{cart_owner_hint}"
                    action = "checkout"
                else:
                    resource_id = f"order-{order_id}" if not order_id.startswith("order-") else order_id
                    action = order_match.group(2) or (
                        "view" if method == "GET" else "cancel"
                    )
            elif path == "/api/cart":
                resource_id = f"cart-{cart_owner_hint}"
                action = "view" if method == "GET" else "add-item"
            else:
                return {
                    "status": 404,
                    "fixture": "stateful-business-logic",
                    "action": "unknown",
                    "reason": "Unknown synthetic workflow endpoint.",
                    "synthetic": True,
                }
        header_action = headers.get("x-mock-action", "").strip()
        if header_action:
            action = header_action
        resource = self.get_resource(intent.engagement_id, resource_id)
        if resource is None:
            return {
                "status": 404,
                "fixture": "stateful-business-logic",
                "resource_id": resource_id,
                "action": action,
                "reason": "Synthetic workflow resource does not exist.",
                "synthetic": True,
            }
        resource_owner = str(resource["owner_context"])
        resource_tenant = str(resource["tenant"])
        state_before = str(resource["state"])
        authorized = actor == resource_owner and tenant == resource_tenant
        if not authorized and secure:
            body = self._resource_body(
                resource,
                intent=intent,
                actor=actor,
                role=role,
                tenant=tenant,
                action=action,
                state_before=state_before,
                state_after=state_before,
                transition_applied=False,
                state_owner=resource_owner,
                authorized=False,
                reason="actor_tenant_not_authorized",
            )
            with self.store._connect(immediate=True) as connection:
                self._record_workflow_event(
                    connection,
                    intent,
                    resource_id=resource_id,
                    action=action,
                    actor=actor,
                    tenant=tenant,
                    from_state=state_before,
                    to_state=state_before,
                    decision="DENIED",
                    detail={"reason": "actor_tenant_not_authorized"},
                )
            return {"status": 403, **body}
        return self._apply_workflow_action(
            intent,
            resource,
            action=action,
            actor=actor,
            role=role,
            tenant=tenant,
            secure=secure,
            headers=headers,
            enforce_idempotency=enforce_idempotency,
            enforce_expected_version=enforce_expected_version,
        )

    def _apply_workflow_action(
        self,
        intent: OperationIntent,
        resource: dict[str, object],
        *,
        action: str,
        actor: str,
        role: str,
        tenant: str,
        secure: bool,
        headers: dict[str, str],
        enforce_idempotency: bool,
        enforce_expected_version: bool,
    ) -> dict[str, object]:
        resource_id = str(resource["resource_id"])
        resource_type = str(resource["resource_type"])
        owner = str(resource["owner_context"])
        resource_tenant = str(resource["tenant"])
        state_before = str(resource["state"])
        data = dict(resource["data"]) if isinstance(resource["data"], dict) else {}
        authorized = actor == owner and tenant == resource_tenant
        expected_version = headers.get("x-mock-expected-version")
        stale_conflict_accepted = False
        if expected_version is not None and _safe_int(expected_version, -1) != int(
            resource["version"]
        ):
            if not enforce_expected_version:
                stale_conflict_accepted = True
            else:
                body = self._resource_body(
                    resource,
                    intent=intent,
                    actor=actor,
                    role=role,
                    tenant=tenant,
                    action=action,
                    state_before=state_before,
                    state_after=state_before,
                    transition_applied=False,
                    state_owner=owner,
                    authorized=authorized,
                    reason="stale_expected_version",
                    extra={
                        "race_detected": True,
                        "expected_version": expected_version,
                    },
                )
                with self.store._connect(immediate=True) as connection:
                    self._record_workflow_event(
                        connection,
                        intent,
                        resource_id=resource_id,
                        action=action,
                        actor=actor,
                        tenant=tenant,
                        from_state=state_before,
                        to_state=state_before,
                        decision="STALE_VERSION",
                        detail={"expected_version": expected_version},
                    )
                return {"status": 409, **body}

        idempotency_key = headers.get("x-mock-idempotency-key", "").strip()
        processed = data.get("processed_actions", [])
        replay_key_seen = bool(idempotency_key and idempotency_key in processed)
        if replay_key_seen and enforce_idempotency:
            body = self._resource_body(
                resource,
                intent=intent,
                actor=actor,
                role=role,
                tenant=tenant,
                action=action,
                state_before=state_before,
                state_after=state_before,
                transition_applied=False,
                state_owner=owner,
                authorized=authorized,
                reason="idempotent_replay",
                extra={"idempotent_replay": True},
            )
            return {"status": 200, **body}

        extra: dict[str, object] = {}
        if stale_conflict_accepted:
            extra["stale_state_conflict_accepted"] = True
        if replay_key_seen and not enforce_idempotency:
            extra["replay_accepted"] = True
        state_after = state_before
        transition_applied = False
        state_owner = owner
        status = 200
        reason = ""
        with self.store._connect(immediate=True) as connection:
            if resource_type == "CART" and action == "view":
                extra["items"] = list(data.get("items", []))
                extra["coupons"] = list(data.get("coupons", []))
                extra["cart_total"] = round(
                    sum(
                        float(item.get("quantity", 0)) * float(item.get("unit_price", 0))
                        for item in data.get("items", [])
                        if isinstance(item, dict)
                    ),
                    2,
                )
                extra["access_allowed"] = authorized or not secure
            elif resource_type == "CART" and action == "add-item":
                if not authorized and secure:
                    status, reason = 403, "actor_tenant_not_authorized"
                else:
                    sku = headers.get("x-mock-sku", INVENTORY_SKU).strip() or INVENTORY_SKU
                    quantity = _safe_int(headers.get("x-mock-quantity"), 1)
                    if quantity <= 0 or quantity > 100:
                        status, reason = 400, "invalid_quantity"
                    else:
                        server_price = SERVER_PRICES.get(sku, 25.0)
                        client_price = headers.get("x-mock-price")
                        if client_price is not None and not secure:
                            unit_price = _safe_float(client_price, server_price)
                            extra["client_price_accepted"] = True
                            extra["price_source"] = "client"
                        else:
                            unit_price = server_price
                            extra["client_price_accepted"] = False
                            extra["price_source"] = "server"
                        if client_price is not None and secure:
                            extra["client_price_rejected"] = True
                        items = [dict(item) for item in data.get("items", []) if isinstance(item, dict)]
                        items.append(
                            {
                                "sku": sku,
                                "quantity": quantity,
                                "unit_price": unit_price,
                            }
                        )
                        data["items"] = items
                        transition_applied = True
                        extra["items"] = items
                        extra["quantity"] = quantity
                        extra["unit_price"] = unit_price
                        extra["cart_total"] = round(
                            sum(
                                float(item.get("quantity", 0))
                                * float(item.get("unit_price", 0))
                                for item in items
                            ),
                            2,
                        )
                        extra["access_allowed"] = authorized or not secure
            elif resource_type == "CART" and action == "apply-coupon":
                coupon = self._get_resource_in_connection(
                    connection, intent.engagement_id, f"coupon-{COUPON_CODE}"
                )
                if coupon is None:
                    status, reason = 404, "coupon_missing"
                else:
                    coupon_data = dict(coupon["data"])
                    uses = int(coupon_data.get("uses", 0))
                    max_uses = int(coupon_data.get("max_uses", 1))
                    reuse = uses >= max_uses
                    if reuse and secure:
                        status, reason = 409, "coupon_reuse_blocked"
                        extra.update(
                            {
                                "coupon_applied": False,
                                "coupon_reuse": False,
                                "coupon_reuse_blocked": True,
                                "coupon_uses": uses,
                                "coupon_max_uses": max_uses,
                            }
                        )
                    else:
                        coupon_data["uses"] = uses + 1
                        connection.execute(
                            "UPDATE synthetic_workflow_resources SET data_json = ?, "
                            "version = version + 1, updated_at = ? "
                            "WHERE engagement_id = ? AND resource_id = ?",
                            (
                                _dump(coupon_data),
                                _now(),
                                intent.engagement_id,
                                str(coupon["resource_id"]),
                            ),
                        )
                        data.setdefault("coupons", []).append(COUPON_CODE)
                        transition_applied = True
                        extra.update(
                            {
                                "coupon_applied": True,
                                "coupon_reuse": reuse and not secure,
                                "coupon_reuse_blocked": False,
                                "coupon_uses": coupon_data["uses"],
                                "coupon_max_uses": max_uses,
                            }
                        )
            elif resource_type == "CART" and action == "checkout":
                items = [dict(item) for item in data.get("items", []) if isinstance(item, dict)]
                if not authorized and secure:
                    status, reason = 403, "actor_tenant_not_authorized"
                elif not items:
                    status, reason = 409, "cart_empty"
                else:
                    quantity = sum(int(item.get("quantity", 0)) for item in items)
                    inventory = self._get_resource_in_connection(
                        connection, intent.engagement_id, f"inventory-{INVENTORY_SKU}"
                    )
                    stock_before = int(inventory["data"].get("stock", 0)) if inventory else 0
                    if inventory is None or (stock_before < quantity and secure):
                        status, reason = 409, "inventory_unavailable"
                        extra.update(
                            {
                                "inventory_stock_before": stock_before,
                                "inventory_stock_after": stock_before,
                                "inventory_reserved": False,
                                "inventory_over_reserved": False,
                            }
                        )
                    else:
                        stock_after = stock_before - quantity
                        if inventory is not None:
                            inventory_data = dict(inventory["data"])
                            inventory_data["stock"] = stock_after
                            connection.execute(
                                "UPDATE synthetic_workflow_resources SET data_json = ?, "
                                "version = version + 1, updated_at = ? "
                                "WHERE engagement_id = ? AND resource_id = ?",
                                (
                                    _dump(inventory_data),
                                    _now(),
                                    intent.engagement_id,
                                    str(inventory["resource_id"]),
                                ),
                            )
                        order_id = f"order-{actor}-{uuid.uuid4().hex[:8]}"
                        total = round(
                            sum(
                                float(item.get("quantity", 0))
                                * float(item.get("unit_price", 0))
                                for item in items
                            ),
                            2,
                        )
                        order_data = {
                            "items": items,
                            "total": total,
                            "payment_status": "unpaid",
                            "inventory_reserved": True,
                            "processed_actions": [],
                        }
                        connection.execute(
                            """
                            INSERT INTO synthetic_workflow_resources
                                (engagement_id, resource_id, resource_type,
                                 owner_context, tenant, state, data_json, version,
                                 created_at, updated_at)
                            VALUES (?, ?, 'ORDER', ?, ?, 'created', ?, 1, ?, ?)
                            """,
                            (
                                intent.engagement_id,
                                order_id,
                                actor,
                                tenant,
                                _dump(order_data),
                                _now(),
                                _now(),
                            ),
                        )
                        data["items"] = []
                        data["last_order_id"] = order_id
                        state_after = "checked_out"
                        transition_applied = True
                        state_owner = owner
                        extra.update(
                            {
                                "order_id": order_id,
                                "order_total": total,
                                "inventory_stock_before": stock_before,
                                "inventory_stock_after": stock_after,
                                "inventory_reserved": True,
                                "inventory_over_reserved": stock_after < 0,
                            }
                        )
            elif resource_type == "ORDER" and action == "view":
                extra["items"] = list(data.get("items", []))
                extra["order_total"] = float(data.get("total", 0))
                extra["payment_status"] = str(data.get("payment_status", "unpaid"))
                extra["access_allowed"] = authorized or not secure
            elif resource_type == "ORDER":
                target = ORDER_TRANSITIONS.get(state_before, {}).get(action)
                if target is None:
                    status, reason = 409, "invalid_transition"
                    extra["valid_transitions"] = sorted(
                        ORDER_TRANSITIONS.get(state_before, {})
                    )
                elif not authorized and secure:
                    status, reason = 403, "actor_tenant_not_authorized"
                else:
                    state_after = target
                    transition_applied = True
                    state_owner = owner if authorized else actor
                    if action == "pay":
                        data["payment_status"] = "paid"
                    elif action == "refund":
                        data["payment_status"] = "refunded"
                    elif action == "cancel":
                        data["payment_status"] = "cancelled"
                        if data.get("inventory_reserved"):
                            inventory = self._get_resource_in_connection(
                                connection,
                                intent.engagement_id,
                                f"inventory-{INVENTORY_SKU}",
                            )
                            quantity = sum(
                                int(item.get("quantity", 0))
                                for item in data.get("items", [])
                                if isinstance(item, dict)
                            )
                            if inventory is not None:
                                inventory_data = dict(inventory["data"])
                                before = int(inventory_data.get("stock", 0))
                                after = before + quantity
                                inventory_data["stock"] = after
                                connection.execute(
                                    "UPDATE synthetic_workflow_resources SET "
                                    "data_json = ?, version = version + 1, "
                                    "updated_at = ? WHERE engagement_id = ? "
                                    "AND resource_id = ?",
                                    (
                                        _dump(inventory_data),
                                        _now(),
                                        intent.engagement_id,
                                        str(inventory["resource_id"]),
                                    ),
                                )
                                extra.update(
                                    {
                                        "inventory_released": True,
                                        "inventory_stock_before": before,
                                        "inventory_stock_after": after,
                                    }
                                )
                            data["inventory_reserved"] = False
                    extra["valid_transitions"] = sorted(
                        ORDER_TRANSITIONS.get(state_after, {})
                    )
            else:
                status, reason = 400, "unsupported_action"

            if transition_applied:
                if not authorized:
                    state_owner = actor
                if idempotency_key:
                    processed = list(data.get("processed_actions", []))
                    processed.append(idempotency_key)
                    data["processed_actions"] = processed[-20:]
                connection.execute(
                    """
                    UPDATE synthetic_workflow_resources
                    SET state = ?, data_json = ?, version = version + 1,
                        updated_at = ?
                    WHERE engagement_id = ? AND resource_id = ?
                    """,
                    (
                        state_after,
                        _dump(data),
                        _now(),
                        intent.engagement_id,
                        resource_id,
                    ),
                )
            detail = {
                "action": action,
                "actor_authorized": authorized,
                "transition_applied": transition_applied,
                "reason": reason,
            }
            self._record_workflow_event(
                connection,
                intent,
                resource_id=resource_id,
                action=action,
                actor=actor,
                tenant=tenant,
                from_state=state_before,
                to_state=state_after,
                decision="APPLIED" if transition_applied else reason or "OBSERVED",
                detail=detail,
            )
        body = self._resource_body(
            resource,
            intent=intent,
            actor=actor,
            role=role,
            tenant=tenant,
            action=action,
            state_before=state_before,
            state_after=state_after,
            transition_applied=transition_applied,
            state_owner=state_owner,
            authorized=authorized,
            reason=reason,
            extra=extra,
        )
        return {"status": status, **body}

    @staticmethod
    def _get_resource_in_connection(connection, engagement_id: str, resource_id: str):
        row = connection.execute(
            "SELECT * FROM synthetic_workflow_resources "
            "WHERE engagement_id = ? AND resource_id = ?",
            (engagement_id, resource_id),
        ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["data"] = _load(str(result.pop("data_json")))
        return result

    # ------------------------------------------------------------------
    # File lifecycle
    # ------------------------------------------------------------------
    def _record_file_event(
        self,
        connection,
        intent: OperationIntent,
        *,
        file_id: str,
        stage: str,
        action: str,
        actor: str,
        tenant: str,
        decision: str,
        detail: dict[str, object],
    ) -> None:
        connection.execute(
            """
            INSERT INTO synthetic_file_events
                (event_id, engagement_id, file_id, stage, action, actor_context,
                 actor_tenant, decision, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                intent.engagement_id,
                file_id,
                stage,
                action,
                actor,
                tenant,
                decision,
                _dump(detail),
                _now(),
            ),
        )

    def _file_body(
        self,
        *,
        intent: OperationIntent,
        actor: str,
        tenant: str,
        stage: str,
        file: dict[str, object] | None = None,
        extra: dict[str, object] | None = None,
    ) -> dict[str, object]:
        body = {
            "fixture": "stateful-file-handling",
            "processing_stage": stage,
            "actor_context": actor,
            "actor_tenant": tenant,
            "synthetic": True,
            "network": "not-used",
            "inert_content": True,
        }
        if file is not None:
            body.update(
                {
                    "file_id": str(file["file_id"]),
                    "file_owner": str(file["owner_context"]),
                    "resource_owner": str(file["owner_context"]),
                    "tenant": str(file["tenant"]),
                    "resource_tenant": str(file["tenant"]),
                    "filename": str(file["filename"]),
                    "declared_mime": str(file["declared_mime"]),
                    "detected_mime": str(file["detected_mime"]),
                    "size_bytes": int(file["size_bytes"]),
                    "storage_key": str(file["storage_key"]),
                    "storage_namespace": str(file["storage_namespace"]),
                    "processing_status": str(file["processing_status"]),
                    "visibility": str(
                        (file.get("metadata") or {}).get("visibility", "private")
                    ),
                    "cross_user_access": actor != str(file["owner_context"]),
                    "cross_tenant_access": tenant != str(file["tenant"]),
                }
            )
        if extra:
            body.update(extra)
        return body

    def upload_file(self, intent: OperationIntent, *, secure: bool) -> dict[str, object]:
        self.ensure_seeded(intent.engagement_id)
        actor, role, tenant = self._actor(intent)
        headers = _headers(intent)
        raw_name = headers.get("x-mock-filename", "upload.bin").strip() or "upload.bin"
        normalized_name = PurePosixPath(raw_name.replace("\\", "/")).name
        filename_safe = (
            bool(normalized_name)
            and normalized_name == raw_name.replace("\\", "/")
            and not any(part in {"", ".", ".."} for part in raw_name.replace("\\", "/").split("/"))
            and not any(ord(character) < 32 for character in raw_name)
        )
        declared_mime = (
            headers.get("x-mock-content-type", "application/octet-stream")
            .strip()
            .lower()
            or "application/octet-stream"
        )
        signature = headers.get("x-mock-signature", "").strip().upper()
        extension = PurePosixPath(normalized_name).suffix.lower()
        detected_mime = SIGNATURE_MIME.get(signature) or EXTENSION_MIME.get(
            extension, "application/octet-stream"
        )
        declared_size = _safe_int(headers.get("x-mock-size"), 128)
        actual_size = _safe_int(headers.get("x-mock-actual-size"), declared_size)
        extension_matches = EXTENSION_MIME.get(extension) == detected_mime
        mime_matches = declared_mime == detected_mime
        signature_matches = bool(signature) and detected_mime != "application/octet-stream"
        size_ok = 0 < actual_size <= MAX_FILE_BYTES and declared_size == actual_size
        validation_reasons = []
        if not filename_safe:
            validation_reasons.append("UNSAFE_FILENAME")
        if not extension_matches:
            validation_reasons.append("EXTENSION_SIGNATURE_MISMATCH")
        if not mime_matches:
            validation_reasons.append("DECLARED_MIME_MISMATCH")
        if not signature_matches:
            validation_reasons.append("MISSING_OR_UNKNOWN_SIGNATURE")
        if not size_ok:
            validation_reasons.append("SIZE_CONSTRAINT")
        with self.store._connect() as connection:
            existing_count = int(
                connection.execute(
                    "SELECT COUNT(*) AS count FROM synthetic_files "
                    "WHERE engagement_id = ? AND tenant = ?",
                    (intent.engagement_id, tenant),
                ).fetchone()["count"]
            )
            duplicate = connection.execute(
                "SELECT file_id FROM synthetic_files "
                "WHERE engagement_id = ? AND tenant = ? AND owner_context = ? "
                "AND filename = ? AND state = 'STORED' LIMIT 1",
                (intent.engagement_id, tenant, actor, normalized_name),
            ).fetchone()
        quota_exceeded = existing_count >= 10
        overwrite_requested = headers.get("x-mock-overwrite", "") == "1"
        duplicate_filename = duplicate is not None and not overwrite_requested
        if quota_exceeded:
            validation_reasons.append("UPLOAD_QUOTA_EXCEEDED")
        if duplicate_filename:
            validation_reasons.append("DUPLICATE_FILENAME")
        valid = not validation_reasons
        validation_bypassed = bool(not valid and not secure)
        if not valid and secure:
            body = self._file_body(
                intent=intent,
                actor=actor,
                tenant=tenant,
                stage="upload",
                extra={
                    "upload_authorized": False,
                    "file_owner": actor,
                    "validation_decision": "REJECTED_" + validation_reasons[0],
                    "validation_reasons": validation_reasons,
                    "validation_bypassed": False,
                    "filename_safe": filename_safe,
                    "extension_matches": extension_matches,
                    "mime_matches": mime_matches,
                    "signature_matches": signature_matches,
                    "size_ok": size_ok,
                    "declared_mime": declared_mime,
                    "detected_mime": detected_mime,
                    "size_bytes": actual_size,
                },
            )
            with self.store._connect(immediate=True) as connection:
                self._record_file_event(
                    connection,
                    intent,
                    file_id="rejected",
                    stage="upload",
                    action="upload",
                    actor=actor,
                    tenant=tenant,
                    decision="REJECTED",
                    detail={"reasons": validation_reasons},
                )
            return {"status": 415 if not mime_matches else 400, **body}
        if duplicate is not None and overwrite_requested:
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    "UPDATE synthetic_files SET state = 'SUPERSEDED', "
                    "version = version + 1, updated_at = ? "
                    "WHERE engagement_id = ? AND file_id = ?",
                    (_now(), intent.engagement_id, str(duplicate["file_id"])),
                )
        file_id = f"file-{uuid.uuid4().hex[:16]}"
        namespace = f"{tenant}/{actor}"
        storage_key = f"{namespace}/{file_id}/{normalized_name}"
        descriptor_sha256 = hashlib.sha256(
            f"{intent.engagement_id}:{file_id}:{normalized_name}:{signature}:{actual_size}".encode(
                "utf-8"
            )
        ).hexdigest()
        visibility = headers.get("x-mock-visibility", "private").strip().lower()
        if visibility not in {"private", "public"}:
            visibility = "private"
        metadata = {
            "signature": signature or "UNKNOWN",
            "visibility": visibility,
            "validation_decision": (
                "ACCEPTED_VALID" if valid else "ACCEPTED_INSECURE"
            ),
            "validation_bypassed": validation_bypassed,
            "validation_reasons": validation_reasons,
            "quota_exceeded": quota_exceeded,
            "duplicate_filename": duplicate is not None,
            "overwrite_applied": duplicate is not None and overwrite_requested,
            "content_descriptor_sha256": descriptor_sha256,
            "inert_content": True,
            "role": role,
        }
        now = _now()
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO synthetic_files
                    (engagement_id, file_id, owner_context, tenant, filename,
                     declared_mime, detected_mime, size_bytes, storage_key,
                     storage_namespace, state, processing_status, metadata_json,
                     version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'STORED', 'PENDING', ?,
                        1, ?, ?)
                """,
                (
                    intent.engagement_id,
                    file_id,
                    actor,
                    tenant,
                    normalized_name,
                    declared_mime,
                    detected_mime,
                    actual_size,
                    storage_key,
                    namespace,
                    _dump(metadata),
                    now,
                    now,
                ),
            )
            self._record_file_event(
                connection,
                intent,
                file_id=file_id,
                stage="upload",
                action="upload",
                actor=actor,
                tenant=tenant,
                decision="ACCEPTED" if valid else "ACCEPTED_INSECURE",
                detail={"validation_reasons": validation_reasons},
            )
        file = self.get_file(intent.engagement_id, file_id)
        return {
            "status": 200,
            **self._file_body(
                intent=intent,
                actor=actor,
                tenant=tenant,
                stage="upload",
                file=file,
                extra={
                    "upload_authorized": True,
                    "validation_decision": metadata["validation_decision"],
                    "validation_reasons": validation_reasons,
                    "validation_bypassed": validation_bypassed,
                    "quota_exceeded": quota_exceeded,
                    "duplicate_filename": duplicate is not None,
                    "overwrite_applied": duplicate is not None and overwrite_requested,
                    "filename_safe": filename_safe,
                    "extension_matches": extension_matches,
                    "mime_matches": mime_matches,
                    "signature_matches": signature_matches,
                    "size_ok": size_ok,
                    "content_descriptor_sha256": descriptor_sha256,
                },
            ),
        }

    def process_file(self, intent: OperationIntent, *, secure: bool) -> dict[str, object]:
        self.ensure_seeded(intent.engagement_id)
        actor, role, tenant = self._actor(intent)
        headers = _headers(intent)
        match = re.fullmatch(r"/api/files/([^/]+)/process", urlparse(intent.url).path or "")
        if match is None:
            return {
                "status": 404,
                "fixture": "stateful-file-handling",
                "processing_stage": "processing",
                "processing_state": "REJECTED",
                "reason": "Unknown processing endpoint.",
                "synthetic": True,
            }
        file_id = match.group(1)
        file = self.get_file(intent.engagement_id, file_id)
        if file is None:
            return {
                "status": 404,
                "fixture": "stateful-file-handling",
                "processing_stage": "processing",
                "processing_state": "MISSING",
                "reason": "Synthetic file does not exist.",
                "synthetic": True,
            }
        authorized = actor == str(file["owner_context"]) and tenant == str(file["tenant"])
        if not authorized and secure:
            with self.store._connect(immediate=True) as connection:
                self._record_file_event(
                    connection,
                    intent,
                    file_id=file_id,
                    stage="processing",
                    action="process",
                    actor=actor,
                    tenant=tenant,
                    decision="DENIED",
                    detail={"reason": "actor_tenant_not_authorized"},
                )
            return {
                "status": 403,
                **self._file_body(
                    intent=intent,
                    actor=actor,
                    tenant=tenant,
                    stage="processing",
                    file=file,
                    extra={
                        "processing_authorized": False,
                        "processing_state": "REJECTED",
                        "reason": "actor_tenant_not_authorized",
                    },
                ),
            }
        processor = headers.get("x-mock-processor", "metadata").strip() or "metadata"
        if processor not in {"metadata", "thumbnail", "convert"}:
            return {
                "status": 400,
                **self._file_body(
                    intent=intent,
                    actor=actor,
                    tenant=tenant,
                    stage="processing",
                    file=file,
                    extra={
                        "processing_authorized": authorized,
                        "processing_state": "REJECTED",
                        "processor": processor,
                        "reason": "unsupported_processor",
                    },
                ),
            }
        fail = headers.get("x-mock-processing-fail") == "1"
        existing_jobs = [
            item
            for item in self.list_processing_jobs(intent.engagement_id)
            if item["file_id"] == file_id
        ]
        attempt = len(existing_jobs) + 1
        status = "FAILED" if fail else "COMPLETED"
        result_metadata = (
            {"error": "synthetic_processor_failure", "retryable": True}
            if fail
            else {
                "processor": processor,
                "source_mime": file["detected_mime"],
                "size_bytes": file["size_bytes"],
                "output": {
                    "metadata": {"pages": 1, "format": file["detected_mime"]},
                    "thumbnail": {"width": 320, "height": 200},
                    "convert": {"target": "text/plain", "synthetic_bytes": 128},
                }[processor],
            }
        )
        job_id = str(uuid.uuid4())
        now = _now()
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO synthetic_processing_jobs
                    (job_id, engagement_id, file_id, processor, status, attempt,
                     result_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    intent.engagement_id,
                    file_id,
                    processor,
                    status,
                    attempt,
                    _dump(result_metadata),
                    now,
                    now,
                ),
            )
            connection.execute(
                "UPDATE synthetic_files SET processing_status = ?, "
                "version = version + 1, updated_at = ? "
                "WHERE engagement_id = ? AND file_id = ?",
                (status, now, intent.engagement_id, file_id),
            )
            self._record_file_event(
                connection,
                intent,
                file_id=file_id,
                stage="processing",
                action=processor,
                actor=actor,
                tenant=tenant,
                decision=status,
                detail={"job_id": job_id, "attempt": attempt, "failure": fail},
            )
        file = self.get_file(intent.engagement_id, file_id)
        return {
            "status": 200 if not fail else 503,
            **self._file_body(
                intent=intent,
                actor=actor,
                tenant=tenant,
                stage="processing",
                file=file,
                extra={
                    "processing_authorized": True,
                    "processing_state": status,
                    "job_id": job_id,
                    "processor": processor,
                    "attempt": attempt,
                    "retryable": fail,
                    "result_metadata": result_metadata,
                    "cross_user_access": actor != str(file["owner_context"]),
                },
            ),
        }

    def issue_download_token(
        self,
        engagement_id: str,
        file_id: str,
        *,
        actor_context: str,
        actor_tenant: str,
        ttl_seconds: int = 60,
        single_use: bool = True,
    ) -> dict[str, object]:
        if ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValueError("Download token TTL must be between 1 and 3600 seconds")
        file = self.get_file(engagement_id, file_id)
        if file is None:
            raise KeyError("Synthetic file does not exist")
        if actor_context != str(file["owner_context"]) or actor_tenant != str(file["tenant"]):
            raise PermissionError("Download token issuance requires file ownership")
        token = secrets.token_urlsafe(24)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        token_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO synthetic_download_tokens
                    (token_id, engagement_id, file_id, owner_context, token_hash,
                     expires_at, single_use, used_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    token_id,
                    engagement_id,
                    file_id,
                    actor_context,
                    token_hash,
                    (now + timedelta(seconds=ttl_seconds)).isoformat(),
                    1 if single_use else 0,
                    now.isoformat(),
                ),
            )
        return {
            "token": token,
            "token_id": token_id,
            "file_id": file_id,
            "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
            "single_use": single_use,
        }

    def _validate_download_token(
        self, connection, engagement_id: str, file_id: str, token: str
    ) -> tuple[bool, str]:
        if not token:
            return True, "not_supplied"
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        row = connection.execute(
            "SELECT * FROM synthetic_download_tokens "
            "WHERE engagement_id = ? AND file_id = ? AND token_hash = ?",
            (engagement_id, file_id, token_hash),
        ).fetchone()
        if row is None:
            return False, "unknown_token"
        if datetime.fromisoformat(str(row["expires_at"])) < datetime.now(timezone.utc):
            return False, "expired_token"
        if row["used_at"] is not None and int(row["single_use"]) == 1:
            return False, "reused_token"
        if int(row["single_use"]) == 1:
            connection.execute(
                "UPDATE synthetic_download_tokens SET used_at = ? WHERE token_id = ?",
                (_now(), row["token_id"]),
            )
        return True, "valid_token"

    def retrieve_file(self, intent: OperationIntent, *, secure: bool) -> dict[str, object]:
        self.ensure_seeded(intent.engagement_id)
        actor, role, tenant = self._actor(intent)
        headers = _headers(intent)
        match = re.fullmatch(r"/api/files/([^/]+)", urlparse(intent.url).path or "")
        if match is None:
            return {
                "status": 404,
                "fixture": "stateful-file-handling",
                "processing_stage": "retrieval",
                "access_allowed": False,
                "reason": "Unknown retrieval endpoint.",
                "synthetic": True,
            }
        file_id = match.group(1)
        file = self.get_file(intent.engagement_id, file_id)
        if file is None:
            return {
                "status": 404,
                "fixture": "stateful-file-handling",
                "processing_stage": "retrieval",
                "access_allowed": False,
                "reason": "Synthetic file does not exist.",
                "synthetic": True,
            }
        token = headers.get("x-mock-download-token", "").strip()
        with self.store._connect(immediate=True) as connection:
            owner_match = actor == str(file["owner_context"])
            tenant_match = tenant == str(file["tenant"])
            public_file = str(
                (file.get("metadata") or {}).get("visibility", "private")
            ) == "public"
            if secure and not (owner_match and tenant_match) and not public_file:
                token_valid, token_reason = False, "ownership_denied"
            else:
                token_valid, token_reason = self._validate_download_token(
                    connection, intent.engagement_id, file_id, token
                )
            denied = not token_valid or (
                secure and not (owner_match and tenant_match) and not public_file
            )
            self._record_file_event(
                connection,
                intent,
                file_id=file_id,
                stage="retrieval",
                action="download",
                actor=actor,
                tenant=tenant,
                decision="DENIED" if denied else "ALLOWED",
                detail={
                    "token_reason": token_reason,
                    "owner_match": owner_match,
                    "tenant_match": tenant_match,
                },
            )
        body = self._file_body(
            intent=intent,
            actor=actor,
            tenant=tenant,
            stage="retrieval",
            file=file,
            extra={
                "access_allowed": not denied,
                "cross_user_access": not owner_match,
                "cross_tenant_access": not tenant_match,
                "download_token_valid": token_valid,
                "download_token_reason": token_reason,
                "content_type": file["detected_mime"],
                "metadata_only": True,
                "public_access": public_file and not (owner_match and tenant_match),
                "reason": "token_or_ownership_denied" if denied else "",
            },
        )
        return {"status": 403 if denied else 200, **body}
