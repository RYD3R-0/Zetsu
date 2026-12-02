"""Local researcher approval-center service over the existing approval authority."""
from __future__ import annotations

import json
from pathlib import Path

from research_core.identity import ApprovalIdentityService
from research_core.store import Store


class ApprovalCenter:
    def __init__(self, store: Store, identity: ApprovalIdentityService):
        self.store = store
        self.identity = identity

    def list_pending(self, engagement_id: str) -> list[dict[str, object]]:
        return [
            self._context(item)
            for item in self.store.list_approvals(engagement_id)
            if item["state"] == "PENDING"
        ]

    def history(self, engagement_id: str) -> list[dict[str, object]]:
        return [
            self._context(item)
            for item in self.store.list_approvals(engagement_id)
        ]

    def context(self, approval_id: str) -> dict[str, object]:
        approval = self.store.get_approval(approval_id)
        if approval is None:
            raise KeyError("Approval does not exist")
        return self._context(approval)

    def decide(
        self,
        engagement_id: str,
        approval_id: str,
        *,
        token: str,
        approved: bool,
    ) -> dict[str, object]:
        approval = self.store.get_approval(approval_id)
        if approval is None:
            raise KeyError("Approval does not exist")
        if approval["engagement_id"] != engagement_id:
            raise PermissionError("Approval belongs to another Engagement")
        decided = self.identity.decide(approval_id, token=token, approved=approved)
        return self._context(decided)

    @staticmethod
    def _context(approval: dict[str, object]) -> dict[str, object]:
        try:
            request = json.loads(str(approval["request_json"]))
        except (TypeError, json.JSONDecodeError):
            request = {}
        return {
            "approval_id": approval["approval_id"],
            "engagement_id": approval["engagement_id"],
            "state": approval["state"],
            "operation_id": approval["operation_id"],
            "policy_version": approval["policy_version"],
            "operation_fingerprint": approval["operation_fingerprint"],
            "request": request,
            "requested_at": approval["requested_at"],
            "expires_at": approval["expires_at"],
            "decided_at": approval.get("decided_at"),
            "decided_by": approval.get("decided_by"),
            "consumed_at": approval.get("consumed_at"),
            "note": "Approval context only; execution still requires a consumed approval and broker permit.",
        }
