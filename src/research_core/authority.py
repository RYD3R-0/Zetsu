"""Application-level, mock-only operation capability authority.

This is NOT an OS sandbox. It enforces one-use, operation-bound dispatch in the
current Python process and is a foundation for a future isolated authority.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass

from research_core.domain import OperationIntent, PolicyDecision, PolicyOutcome
from research_core.store import Store


def operation_fingerprint(intent: OperationIntent) -> str:
    body = getattr(intent, "request_body", b"") or b""
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("request_body must be bytes")
    body_bytes = bytes(body)
    material = {
        "engagement_id": intent.engagement_id,
        "method": intent.method.upper(),
        "url": intent.url,
        "operation_class": intent.operation_class.value,
        "purpose": intent.purpose,
        "account_context": intent.account_context,
        "variation": intent.variation,
        "session_id": intent.session_id,
        "agent_role": intent.agent_role,
        "idempotency_key": intent.idempotency_key,
        "request_headers": sorted(intent.request_headers),
        "rollback_plan": str(getattr(intent, "rollback_plan", "") or ""),
        "request_body_sha256": hashlib.sha256(body_bytes).hexdigest(),
        "request_body_bytes": len(body_bytes),
    }
    if intent.protocol:
        material["protocol"] = intent.protocol
    raw = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class RuntimeCapability:
    capability_id: str
    operation_id: str
    engagement_id: str
    fingerprint: str
    policy_version: int
    policy_snapshot_id: str | None
    stop_generation: str
    issued_at: str


class CapabilityRejected(RuntimeError):
    pass


class ExecutionAuthority:
    def __init__(self, store: Store):
        self.store = store
        self._issued: dict[str, RuntimeCapability] = {}
        self._consumed: set[str] = set()

    def issue(
        self,
        operation_id: str,
        intent: OperationIntent,
        decision: PolicyDecision,
        *,
        stop_generation: str,
    ) -> RuntimeCapability:
        if decision.outcome is not PolicyOutcome.ALLOW:
            raise CapabilityRejected("A capability can only be issued for ALLOW")
        engagement = self.store.get_engagement(intent.engagement_id)
        if engagement is None:
            raise CapabilityRejected("Unknown Engagement")
        if engagement.policy_version != decision.policy_version:
            raise CapabilityRejected("Policy decision is stale")
        capability = RuntimeCapability(
            capability_id=str(uuid.uuid4()),
            operation_id=operation_id,
            engagement_id=intent.engagement_id,
            fingerprint=operation_fingerprint(intent),
            policy_version=int(decision.policy_version or 0),
            policy_snapshot_id=decision.policy_snapshot_id,
            stop_generation=stop_generation,
            issued_at=self.store_control_time(),
        )
        self._issued[capability.capability_id] = capability
        return capability

    def consume(
        self,
        capability: RuntimeCapability,
        intent: OperationIntent,
        *,
        operation_id: str,
        stop_generation: str,
    ) -> None:
        if capability.capability_id in self._consumed:
            raise CapabilityRejected("Capability has already been consumed")
        issued = self._issued.get(capability.capability_id)
        if issued != capability:
            raise CapabilityRejected("Unknown or altered capability")
        if capability.operation_id != operation_id:
            raise CapabilityRejected("Capability belongs to another operation")
        if capability.engagement_id != intent.engagement_id:
            raise CapabilityRejected("Capability belongs to another Engagement")
        if capability.fingerprint != operation_fingerprint(intent):
            raise CapabilityRejected("Capability does not match the operation")
        engagement = self.store.get_engagement(intent.engagement_id)
        if engagement is None or engagement.policy_version != capability.policy_version:
            raise CapabilityRejected("Policy version changed after authorization")
        snapshot = self.store.get_active_policy_snapshot(intent.engagement_id)
        if (
            snapshot is None
            or str(snapshot["snapshot_id"]) != capability.policy_snapshot_id
        ):
            raise CapabilityRejected("Policy snapshot changed after authorization")
        if self.store_control_time() != stop_generation or capability.stop_generation != stop_generation:
            raise CapabilityRejected("Stop-state generation changed after authorization")
        self._consumed.add(capability.capability_id)

    def store_control_time(self) -> str:
        controls = self.store.control_state()
        return str(controls["updated_at"])

    def revoke_all(self) -> None:
        """Invalidate all unconsumed capabilities in this authority instance."""
        for capability_id in list(self._issued):
            if capability_id not in self._consumed:
                self._issued.pop(capability_id, None)
