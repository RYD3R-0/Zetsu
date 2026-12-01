"""Controlled execution through a mock-only runtime and mandatory gateway."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Protocol

from research_core.domain import (
    ExecutionResult,
    ExecutionStatus,
    OperationIntent,
    PolicyOutcome,
)
from research_core.policy import RequestPolicyGateway
from research_core.store import EvidenceStore, Store


@dataclass(frozen=True)
class RuntimeExchange:
    request: dict[str, object]
    response: dict[str, object]


class ExecutionRuntime(Protocol):
    def execute(self, intent: OperationIntent) -> RuntimeExchange: ...


class MockRuntime:
    """Returns fixture data and has no network-capable implementation."""

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        return RuntimeExchange(
            request={"method": intent.method.upper(), "url": intent.url},
            response={
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"fixture":"mock-runtime","network":"not-used"}',
            },
        )


class ExecutionEngine:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        gateway: RequestPolicyGateway,
        runtime: ExecutionRuntime,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.gateway = gateway
        self.runtime = runtime

    def execute(self, intent: OperationIntent) -> ExecutionResult:
        operation_id = str(uuid.uuid4())
        decision = self.gateway.authorize(intent)
        if decision.outcome is not PolicyOutcome.ALLOW:
            status = (
                ExecutionStatus.AWAITING_APPROVAL
                if decision.outcome is PolicyOutcome.REQUIRE_APPROVAL
                else ExecutionStatus.BLOCKED_BY_POLICY
            )
            self.store.record_execution(
                operation_id=operation_id,
                intent=_intent_record(intent),
                status=status,
                policy_outcome=decision.outcome,
                reason=decision.reason,
                evidence_id=None,
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=status,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message=decision.reason,
            )

        try:
            exchange = self.runtime.execute(intent)
            raw = json.dumps(
                {
                    "operation_id": operation_id,
                    "request": exchange.request,
                    "response": exchange.response,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            evidence_type = "MOCK_HTTP_EXCHANGE"
            status = ExecutionStatus.COMPLETED
            message = "Mock operation completed; no external request was sent."
        except Exception as exc:
            raw = json.dumps(
                {
                    "operation_id": operation_id,
                    "runtime_error": type(exc).__name__,
                    "message": str(exc),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            evidence_type = "MOCK_EXECUTION_ERROR"
            status = ExecutionStatus.EXECUTION_ERROR
            message = "Mock runtime failed; error evidence was retained."

        evidence_id, evidence_sha256 = self.evidence_store.save(
            engagement_id=intent.engagement_id,
            evidence_type=evidence_type,
            raw_bytes=raw,
            metadata={
                "operation_id": operation_id,
                "policy_version": decision.policy_version,
                "policy_outcome": decision.outcome.value,
                "runtime": "mock-only",
            },
        )
        self.store.record_execution(
            operation_id=operation_id,
            intent=_intent_record(intent),
            status=status,
            policy_outcome=decision.outcome,
            reason=decision.reason,
            evidence_id=evidence_id,
        )
        return ExecutionResult(
            operation_id=operation_id,
            status=status,
            policy_decision=decision,
            evidence_id=evidence_id,
            evidence_sha256=evidence_sha256,
            message=message,
        )


def _intent_record(intent: OperationIntent) -> dict[str, object]:
    return {
        "engagement_id": intent.engagement_id,
        "method": intent.method.upper(),
        "url": intent.url,
        "operation_class": intent.operation_class.value,
        "purpose": intent.purpose,
    }
