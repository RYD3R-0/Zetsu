"""Structured playbook step execution records.

A playbook step appearing in a Test Plan proves only that the instruction was
written down. This module records what actually happened to each step.

The rule that matters: **a step is ``PERFORMED`` only when it is explicitly bound
to an execution operation that was actually run for this attempt.** A completed
attempt does not make every step performed. Earlier versions marked all steps
performed from a single attempt result, which let a five-step playbook report
five successes after two operations. That is the "names, not behaviour" failure
this module exists to prevent.

Binding sources, in order of strength:

1. An explicit ``step_bindings`` map supplied by the executing code:
   ``{step_order: {"operation_id": ..., "evidence_ids": [...]}}``. The operation
   must belong to this attempt (verified through the attempt's evidence).
2. No binding → the attempt cannot prove *this* step ran. The outcome falls back
   to ``NOT_EXECUTED`` (no result yet) or ``INCONCLUSIVE`` (a result exists but no
   operation was bound to this step).

Policy, invalid, and error attempts are reported as such for every step, because
the attempt as a whole never reached step-level execution.

Association checks do not establish that an operation semantically performed a
particular instruction: that attribution remains the caller's responsibility.
"""
from __future__ import annotations

import json
from typing import Any

from research_core.store import Store


STEP_PERFORMED = "PERFORMED"
STEP_NOT_EXECUTED = "NOT_EXECUTED"
STEP_BLOCKED = "BLOCKED"
STEP_FAILED = "FAILED"
STEP_INCONCLUSIVE = "INCONCLUSIVE"


def _attempt_evidence_ids(store: Store, attempt_id: str) -> set[str]:
    attempt = store.get_test_attempt(attempt_id)
    if attempt is None:
        return set()
    try:
        items = json.loads(str(attempt.get("evidence_ids_json") or "[]"))
    except (TypeError, ValueError):
        return set()
    if not isinstance(items, list) or any(
        not isinstance(item, str) or not item for item in items
    ):
        return set()
    return set(items)


def _operation_id_for_evidence(store: Store, evidence_id: str) -> str | None:
    record = store.get_evidence(str(evidence_id))
    if not isinstance(record, dict):
        return None
    try:
        metadata = json.loads(str(record.get("metadata_json") or "{}"))
    except (TypeError, ValueError):
        return None
    if not isinstance(metadata, dict):
        return None
    operation_id = metadata.get("operation_id")
    return operation_id if isinstance(operation_id, str) and operation_id else None


def _attempt_operation_ids(store: Store, attempt_id: str) -> set[str]:
    """Operations actually executed for this attempt, via its evidence metadata."""
    operations: set[str] = set()
    for evidence_id in _attempt_evidence_ids(store, attempt_id):
        operation_id = _operation_id_for_evidence(store, evidence_id)
        if operation_id:
            operations.add(operation_id)
    return operations


def build_step_records(
    store: Store,
    *,
    test_plan_id: str,
    test_attempt_id: str,
    step_bindings: dict[int, dict[str, Any]] | None = None,
    step_notes: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    """Return one record per playbook step, with an honest outcome.

    ``step_bindings`` maps a step order to the operation and evidence that step
    actually produced. Without a binding, a step cannot be reported as performed
    even if the overall attempt succeeded.
    """
    plan = store.get_test_plan(test_plan_id)
    if not isinstance(plan, dict):
        return []
    try:
        coverage = json.loads(str(plan.get("coverage_json") or "{}"))
    except (TypeError, ValueError):
        coverage = {}
    if not isinstance(coverage, dict):
        return []
    playbook_plan = coverage.get("playbook_plan")
    if not isinstance(playbook_plan, dict):
        return []
    steps = playbook_plan.get("steps")
    if not isinstance(steps, list) or not steps or any(
        not isinstance(step, dict) or type(step.get("order")) is not int
        for step in steps
    ):
        return []
    attempt = store.get_test_attempt(test_attempt_id)
    valid_attempt = (
        isinstance(attempt, dict)
        and bool(plan.get("engagement_id"))
        and plan.get("test_plan_id") == test_plan_id
        and attempt.get("test_attempt_id") == test_attempt_id
        and attempt.get("test_plan_id") == test_plan_id
        and attempt.get("engagement_id") == plan.get("engagement_id")
    )
    attempt_result = str(attempt.get("result") or "") if valid_attempt else ""
    attempt_operations = _attempt_operation_ids(store, test_attempt_id)
    attempt_evidence = _attempt_evidence_ids(store, test_attempt_id)
    bindings = (
        {key: value for key, value in step_bindings.items() if type(key) is int}
        if isinstance(step_bindings, dict) else {}
    )
    notes = step_notes if isinstance(step_notes, dict) else {}
    orders = [step["order"] for step in steps]
    duplicate_orders = {order for order in orders if orders.count(order) > 1}

    records: list[dict[str, Any]] = []
    for step in steps:
        order = step["order"]
        binding = bindings.get(order)
        binding_valid = (
            isinstance(binding, dict)
            and isinstance(binding.get("operation_id"), str)
            and bool(binding["operation_id"])
            and isinstance(binding.get("evidence_ids"), list)
            and bool(binding["evidence_ids"])
            and all(isinstance(item, str) and item for item in binding["evidence_ids"])
        )
        bound_operation = binding.get("operation_id", "") if isinstance(binding, dict) else ""
        if not isinstance(bound_operation, str):
            bound_operation = ""
        bound_evidence = binding.get("evidence_ids", []) if isinstance(binding, dict) else []
        if not isinstance(bound_evidence, list) or not all(
            isinstance(item, str) and item for item in bound_evidence
        ):
            bound_evidence = []

        # Attempt-level states dominate: if the attempt never reached execution,
        # no step can be performed regardless of any claimed binding.
        if not valid_attempt:
            outcome, reason = STEP_INCONCLUSIVE, "Attempt and plan do not match in the same engagement."
        elif attempt_result == "BLOCKED_BY_POLICY":
            outcome, reason = STEP_BLOCKED, "Policy blocked the attempt before execution."
        elif attempt_result == "INVALID_TEST":
            outcome, reason = (
                STEP_INCONCLUSIVE,
                "Attempt was invalid, so the step could not be evaluated.",
            )
        elif attempt_result == "EXECUTION_ERROR":
            outcome, reason = STEP_FAILED, "Execution error prevented the step."
        elif order in bindings:
            # A binding is only trustworthy when the operation really belongs to
            # this attempt and the cited evidence really belongs to it too.
            operation = store.get_execution_operation(bound_operation) if bound_operation else None
            if order in duplicate_orders:
                outcome, reason = STEP_INCONCLUSIVE, "Step order is ambiguous across the plan."
            elif not binding_valid:
                outcome, reason = STEP_INCONCLUSIVE, "Step binding is malformed or cites no evidence."
            elif not isinstance(operation, dict) or (
                operation.get("operation_id") != bound_operation
                or operation.get("engagement_id") != plan.get("engagement_id")
                or operation.get("execution_status") != "COMPLETED"
            ):
                outcome, reason = STEP_INCONCLUSIVE, "Bound operation is not completed in this engagement."
            elif bound_operation not in attempt_operations:
                outcome, reason = (
                    STEP_INCONCLUSIVE,
                    "Bound operation is not recorded against this attempt.",
                )
            elif not bound_evidence:
                outcome, reason = (
                    STEP_INCONCLUSIVE,
                    "Step binding cites no evidence for the operation.",
                )
            elif not set(bound_evidence).issubset(attempt_evidence):
                outcome, reason = (
                    STEP_INCONCLUSIVE,
                    "Step binding cites evidence outside this attempt.",
                )
            elif any(
                not isinstance(evidence := store.get_evidence(evidence_id), dict)
                or evidence.get("evidence_id") != evidence_id
                or evidence.get("engagement_id") != plan.get("engagement_id")
                or _operation_id_for_evidence(store, evidence_id) != bound_operation
                for evidence_id in bound_evidence
            ):
                outcome, reason = STEP_INCONCLUSIVE, "Cited evidence does not match the bound operation and engagement."
            else:
                outcome, reason = (
                    STEP_PERFORMED,
                    "Step is bound to an execution operation and its evidence.",
                )
        elif attempt_result in {"SUPPORTED", "NOT_SUPPORTED"}:
            # The attempt completed, but nothing attributes execution to *this*
            # step. That is unknown, not performed.
            outcome, reason = (
                STEP_INCONCLUSIVE,
                "Attempt completed, but no operation is bound to this specific "
                "step, so its performance is unknown.",
            )
        elif attempt_result:
            outcome, reason = (
                STEP_INCONCLUSIVE,
                f"Attempt result {attempt_result} does not establish step performance.",
            )
        else:
            outcome, reason = (
                STEP_NOT_EXECUTED,
                "No execution result recorded for this attempt.",
            )

        records.append(
            {
                "order": order,
                "playbook_id": str(step.get("playbook_id", "")),
                "version": step.get("version"),
                "instruction": str(step.get("instruction", "")),
                "authorization": str(step.get("authorization", "")),
                "outcome": outcome,
                "reason": reason,
                "bound_operation_id": bound_operation or None,
                "bound_evidence_ids": bound_evidence,
                "operation_count": len(attempt_operations),
                "note": notes.get(order, ""),
            }
        )
    return records


def record_step_execution(
    store: Store,
    *,
    engagement_id: str,
    test_plan_id: str,
    test_attempt_id: str,
    step_bindings: dict[int, dict[str, Any]] | None = None,
    step_notes: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    """Persist step records as an event and return them.

    A failure here is recorded as an explicit failure event rather than silently
    swallowed, so missing provenance is visible to a reviewer.
    """
    try:
        plan = store.get_test_plan(test_plan_id)
        if plan is not None and plan.get("engagement_id") != engagement_id:
            raise ValueError("Test plan does not belong to the recording engagement")
        records = build_step_records(
            store,
            test_plan_id=test_plan_id,
            test_attempt_id=test_attempt_id,
            step_bindings=step_bindings,
            step_notes=step_notes,
        )
    except Exception as exc:
        if hasattr(store, "record_event"):
            store.record_event(
                engagement_id,
                "PLAYBOOK_STEPS_RECORDING_FAILED",
                {
                    "test_plan_id": test_plan_id,
                    "test_attempt_id": test_attempt_id,
                    "error_class": type(exc).__name__,
                },
            )
        raise
    if records and hasattr(store, "record_event"):
        store.record_event(
            engagement_id,
            "PLAYBOOK_STEPS_EVALUATED",
            {
                "test_plan_id": test_plan_id,
                "test_attempt_id": test_attempt_id,
                "performed": sum(1 for r in records if r["outcome"] == STEP_PERFORMED),
                "steps": records,
            },
        )
    return records


__all__ = [
    "STEP_BLOCKED",
    "STEP_FAILED",
    "STEP_INCONCLUSIVE",
    "STEP_NOT_EXECUTED",
    "STEP_PERFORMED",
    "build_step_records",
    "record_step_execution",
]
