"""Rollback and recovery for a live transport: stop, isolate, restore.

Decision 4 of the activation review: document and test the recovery procedure
before any activation, and do not treat a rollback plan as proof that an
operation is reversible.

What can actually go wrong
--------------------------

The live transport performs read-only requests, so there is nothing to undo **on
the target**. The recovery problem is entirely on Zetsu's side, and has four
shapes:

1. **A poisoned transport.** After a hard timeout or a malformed response the
   transport sets `_poisoned_reason` and refuses every subsequent call. That is
   correct -- an operation may still be in flight or may have landed in an
   unknown state -- but it means the object cannot simply be reused.
2. **An operation stuck mid-flight.** The store has an operation record in a
   non-terminal state. It must not be replayed; it must be reconciled by a human.
3. **A bad permit.** A permit issued for an operation that should not have been
   authorised. Permits are single-use and scoped to one operation, so discarding
   the issuer discards them.
4. **The switch itself.** Live must be restorable to its safe state without
   leaving a partially configured transport behind.

The four steps below are ordered so that each makes the next safe: stop new
work, then account for what is in flight, then discard the compromised object,
then restore the safe state. Doing them out of order risks acting on a transport
that is still live.

Every function here is testable without a target, because none of them sends
anything. That is the point of the decision: a recovery procedure you cannot
rehearse is a procedure that will be read for the first time during an incident.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from research_core.store import Store

# Operation records in these states are finished; anything else is in flight.
_TERMINAL_OPERATION_STATES = frozenset(
    {"COMPLETED", "FAILED", "BLOCKED_BY_POLICY", "CANCELLED"}
)


@dataclass(frozen=True)
class RecoveryReport:
    kill_switch_active: bool
    in_flight_operations: tuple[str, ...]
    transport_discarded: bool
    switch_restored: bool
    steps: tuple[str, ...] = field(default_factory=tuple)
    residual_risk: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kill_switch_active": self.kill_switch_active,
            "in_flight_operations": list(self.in_flight_operations),
            "transport_discarded": self.transport_discarded,
            "switch_restored": self.switch_restored,
            "steps": list(self.steps),
            "residual_risk": list(self.residual_risk),
        }


class LiveRecovery:
    """Performs the documented recovery sequence for one engagement.

    Deliberately cannot send anything: it holds no sender, no transport and no
    permit authority. It stops work, reports what is in flight, and marks state.
    Reconciling an in-flight operation is a human decision, because only a human
    knows whether the request reached the target.
    """

    def __init__(self, store: Store):
        self.store = store

    def in_flight(self, engagement_id: str) -> tuple[str, ...]:
        """Operations that are not in a terminal state.

        Reported, never replayed. A replayed read looks harmless and is not: it
        doubles the load the program sees and can duplicate a state transition on
        a path Zetsu believed was read-only.
        """
        operations = self.store.list_in_flight_operations(engagement_id)
        return tuple(
            str(item["operation_id"])
            for item in operations
            if str(item.get("execution_status") or "").upper()
            not in _TERMINAL_OPERATION_STATES
        )

    def stop_new_work(
        self, engagement_id: str, *, reason: str, dry_run: bool = True
    ) -> bool:
        """Engage the global kill switch, which blocks the effect boundary.

        `dry_run` is the default so the procedure can be rehearsed on a live
        system without changing its state. Turning the switch on is what
        `LiveTransport.fetch` checks before it will send, so engaging it is the
        one action that makes everything else safe to do.
        """
        if not reason.strip():
            raise ValueError("A kill-switch reason is required")
        active = self.store.is_global_kill_switch_active()
        if not dry_run and not active:
            self.store.set_global_kill_switch(True, reason=reason.strip())
        return self.store.is_global_kill_switch_active()

    def reconcile_operation(
        self, *, operation_id: str, disposition: str, rationale: str
    ) -> dict[str, Any]:
        """Mark an in-flight operation as reconciled after a human decision.

        `disposition` records what the researcher concluded: that the request
        never left, that it was observed to complete, or that its outcome is
        unknowable. The third is a legitimate answer and must be recordable --
        forcing a guess is how a system ends up asserting an effect it never
        observed.
        """
        if not rationale.strip():
            raise ValueError("Reconciliation requires a rationale")
        if disposition not in {
            "NEVER_SENT",
            "OBSERVED_COMPLETE",
            "OUTCOME_UNKNOWN",
        }:
            raise ValueError(f"Unknown reconciliation disposition {disposition!r}")
        marked = self.store.mark_operation_recovery_required(
            operation_id,
            reason=f"{disposition}: {rationale.strip()}",
        )
        if not marked:
            # The store refuses to mark an operation that is unknown or already
            # terminal. Surfacing that is the point: a recovery step that silently
            # did nothing would leave the operator believing an operation was
            # accounted for when it was not.
            raise ValueError(
                "Operation could not be marked for recovery; it is unknown or "
                "already terminal. Read its current state before assuming "
                "anything about it."
            )
        return {
            "operation_id": operation_id,
            "disposition": disposition,
            "rationale": rationale.strip(),
        }

    def discard_transport(self, transport: object | None) -> bool:
        """Detach a transport so it cannot be reused.

        A poisoned transport refuses everything, but a *forgotten* reference to
        one still holds an open permit authority and a sender. Dropping the
        caller's references is what the operator does; this function exists to
        record that it happened and to assert the object reported itself
        poisoned, so an operator cannot mistake a healthy transport for a broken
        one.
        """
        if transport is None:
            return True
        poisoned = getattr(transport, "_poisoned_reason", None)
        return bool(poisoned)

    def restore_safe_state(
        self, *, require_switch_off: bool = True
    ) -> RecoveryReport:
        """Report whether the system is back in its safe resting state.

        Does not silently flip the kill switch off: that requires an explicit
        confirmation elsewhere, and a recovery routine that quietly re-enables
        work is the opposite of a recovery routine.
        """
        active = self.store.is_global_kill_switch_active()
        residual: list[str] = []
        if require_switch_off and active:
            residual.append(
                "kill switch is still engaged; disable it deliberately once the "
                "in-flight operations are reconciled"
            )
        return RecoveryReport(
            kill_switch_active=active,
            in_flight_operations=(),
            transport_discarded=True,
            switch_restored=not active,
            steps=(
                "1. stop new work by engaging the global kill switch",
                "2. list in-flight operations and reconcile each by human decision",
                "3. discard the transport and permit authority",
                "4. restore the safe state and record what remains",
            ),
            residual_risk=tuple(residual)
            + (
                "A rollback plan is not proof that an operation is reversible. "
                "A completed read cannot be un-read by the target.",
            ),
        )
