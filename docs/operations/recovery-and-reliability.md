# Recovery and Reliability (Phase 5)

This document records the durable state, cancellation, and restart behavior
added in Phase 5. It distinguishes what is implemented from what remains open.

## Bounded campaign loop

Implementation: `src/research_core/campaign_loop.py`
Service wiring: `src/research_core/factory.py`
Campaign durability: `src/research_core/campaign.py`
Tests: `tests/test_phase5_loop.py`

### Implemented

- Multiple bounded campaign rounds per invocation (`max_rounds`, default 3).
- Per-round and total action budgets.
- Stop conditions: max rounds, action budget, kill switch, Engagement pause,
  `AWAITING_RESEARCHER`, completed/missing Engagement, missing/stale/invalid
  Recon Handoff, pending approvals, approval-required plans, blocked rounds,
  no-progress rounds.
- Persisted `campaign_loops` state with rounds, action count, stop reason, and
  per-round summaries.
- Persisted campaign planning inputs, handoff ID, stop reason, and updated time.
- Interrupted `RUNNING`/`INTERRUPTED` rounds resume through the same campaign
  rather than creating a duplicate round.
- Completed decisions are not reprocessed. `PROPOSED` decisions are retried.
- In-flight `PREPARED`/`STARTED` operations are marked `RECOVERY_REQUIRED` and
  never replayed.
- Cancellation requests are persisted; operations that cannot be interrupted are
  acknowledged as `UNABLE_TO_INTERRUPT` and audited.
- Researcher `pause`, `resume`, and `stop` are persisted and exposed via
  dashboard command, web control center, and CLI.
- Checkpoints include campaigns, campaign decisions, campaign loops, and Recon
  Handoffs. Restore verifies these records and reports missing ones without
  recreating or replaying effects.

### Remaining

- Continuous cross-process scheduler that automatically starts the next loop
  without an Orchestrator/CLI invocation.
- Mid-effect interruption of a live external operation.
- Full reconstruction of all Evidence payloads from checkpoint metadata; payload
  recovery uses the separate encrypted backup path.
- Notification delivery for researcher input requests.

## Evidence payload recovery

Implementation: `src/research_core/evidence_backup.py`,
`EvidenceStore.restore_payload` in `src/research_core/store.py`.
Tests: `tests/test_phase5_execution.py`.

`restore_missing` restores a missing artifact for an existing Evidence record
only after hash verification. It never overwrites an existing artifact and
reports `LOCAL_CONTENT_MISMATCH` conflicts instead of silently rewriting.

## Execution cancellation

Implementation: `src/research_core/execution.py`,
`operation_cancellations` in `src/research_core/research_schema.py`.

- Pre-dispatch cancellation transitions `PREPARED` to `CANCELLED`.
- Cancellation before runtime invocation transitions `STARTED` to `CANCELLED`.
- Cancellation observed after runtime return is recorded as
  `UNABLE_TO_INTERRUPT` and included in operation transition details.
- Cancellation state is visible in the dashboard and campaign loop status.

## Remaining reliability gaps

- The broker remains same-UID and application-level, not a kernel sandbox.
- Crashed `RUNNING` tasks are converted to `BLOCKED` for review, not
  automatically replayed.
- Rate-event history and some task outputs are not fully restored from
  checkpoints.
- Live-network cancellation requires a future adapter-level cooperative token.
