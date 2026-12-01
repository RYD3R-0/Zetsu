# Recovery Protocol and Task Repair

## Recovery consistency model

Checkpoint creation uses a **SQLite backup snapshot** (source `backup()` into a
private 0600 snapshot database), so tasks, dependencies, investigations,
hypotheses, consumer offsets, Evidence references, and the recovery epoch are
read from one consistent database image. The checkpoint is then written to the
live database with a version, SHA-256 integrity digest, and Engagement binding.

Restoration is transactional over the live database:

1. Validate checkpoint version, integrity, and Engagement existence.
2. Verify Evidence references; missing or corrupted artifacts are reported, never
   fabricated.
3. Restore investigations, hypothesis conclusion/lifecycle, and safe task states.
4. Re-insert missing task dependencies only (no destructive graph replacement).
5. If any current consumer offset is **newer** than the checkpoint, do not
   restore older task/investigation/hypothesis state. This avoids combining
   newer event progress with older workflow state. Dependencies, receipts, and
   rate events are still restored additively; the result reports
   `post_checkpoint_progress=true` and requires review.
6. Otherwise advance consumer offsets to `max(current, checkpoint)` — offsets
   never roll back, so events already handled after the checkpoint are not
   replayed.
7. Write a new recovery epoch.
8. Commit all relational changes in one transaction.
9. Completed tasks are never regressed; `RUNNING`/`FAILED` tasks become `BLOCKED`
   for review.
10. Event processing receipts are restored additively; a completed receipt with a
    lost offset causes duplicate handling to be skipped and the offset advanced.

## Consistency boundary

The checkpoint is consistent at the snapshot instant. Restoration is consistent
at the restore transaction, but **does not claim exactly-once event delivery**.
Events after the checkpoint are governed by at-least-once semantics and durable
task/consumer leases. A handler may redeliver after a crash between effect and
offset commit; handlers and effects must remain idempotent.

## Recovery state machine

- `CHECKPOINT_CREATED` → snapshot validated → `RESTORE_STARTED`
- `RESTORE_STARTED` → integrity/version/Engagement rejected → `RESTORE_REJECTED`
- `RESTORE_STARTED` → safe state applied → `RESTORE_COMPLETED`
- In-flight task sees epoch change → `BLOCKED(RECOVERY_EPOCH_CHANGED)`
- Task failed → `FAILED(classification)` → `retry` only for `TRANSIENT_FAILURE`
- Retry budget exhausted → `RETRY_EXHAUSTED`
- Unknown effect / recovery required → researcher review, never automatic replay

## Failure windows and behavior

| Window | Behavior |
|---|---|
| Event received, not handled | Offset unchanged; redelivery |
| Event handled, offset not committed | At-least-once redelivery; idempotent handler required |
| Effect committed, acknowledgement interrupted | Possible duplicate handler run; durable effect receipts/leases minimize |
| Task started, no result persisted | Lease expires; task becomes reviewable; no silent replay |
| Task result persisted, completion event not published | Task state is durable; event can be republished |
| Operation completed, task completion not persisted | Task may become `BLOCKED`/reviewable; operation not replayed |
| Checkpoint during concurrent progress | SQLite backup snapshot gives a consistent image |
| App stopped during restore | Transaction rolls back; idempotent retry |
| Old worker commits after restore | Epoch mismatch → `BLOCKED`, not completed |
| Events/tasks after checkpoint | Offsets not rolled back; dependencies preserved additively |

## Task retry and repair

`TaskRepairService` records every attempt in `task_attempt_history` and classifies:

- `TRANSIENT_FAILURE` — `OSError`, `TimeoutError`, `RuntimeError`
- `PERMANENT_FAILURE` — `ValueError`, `KeyError`, `TypeError`
- `BLOCKED_BY_POLICY` — `PermissionError`
- `NEEDS_RESEARCHER` — blocked without a machine-recoverable epoch condition
- `RECOVERY_REQUIRED` — blocked by recovery epoch change
- `UNKNOWN_EFFECT` — task is still `RUNNING`

Only `TRANSIENT_FAILURE` is retryable, with a bounded budget, optional backoff,
and a new attempt record. Permanent, policy-blocked, unknown-effect, and
recovery-required tasks require explicit researcher action. Retry resets the task
to `READY`; dependencies and policy are re-evaluated when it executes. Completed
tasks are never retried.

## Guarantees

- Checkpoint integrity/version/Engagement binding: validated.
- Restore is transactional and idempotent for safe state.
- Consumer offsets are never rolled back by this protocol.
- Completed tasks are never regressed.
- Stale workers cannot commit after epoch advancement.
- Evidence is verified, not fabricated.
- Exactly-once event execution is **not** claimed.

## Limitations

- Event receipts are durable, but effects outside the same transaction are still
  at-least-once; receipts do not make arbitrary handler side effects atomic.
- Task outputs are restored for safe states; completed task outputs are not
  rewound.
- Rate-event history is restored additively.
- Evidence payloads are restored from validated encrypted backups, not from the
  checkpoint itself.
- Offsets kept at the current (newer) value may leave restored task state older
  than the event progress; this is surfaced as review state, not replay.
