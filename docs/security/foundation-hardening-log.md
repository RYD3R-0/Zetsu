# Foundation hardening log

## 2026-12-01 — Approved-boundary hardening

### Changes

- Tightened URL parsing to reject ambiguous host/port/query/fragment forms,
  malformed percent escapes, nested path encodings, encoded separators, dot
  segments, and raw whitespace/control characters.
- Serialized Engagement activation/resumption to `ACTIVE` with SQLite
  `BEGIN IMMEDIATE`; rejected activation/resume when another Engagement is
  active; made policy deny if persisted state contains multiple active
  Engagements.
- Restricted Evidence writes to canonical IDs of existing Engagements and
  verified the resolved Engagement artifact directory remains under the
  Evidence root; rejected symlinked Engagement directories.
- Enforced same-Engagement Evidence ownership in `Store.record_execution()`.
- On POSIX, rejected permissive pre-existing database and Evidence directory
  paths; existing paths are not chmodded or re-owned. Newly created database
  and artifact paths retain their existing restrictive mode handling.
- Added an additive SQLite v2 `execution_operation_events` table. Allowed
  operations persist `PREPARED` and `STARTED` before runtime entry; later
  statuses and Evidence references are appended. Legacy operation rows remain
  intact and receive a baseline state event. A v2 operation missing its event
  history causes Store initialization to fail closed.
- The Gateway's policy-decision audit event now includes the operation ID
  supplied by `ExecutionEngine`.
- Evidence persistence failure after runtime entry records
  `EVIDENCE_CAPTURE_FAILED` when the state database is still available.
- Ordinary policy/operation metadata retains only origin-level URL information
  and a redaction marker; Raw Evidence retains the full URL. The read-only
  operation CLI omits raw URL and Evidence contents.
- Added read-only operation-history and Engagement-scoped audit-event CLI
  views; these expose minimized metadata but not Raw Evidence.

### Rationale and architectural status

These changes implement existing approved boundaries: fail-closed
authorization, STF01 one active Engagement, EA02 protected Evidence
registration, and DA06 Engagement isolation. They add no live network path and
do not implement unresolved wildcard, DNS, IP/CIDR, redirect, approval, or
transport semantics.

Implementation choices are recorded as ADR-004 through ADR-009 in
`docs/development/technology-decisions.md`.

### Validation

- Command: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
- Result: **39 tests passed**
- New adversarial cases: URL normalization, concurrent activation,
  inconsistent multiple-active DB state, Evidence path traversal, symlinked
  Evidence directory, cross-Engagement Evidence linkage, pre-existing
  permissive storage paths, write-ahead ordering, migration, and Evidence
  failure state recording, missing-event fail-closed behavior, and URL
  metadata redaction.
- No live target or external network was contacted.

### Remaining blockers

Structural runtime/Gateway isolation, policy-to-dispatch atomicity,
operation-bound approvals, Raw Evidence encryption/access controls, database tamper resistance, policy
snapshot versioning, in-flight cancellation, and recovery from a durable
`STARTED` operation remain unresolved.
