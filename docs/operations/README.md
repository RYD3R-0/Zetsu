# Operations

The current application is a local CLI for draft Engagement records, lifecycle
and kill-switch controls, minimized operation/event inspection, and a synthetic
demonstration only.

- [`release-checklist.md`](release-checklist.md) is the release gate and the
  operator runbook: scope, session custody, approvals, stop, export, and the
  automated check.
- Use `PYTHONPATH=src python -m research_core demo --data-dir /tmp/zetsu-demo` to run a
  synthetic operation.
- The demo directory contains SQLite state and mock evidence; it is excluded
  from Git by default.
- Engagement activation requires explicit confirmation. Lifecycle and
  kill-switch changes are audited.
- Operation inspection omits the raw target URL and Evidence contents; it
  displays operation metadata and append-only lifecycle events only.
- Event inspection is Engagement-scoped and displays minimized audit metadata,
  not Raw Evidence.
- Do not place real target data or credentials in fixtures.
- Live egress is implemented only as the read-only, policy-gated transport, and the
  committed tree has `LIVE_TRANSPORT_ENABLED = False`. State-changing operations
  remain refused; a live run requires the documented activation review.
- Backups, encryption, retention, secure deletion, and recovery procedures are
  not implemented.
