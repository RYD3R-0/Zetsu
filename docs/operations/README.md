# Operations

The current application is a local CLI for draft engagement records, lifecycle
and kill-switch controls, and a synthetic demonstration only.

- Use `PYTHONPATH=src python -m research_core demo --data-dir /tmp/zetsu-demo` to run a
  synthetic operation.
- The demo directory contains SQLite state and mock evidence; it is excluded
  from Git by default.
- Engagement activation requires explicit confirmation. Lifecycle and
  kill-switch changes are audited.
- Do not place real target data or credentials in fixtures.
- No background worker, daemon, browser, network client, remote endpoint, or
  real-target execution mode exists.
- Backups, encryption, retention, secure deletion, and recovery procedures are
  not implemented.
