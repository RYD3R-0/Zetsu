# Implementation status

## Implemented and tested

- Python package bootstrap and local CLI demonstration.
- SQLite persistence for engagements, scope rules, execution records, evidence
  metadata, and audit events.
- Draft/active engagement distinction and explicit activation confirmation.
- Audited pause/resume, `AWAITING_RESEARCHER`, and terminal completion
  transitions.
- Persistent global kill switch; new work is blocked while enabled and
  disabling it requires explicit confirmation.
- CLI commands for creating/listing/showing engagements, explicit activation,
  lifecycle controls, and global kill-switch state.
- Exact-origin/path scope matching for the limited prototype grammar.
- Deterministic policy decisions; fail-closed behavior exists for covered cases,
  with URL ambiguities documented in SR-03.
- Application-level gateway on the CLI execution path; it is not a structural
  barrier against direct runtime calls/injection (SR-01).
- Mock-only GET/HEAD execution; no external network request code.
- Approval-required classification for state-changing POST; no approval
  executor.
- SQLite-trigger append-only behavior for audit/evidence/execution records;
  triggers are removable by a database writer (SR-10).
- Create-only local evidence files with SHA-256 verification; path confinement
  on write is incomplete (SR-05).
- Tests for policy denials, approval holding, evidence integrity, audit
  immutability, and failed-runtime evidence preservation.

## Partially implemented

- Authorization architecture: exact-origin evaluation exists, but DNS/IP,
  redirects, browser egress, program-rule semantics, and OS-level isolation do
  not.
- Evidence architecture: local hashing and restrictive file modes exist, but
  encryption, key management, redaction, retention, backup, and export controls
  do not.
- Execution engine: structured requests and a gateway-gated mock runtime exist;
  scheduling, approvals, browser/tool runtimes, concurrency, and recovery do
  not.
- Data architecture: core initial records persist; most approved entity
  schemas, search, and relationship graph do not.

## Not started

Recon, application mapping, Agents/models, Hunting, hypothesis lifecycle,
Verification, Critic, Orchestrator, Learning, Report Outcome Intelligence,
Dashboard, and report authoring.

## Validation

- `./scripts/test.sh`: **18 tests passed**.
- `python3 -m compileall -q src tests`: passed.
- CLI help for the root, engagement, and control command groups: passed.
- Local mock demo: completed without external network activity.
- Architecture-copy comparison against both parent-directory originals:
  exact matches.
- Current security review: `docs/security/implementation-security-review.md`;
  local-only reproduction cases confirmed; no code fixes applied.
- No live target or external network destination was contacted.
