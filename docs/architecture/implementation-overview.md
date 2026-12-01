# Implementation overview

## Current slice

The initial implementation is deliberately local-only:

1. A researcher creates an engagement in `DRAFT`.
2. Explicit exact-origin scope rules carry a source reference.
3. Activation requires an engagement-bound confirmation and creates an audit
   event.
4. Engagement lifecycle transitions (pause, resume, await researcher, complete)
   are persisted and audited independently from scope and policy approval.
5. A persistent global kill switch blocks all new execution when active.
6. `PolicyEngine` evaluates scope, engagement approval, lifecycle, kill-switch
   state, and operation class.
7. `RequestPolicyGateway` records each decision with its originating operation
   ID on the Engine path and is required by `ExecutionEngine`.
8. For an allowed mock operation, an immutable operation intent and `PREPARED`
   then `STARTED` lifecycle events are committed before runtime entry.
9. On the CLI's wired Engine path, a policy-allowed `READ_ONLY` GET/HEAD
   operation reaches `MockRuntime`; it returns fixtures and opens no socket.
10. Raw mock exchange/error bytes are stored in create-only files, hashed, and
    referenced from append-only operation lifecycle events.

The CLI demonstration uses synthetic fixtures. A policy allow is not a license
to contact a real system.

## Responsibility boundaries

- `domain.py`: explicit state and request types plus conservative URL parsing.
- `store.py`: SQLite persistence, evidence metadata, and append-only audit
  records, plus append-only operation status history.
- `policy.py`: deterministic policy evaluation and gateway auditing.
- `execution.py`: gateway-gated orchestration and the mock-only runtime contract.
- `cli.py`: researcher-invoked synthetic demonstration plus read-only
  Engagement, operation-history, and audit-event inspection.

The internal Python package is `research_core`; `zetsu` is only the current
console-command name and can be changed with the provisional product branding.

The lifecycle and kill-switch operations currently gate new synchronous work.
There are no in-flight network operations to cancel in the mock-only slice.
`execution_operations` stores immutable intent; the latest
`execution_operation_events` row is the current operation state. Legacy v1
operation rows are preserved and receive a migration baseline event; a v2
operation missing event history causes startup to fail closed.

No model or Agent can decide policy. No runtime capable of external network
activity is present.

The in-process Gateway is not a structural barrier: Python callers can invoke
the mock directly or inject another runtime into `ExecutionEngine`. No
network-capable runtime or Agent integration may rely on this boundary.

## Cumulative architecture sources

- `v0.7_architecture.md` is copied from
  `autonomous_bug_bounty_architecture_v0.7_hunting_hypothesis_approved.md`.
- `v0.8_architecture_addendum.md` is copied from the original file named
  `completion file`; its title identifies it as the v0.8 addendum.

The originals in the parent directory are left unchanged.

## Full mock-only implementation (current)

The current system implements the complete local research loop using
deterministic mock targets:

1. **Onboarding:** Program, Engagement, scope, and ROE records are persisted.
2. **Recon:** `recon.py` discovers local fixture applications/features,
   classifies exact-origin scope, creates the Asset Registry/Application Map,
   saves discovery Evidence, and records coverage.
3. **Hunting:** `hunting.py` opens persistent Feature Investigations, generates
   four hypothesis modes, versions hypotheses, and creates Test Plans.
4. **Execution:** `execution.py`, `authority.py`, and `scheduler.py` enforce
   policy, one-use operation capabilities, operation-bound approvals,
   write-ahead lifecycle events, mock runtime families, and stop conditions.
5. **Verification/Critic:** `verification.py` records independent local
   verification outcomes and adversarial review records; material objections
   block report drafting.
6. **Reporting/Learning:** `reporting.py` drafts reports only for qualified,
   verified findings; `learning.py` records Target Memory and Lessons Learned;
   Report Outcome Intelligence records triage outcomes.
7. **Orchestration/UI:** `orchestrator.py` runs the full mock pipeline and
   enters `AWAITING_RESEARCHER`; `dashboard.py` and `cli.py` expose local
   summaries, approvals, reports, recovery, and commands.

All external behavior is simulated by mock runtimes. No HTTP client, socket,
browser process, crawler, or live target is used. The application-level
capability authority is not an OS sandbox; live execution remains blocked
pending a separate isolation review.
