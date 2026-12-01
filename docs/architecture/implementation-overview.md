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
7. `RequestPolicyGateway` records each decision and is required by
   `ExecutionEngine`.
8. Only a read-only operation can reach `MockRuntime`; it never opens a socket.
9. Raw mock exchange/error bytes are stored in create-only files, hashed, and
   referenced by immutable SQLite records.

The CLI demonstration uses synthetic fixtures. A policy allow is not a license
to contact a real system.

## Responsibility boundaries

- `domain.py`: explicit state and request types plus conservative URL parsing.
- `store.py`: SQLite persistence, evidence metadata, and append-only audit
  records.
- `policy.py`: deterministic policy evaluation and gateway auditing.
- `execution.py`: gateway-gated orchestration and the mock-only runtime contract.
- `cli.py`: researcher-invoked synthetic demonstration.

The internal Python package is `research_core`; `zetsu` is only the current
console-command name and can be changed with the provisional product branding.

The lifecycle and kill-switch operations currently gate new synchronous work.
There are no in-flight network operations to cancel in the mock-only slice.

No model or Agent can decide policy. No runtime capable of external network
activity is present.

## Cumulative architecture sources

- `v0.7_architecture.md` is copied from
  `autonomous_bug_bounty_architecture_v0.7_hunting_hypothesis_approved.md`.
- `v0.8_architecture_addendum.md` is copied from the original file named
  `completion file`; its title identifies it as the v0.8 addendum.

The originals in the parent directory are left unchanged.
