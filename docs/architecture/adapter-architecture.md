# Adapter Architecture (Phase 5)

## Purpose

Zetsu now has one central adapter boundary for every integration category. The
boundary exists so future live integrations can be added without redesigning the
Orchestrator, Hunting Engine, Evidence architecture, or execution authority.
It does **not** authorize external operations. In Phase 5 every production
adapter is disabled and fail-closed.

Implementation: `src/research_core/adapters.py`
Factory registration: `src/research_core/factory.py` (`build_adapter_registry`)
Tests: `tests/test_phase5_adapters.py`

## Categories

| Category | Mock implementation | Production adapter | Runtime state |
|---|---|---|---|
| Target HTTP transport | `mock-target-http` | `real-target-http` | Disabled; target traffic must use `ExecutionEngine` + `RequestPolicyGateway` |
| DNS / infrastructure | `mock-dns` | `real-dns` | Disabled; no resolver call |
| Browser automation / capture | `mock-browser-synthetic` | `real-browser` | Synthetic only; no browser process |
| Researcher mailbox / IMAP | `mock-mailbox-synthetic` over `SyntheticMailbox` | `real-mailbox` | Synthetic mailbox enabled; IMAP disabled |
| Test-account provider | `mock-account-provider` | `real-account-provider` | Local lifecycle only |
| LLM / model provider | `mock-model-local-deterministic` | `real-model-provider` | Local deterministic only |
| Methodology research | `mock-methodology-research` | `real-methodology-research` | Advisory local fixtures only |
| Blind-spot research | `mock-blind-spot-research` | `real-blind-spot-research` | Advisory local fixtures only |
| External research | `mock-external-research` | `real-external-research` | Disabled |
| MCP / shared tools | `mock-mcp` | `real-mcp` | Disabled |
| Evidence / artifact storage | `mock-evidence-storage` | `real-evidence-storage` | Local encrypted store only |
| Program onboarding / RoE | `mock-program-onboarding` | `real-program-onboarding` | Local validation only |
| Report export / submission | `mock-report-submission` | `real-report-submission` | Local export only; no submission |

## Contract

Every adapter declares `AdapterContract` with:

- initialization and configuration;
- capability declaration;
- authentication using secret references only;
- operation authorization;
- policy integration;
- input validation;
- resource and rate limits;
- timeout and cancellation;
- error classification;
- retry and idempotency;
- Evidence capture;
- provenance;
- audit logging;
- health/readiness;
- failure isolation;
- Engagement/session context requirements;
- safe shutdown.

`AdapterCallContext` requires an Engagement, structured purpose, and an
authorization reference. `AdapterResult` carries `external_effect`, which is
always `False` for mock adapters.

## Modes

`AdapterMode`:

- `MOCK_ENABLED` — local synthetic implementation.
- `REAL_ADAPTER_AVAILABLE_BUT_DISABLED` — production contract exists, no execution.
- `REAL_ADAPTER_CONFIGURED` — configuration and secret references validated, still no execution.
- `REAL_ADAPTER_READY_FOR_AUTHORIZED_USE` — defined for future approved live use; not reachable in Phase 5.
- `DENIED` — authorization refused.
- `UNAVAILABLE` — no selected adapter.

`AdapterRegistry.authorize_for_authorized_use` on a production adapter always
raises `AdapterDenied` in this phase. `assert_mock_only()` reports that no
adapter is externally ready.

## Non-bypass rules

- No component in `adapters.py` imports a network client.
- Mock adapters cannot open external connections.
- Production adapters reject raw credential values; only `secret://` references
  are accepted.
- Target traffic still requires the Request Gateway, Execution Engine,
  capability, broker permit, and egress permit.
- A configured adapter is not permission to use it.
- A configured credential is not permission to access a target.

## Future enablement gates

Before any production adapter can execute externally, all of the following must
be separately approved:

1. Explicit live Engagement, scope, and program rules.
2. Gateway and egress isolation design approval (ODD-02/ODD-03).
3. Secret custody and audit review.
4. Adapter-specific rate, timeout, cancellation, and failure tests.
5. Mock-Exit Gate A–F review with no open critical authority defect.
