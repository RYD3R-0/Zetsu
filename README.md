# Zetsu

Zetsu is a local-first, evidence-driven Web Bug Bounty research system. The
current repository implements the **complete local research loop using
deterministic mock targets**: onboarding, Recon, Asset Registry, Application
Map, Feature Investigations, Hypothesis generation, Test Plans, capability- and
approval-checked mock execution, Evidence, Verification, Critic review, finding
qualification, draft reporting, Learning, Report Outcome Intelligence,
scheduling, recovery, agent/model records, and a local dashboard/CLI.

**It does not send network requests, crawl live targets, scan assets, or perform
security tests against live systems.** All runtimes are deterministic local
mocks. A policy `ALLOW` only permits a mock runtime operation; it is not live
authorization.

## Phase 8 Playbook integration

- Approved-source registry with explicit no-fetch provenance and local source
  snapshots (hash, version, section, review state, retrieval time).
- Playbook lifecycle remains researcher/Approver controlled.
- Approved Playbook methodology is translated into ordered Test Plan steps and
  acceptance conditions under `coverage.playbook_plan`; it never grants
  execution authority.
- See `docs/architecture/playbook-system.md`,
  `docs/architecture/phase8-implementation-report.md`, and
  `docs/testing/phase8-test-report.md`.

## Phase 7 realization additions

- Thirty-two safe synthetic class fixtures (fifteen at the time of Phase 7), including command injection, SSTI,
  LDAP injection, open redirect, CSRF, debug exposure, and parser/processing.
- Cross-process cancellation through the persisted operation store.
- Two-process scheduler lease verification.
- Local operational health command and `./scripts/zetsu` launcher.
- Phase 7 operations and research-quality records.

Phase 7 remains Mock-Only. See
`docs/architecture/phase7-implementation-report.md` and
`docs/testing/phase7-test-report.md`.

## Phase 6 realization additions

- Mock target execution is now routed through the central adapter contract
  (`AdapterBackedRuntime`), while policy/capability/broker/egress authority
  remains in the Execution Engine.
- Durable scheduler: `scheduler enqueue|status|run-once` with leases,
  heartbeats, stale-lease recovery, and persistent notifications.
- Cooperative cancellation during a running local mock operation.
- Safe synthetic class fixtures for reflected XSS, SQL injection, SSRF, XXE,
  path traversal, deserialization, cache poisoning, and security-header
  misconfiguration.
- Durable scheduler and notifications:
  `python -m research_core scheduler enqueue|status|run-once`,
  `python -m research_core notifications list|ack`.
- Cooperative cancellation during a running local mock operation.
- Report traceability from finding to hypothesis, Test Plan, attempt,
  verification, Evidence, and report.

Phase 6 remains Mock-Only. See
`docs/architecture/phase6-implementation-report.md` and
`docs/testing/phase6-test-report.md`.

## Phase 5 stabilization additions

- Canonical requirement registry:
  `PYTHONPATH=src python3 scripts/architecture_registry.py --check`
  (`docs/architecture/architecture-requirement-registry.json`).
- Durable bounded campaign loop:
  `python -m research_core campaign loop-run <engagement-id> --max-rounds 3`.
- Adapter/Mock-Exit boundary:
  `python -m research_core adapters health` and `adapters boundary`.
- Synthetic mailbox and controlled accounts:
  `python -m research_core mailbox list|aliases|accounts <engagement-id>`.
- Disabled production adapters for target HTTP, DNS, browser, IMAP, account
  provider, model provider, research, MCP, Evidence storage, program onboarding,
  and report submission. None can execute external operations in this phase.

See `docs/architecture/phase5-implementation-report.md` and
`docs/operations/mock-exit-readiness.md`.

## Requirements

- Python 3.12+
- Git

The implementation depends only on `cryptography` (declared in
`pyproject.toml`) beyond the Python standard library.

## Run the tests

```bash
./scripts/test.sh
```

## Run the complete mock pipeline

```bash
PYTHONPATH=src python -m research_core full-demo --data-dir /tmp/zetsu-demo
```

This creates a synthetic Engagement and approved local mock Program, runs Recon
against the deterministic fixture registry, generates Feature Investigations
and hypotheses, executes baseline/alternate mock operations through the Policy
Gateway and capability authority, captures Evidence, verifies a simulated
access-control finding, records Critic review, drafts a report, records
learning, and enters `AWAITING_RESEARCHER`. It makes no external connection.

The selected data directory contains local SQLite state and mock-Evidence files;
do not point it at a Git-tracked location.

## Local controls and inspection

```bash
./scripts/zetsu health --data-dir /tmp/zetsu-local
./scripts/zetsu engagement create \
  --name "Local review" \
  --scope-origin "https://app.example.test" \
  --source-reference "researcher-reviewed program scope" \
  --data-dir /tmp/zetsu-local

PYTHONPATH=src python -m research_core engagement list --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core control status --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core operations list --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core events list <engagement-id> \
  --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core dashboard summary <engagement-id> \
  --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core approvals list <engagement-id> \
  --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core reports list <engagement-id> \
  --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core recovery run <engagement-id> \
  --data-dir /tmp/zetsu-local
```

Activation is an explicit, engagement-bound confirmation and should only be
used after reviewing the actual program scope. In this mock-only phase,
activation still enables only mock runtimes.

## Current limitations

- Scope supports exact origin, wildcard subdomains, explicit exclusions, and
  CIDR with exclusion-first evaluation. Live DNS resolution is implemented and
  tested (`StrictResolver` in `src/research_core/live_resolver.py`, with
  `resolve_and_validate` producing pinned addresses) but is **not wired into any
  product path** — the transport defaults to no resolver and refuses. Redirect
  re-checking, a sender that connects to pinned addresses, and
  transport-differential behaviour remain unimplemented.
- No live HTTP, Browser, Tool, or Script runtime; every runtime is a
  deterministic local mock.
- The tool authority, capability, and Gateway boundaries are application-level,
  not an OS sandbox. Same-UID Python code can bypass them.
- Approvals use a signed local approver identity, not external SSO, and there
  is no production approval executor for live operations.
- Feature Review, Verification, and Critic are deterministic local
  implementations, not independent model Agents. A structured output contract
  exists for future providers but no external provider is enabled.
- Evidence is AES-256-GCM encrypted at rest with an owner-only local key.
  External key custody, rotation policy, and retention operations remain
  partial.
- Learning uses deterministic TF-IDF retrieval; embedding-based retrieval is not
  implemented.
- Report writing is draft-only; the detailed Report Writing Agent design
  (`RWA09`) remains deferred.

See `docs/implementation-status.md`, `docs/architecture/open-design-decisions.md`,
`docs/architecture/phase13-authority-hardening.md`, and
`docs/security/execution-security-boundaries.md` for details.

## Project layout

```text
src/research_core/  Domain, persistence, Recon, Hunting, Hypotheses, execution,
                    Verification, Critic, orchestration, learning, reporting, CLI
tests/              Deterministic local unit/integration/adversarial tests
docs/               Architecture references, security and development records
scripts/            Reproducible local developer commands
```

Architecture sources are copied unchanged to `docs/architecture/`. Their
original parent-directory files are not modified.
