# Full Implementation Roadmap

This is the delivery plan for the complete local, mock-only Zetsu system. It
does not claim that any component is implemented merely because it is listed
here.

## Architecture sources

- `v0.7_architecture.md`: cumulative architecture through Hunting and the
  Security Hypothesis Engine.
- `v0.8_architecture_addendum.md`: Execution, Verification, Critic,
  Orchestration, Learning, Reporting, Data, Reliability, Agents, UI, and
  lifecycle.
- All existing implementation ADRs in `docs/development/technology-decisions.md`.

## Delivery order

Dependencies flow downward. A lower layer may not depend on a higher layer.

1. **Domain, identity, state, and persistence**
   - Versioned schemas for Program, Engagement, Scope, Asset, Application,
     Feature, Feature Investigation, Hypothesis, Test Plan, Test Attempt,
     Execution Operation, Evidence, Lead, Finding, Verification, Critic Review,
     Report, Report Outcome, Agent Task, Event, Approval, Knowledge Item.
   - Explicit status dimensions and transition guards.
   - Engagement isolation, audit, and migration.
2. **Mock target fixtures**
   - Deterministic local applications and endpoints.
   - No sockets, DNS, HTTP clients, browser processes, or external requests.
3. **Program/scope onboarding and Asset Registry**
   - Explicit source/provenance, inferred-vs-explicit distinctions, resolution
     blockers, asset scope status, and testing eligibility.
4. **Recon Engine and Application Map**
   - Mock discovery, endpoint normalization/classification, feature discovery,
     coverage, and Recon-to-Hunting handoff records.
5. **Hunting and Hypothesis Engine**
   - Persistent Feature Investigations, Feature Models, the four hypothesis
     generation modes, versioning, deduplication, validation, and Test Plans.
6. **Execution Authority**
   - Local capability issuance/consumption, policy-bound operation dispatch,
     mock runtimes, approvals, scheduling, limits, stop controls, and recovery.
7. **Evidence, Verification, Critic**
   - Evidence-linked execution attempts, independent reconstruction-based
     verification and adversarial challenge records.
8. **Main Orchestrator**
   - Dependency-aware local pipeline, task/event coordination, pause/resume,
     conflict retention, and `AWAITING_RESEARCHER`.
9. **Learning and Report Outcome Intelligence**
   - Four memory layers, provenance, versioning, contradiction retention,
     outcome analysis, and improvement proposals.
10. **Report writing and researcher interface**
    - Finding qualification, draft-only reporting, CLI/dashboard API, approval
      center, and command intake.
11. **Reliability and integration validation**
    - Persistence, checkpoint/recovery simulation, idempotency, partial results,
      integration scenarios, adversarial tests, and traceability refresh.

## Definition of complete (mock-only)

A component is complete only when its core state, authority boundary,
persistence where required, integration contract, and tests exist. A passing
test suite alone is not proof that the architecture is complete. No component
may claim live-network properties.

## Open decisions

Items that materially alter a trust boundary, component authority, security
semantics, or previously approved behavior must be recorded and presented for
researcher approval. Local deterministic mock implementations of already
approved responsibilities may proceed.
