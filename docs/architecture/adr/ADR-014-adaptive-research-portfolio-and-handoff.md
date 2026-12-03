# ADR-014 — Adaptive Research Portfolio and Structured Recon-to-Hunting Handoff

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-03  
**Supersedes:** None  
**Related:** ADR-010–013, v0.7 HE/OR/RA/LS/ROI, v0.8 EL/GI/UI

## Decision

1. Add a persisted, structured Recon-to-Hunting handoff containing:
   - assets and eligibility;
   - applications and features;
   - normalized endpoint templates;
   - Leads with Evidence references;
   - synthetic authentication contexts;
   - coverage gaps;
   - unknowns;
   - recommendations and provenance.
2. Add an explainable Research Portfolio Planner that scores Features and
   Hypotheses using:
   - missing investigation/hypothesis state;
   - unresolved hypothesis count and quality;
   - subclass coverage gaps;
   - local learning recommendations;
   - latest attempt outcomes;
   - advisory chain and contradiction opportunities.
3. Persist campaigns and decisions with budget, score, rationale, status, and
   provenance.
4. Campaign execution remains subordinate to the Orchestrator and Policy Engine:
   - safe planning actions may be applied;
   - read-only plans may use the Orchestrator's authorized probe path;
   - state-changing plans are marked `PLAN_REQUIRES_APPROVAL` and are never
     self-approved;
   - chain/contradiction decisions remain advisory.
5. Campaign rounds are Engagement-scoped, bounded, persist only once per round,
   and are idempotent on rerun.
6. Campaign findings use the same verification, Critic, qualification, report
   readiness, and verified-learning path as feature-pipeline findings.
7. Campaign plans never bypass Policy, Request Gateway, capability, broker,
   Evidence, verification, or Engagement isolation.
8. Expose handoff, campaign summaries, and decisions through dashboard, browser
   control center, and CLI.

## Consequences

- The system now has a structured bridge from Recon into prioritised Hunting
  rather than relying only on feature task order.
- Bounded autonomous read-only follow-up is possible without self-approval.
- Campaign decisions are inspectable and reproducible.
- Chain/contradiction intelligence remains advisory and does not silently change
  component conclusions.
- This is not unrestricted autonomy: budgets, local deterministic reasoning,
  policy, and approval gates still bound behavior.
