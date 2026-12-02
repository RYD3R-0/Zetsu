# ADR-011 — Guided Test Plans and Evidence-Driven Coverage

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** ADR-010, v0.7 RA17–RA22, v0.8 HE/SHE/GI/OR/DA, Phase 0 coverage proposal

## Decision

1. Approved Playbook versions may supply structured methodology guidance to
   Test Plan generation. Guidance is embedded in the Test Plan as
   `playbook_guidance` with:
   - the exact Playbook ID and version;
   - the trusted content hash;
   - `advisory_only: true`;
   - `execution_authorized: false`;
   - structured methodology, expected observations, evidence requirements,
     positive/negative/invalid conditions, false-positive checks, stop
     conditions, safety, and required capabilities.
2. Playbook guidance is not an executable predicate. It does not create
   operations, bypass Policy or the Execution Engine, or authorize live or
   state-changing activity.
3. Test Plan construction rejects guidance that claims execution authority,
   omits a trusted content hash, or is not explicitly advisory.
4. Playbook selection matches the supplied taxonomy dimensions separately:
   when vulnerability-class IDs are supplied, the class must match; when attack
   surface IDs are supplied, the surface must match. An OR-match cannot select
   a Playbook for a different class.
5. Coverage states `MOCK_TESTED` and `INTEGRATION_TESTED` can only be reached
   through an Evidence-linked update.
6. An Evidence-linked coverage update requires:
   - a concluded hypothesis;
   - the latest independent deterministic conclusion verification;
   - a verification outcome matching the conclusion;
   - the current attempt set and structured claim scope;
   - trusted verification provider/guarantee provenance;
   - at least one existing, Engagement-owned Evidence artifact that passes
     integrity verification.
7. Coverage Evidence links are Engagement-scoped records containing the
   subclass, capability, result, Evidence hash, verification ID, hypothesis ID,
   test reference, and actor. They do not copy Evidence content into the global
   registry and are not exposed across Engagements.
8. Global coverage capability state may be updated by verified outcomes, but
   the global registry must not expose another Engagement's Evidence links.
9. ResearchNeed conflict detection requires overlapping structured claim
   scopes: same vulnerability class, shared endpoint/method, compatible
   resources, and compatible class-specific dimensions. Different hypotheses on
   the same Feature are not sufficient.
10. Rejected or superseded ResearchProposals do not complete a ResearchNeed;
    proposal creation consumes the ResearchNeed budget.
11. Global Playbooks reject Engagement-specific identifier and credential
    fields; Engagement observations remain in overlays.

## Consequences

- Approved Playbooks become usable methodology knowledge without becoming an
  execution authority.
- Coverage promotion is evidence-backed and auditable.
- Coverage links are isolated per Engagement even though capability state is
  shared.
- Research escalation is driven by concrete overlapping-scope conflicts rather
  than broad Feature-level disagreement.
- No live target, external research, production execution, or state-changing
  test capability is introduced.
