# Phase 0 DDR Review and Resolution Register

**Status:** ADDITIVE REVIEW  
**Date:** 2026-12-02  
**Scope:** Phase 0 coverage/Playbook proposal, v0.7 RA17–RA22, v0.8
HE/SHE/GI/OR/DA/RR, and researcher-approved decisions from the Phase 0 work.

The Phase 0 report referred to twelve remaining design-decision items. The
proposal records ten explicit `DDR-01`–`DDR-10` entries. The Phase 0.1 audit
adds two implementation-level decisions surfaced by integration work:
`DDR-11` (coverage-evidence isolation) and `DDR-12` (Playbook guidance vs
execution). All twelve are reviewed below.

| ID | Decision | Status | Resolution / reason |
|---|---|---|---|
| DDR-01 | Playbook authority and promotion | **RESOLVED** | Only a human `APPROVER` may approve or deprecate. RA18, Learning, and methodology research cannot promote Playbooks. Approval never grants execution. Implemented and regression-tested. |
| DDR-02 | Taxonomy granularity and ownership | **RESOLVED FOR RUNTIME; ORGANIZATIONAL OWNER DEFERRED** | Subclass IDs are the implementation/coverage unit. Taxonomy changes use versioned migrations. Multi-label classification is supported and overlapping classes do not force a single parent. The runtime does not assign an organizational team owner; this does not block implementation. |
| DDR-03 | External research activation | **UNRESOLVED — BLOCKED** | Strict Mock-Only and ADR-002 continue to prohibit external providers, scraping, and source fetching. A provider/sanitization/quality model is still required before activation. Not blocking the current batch. |
| DDR-04 | Playbook target-specific overlays | **RESOLVED** | Engagement overlays are separate, immutable records tied to a global Playbook version. They do not mutate global versions or leak across Engagements. |
| DDR-05 | Composite chain conclusion semantics | **UNRESOLVED — DEFERRED** | Component identity, Evidence, and conclusions must be preserved; no automatic parent conclusion. Aggregate conditions for partial/negative/conflicting components remain deferred until composite chains are implemented. Not blocking Phase 0.1. |
| DDR-06 | Specialist extensions | **RESOLVED** | Existing RA17 roles remain authoritative. No permanent new specialist roster entries are introduced. Specialist lenses are task annotations, not new approval or execution roles. |
| DDR-07 | Live state-changing approvals | **RESOLVED FOR LIVE PATH** | Implemented in `effect_authorisation.py`, `live_transport.py` and `zetsu live request`: live POST/PUT/PATCH/DELETE require STATE_CHANGING, a stated recovery plan, reviewed program-policy method allowance, effect-tier-matched permit and explicit researcher approval bound to the exact fingerprint; approval consumed at effect boundary. See live-capability-design-and-review. |
| DDR-08 | Coverage scoring and completion | **RESOLVED FOR EVIDENCE TRANSITIONS; AGGREGATE COMPLETION SCORING DEFERRED** | `MOCK_TESTED` and `INTEGRATION_TESTED` require an Evidence-linked update with independent conclusion verification and integrity-checked Evidence. Manual tested-state promotion is rejected. Cross-class completion percentages remain descriptive only. |
| DDR-09 | Playbook representation | **RESOLVED** | SQLite-backed structured content, canonical serialization, SHA-256 content hashes, schema validation, immutable versions, and append-only review records. Guidance is separated from executable predicates by explicit advisory/authorization flags. Cryptographic signing remains future work; hashes are integrity checks, not truth. |
| DDR-10 | ResearchNeed budget policy | **RESOLVED** | Concrete Orchestrator-identified needs, explicit trigger/gap/expected value, sanitized context, deduplication keys, and a bounded proposal budget. Generic class/endpoint-count triggers remain removed. |
| DDR-11 | Coverage Evidence link scope | **RESOLVED** | Coverage capability state is shared; Evidence links are Engagement-scoped and contain only provenance metadata. Cross-Engagement link exposure is rejected. Evidence content remains behind the Evidence access boundary. |
| DDR-12 | Playbook guidance in Test Plans | **RESOLVED** | Approved Playbook guidance is embedded as structured, advisory, non-executable `playbook_guidance`. It cannot authorize operations or bypass Policy/Execution. |

## Genuinely unresolved decisions

One DDR plus one organizational sub-decision remain unresolved:

1. **DDR-03** — external research provider, sanitization, quality, and approval
   model.
2. **DDR-05** — composite-chain aggregate conclusion conditions.
3. **DDR-02 organizational ownership** — which human role/team owns taxonomy
   change approval in a multi-user deployment.

DDR-07 was resolved and implemented for the live path under the reviewed
safety design; DDR-03 remains disabled by decision, DDR-05 is implemented, and
DDR-02 runtime behavior is implemented with versioned migrations and
researcher-controlled changes.

## Phase 1 note

Phase 1 stateful workflow and file-lifecycle implementation did not reopen any
previously resolved DDR. DDR-07 was later implemented for the live path under
the reviewed safety design; DDR-03 (external research), DDR-05 (composite chain
aggregation) and DDR-02 organizational taxonomy ownership remain as recorded.

## Phase 2 note

Phase 2 authentication, REST, GraphQL, and sensitive-data work did not reopen the
deferred DDRs. External research remains blocked (DDR-03), composite-chain
aggregation is implemented (DDR-05), live state-changing approval is implemented
and enabled behind exact researcher approval (DDR-07), and organizational
taxonomy ownership remains a future multi-user concern (DDR-02 sub-decision).

## Phase 3 note

Adaptive campaign and structured Recon-handoff work did not reopen the deferred
DDRs. Campaign class sweeps remain read-only/approval-gated; composite chain
aggregation is implemented (DDR-05); live state-changing requests are explicit
and approval-gated (DDR-07); external research and organizational taxonomy
ownership remain unchanged.
