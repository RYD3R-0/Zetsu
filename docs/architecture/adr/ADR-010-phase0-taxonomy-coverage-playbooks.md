# ADR-010 — Phase 0 Taxonomy, Coverage, and Playbook Infrastructure

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** v0.7 RA17–RA22, HE/SHE, v0.8 GI/OR/DA/RR, coverage proposal

## Decision

Implement Phase 0 as shared, versioned, local infrastructure:

1. A four-dimensional taxonomy:
   - `VULNERABILITY_CLASS`
   - `ATTACK_SURFACE`
   - `ROOT_CAUSE`
   - `IMPACT`
2. API is an **attack surface/security domain**, not a vulnerability family.
3. File Handling is represented as attack surfaces (`SURF-FILE-UPLOAD`,
   `SURF-FILE-RETRIEVAL`, `SURF-FILE-PROCESSING`) while actual vulnerabilities
   use their security classes (path traversal, upload, XXE, SSRF, parser,
   deserialization, etc.).
4. Subclass-level coverage vectors are authoritative; family summaries are
   descriptive and do not inherit child capabilities.
5. Playbooks are immutable, versioned, content-hashed structured artifacts with
   append-only review/approval records.
6. Playbook lifecycle: `DRAFT → PROPOSED → REVIEWED → APPROVED → DEPRECATED →
   SUPERSEDED`.
7. Only a human `APPROVER` can approve/deprecate a Playbook. RA18, Learning, and
   methodology research cannot promote Playbooks.
8. Playbook selection is advisory; it has no execution or Evidence authority.
9. Engagement overlays are separate, Engagement-scoped records; they never
   mutate global Playbook versions.
10. ResearchNeed/ResearchProposal are structured advisory records. A concrete
    Orchestrator-identified need is required before RA18 invocation.
11. External research remains disabled; source references are
    `REFERENCE_RECORDED` only unless explicitly reviewed later.
12. Initial Playbooks are seeded as `DRAFT` and cannot enter trusted selection.

## Consequences

- Taxonomy and Playbook existence never imply operational vulnerability support.
- Existing coverage/Report/API behavior remains backward compatible.
- Initial candidates require explicit human review.
- Live state-changing testing and external research remain deferred.
