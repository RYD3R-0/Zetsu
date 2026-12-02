# ADR-012 — Phase 1 Stateful Mock Workflow and File Lifecycle

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** ADR-010, ADR-011, v0.7 HE/SHE/EE/VE, v0.8 OR/DA/GI/RR

## Decision

1. Add a deterministic, SQLite-backed, Engagement-scoped synthetic state domain
   for Business Logic and File Handling.
2. Business Logic models checkout/cart, order transitions, server-side price
   authority, coupon reuse, inventory reservation/release, stale-version
   detection, idempotent replay, ownership, role, and tenant boundaries.
3. File Handling models an inert descriptor lifecycle:
   `upload → validation → storage → metadata registration → processing →
   retrieval/download`, plus rejection, failure, retry, and unavailable states.
4. Uploaded content is never accepted, written, parsed, decompressed, executed,
   or sent to an external service. Only inert descriptors and hashes are stored.
5. State-changing mock operations use `OperationClass.STATE_CHANGING` and pass
   through the existing Policy Engine, approval, capability, Egress Broker,
   execution, and Evidence path. No automatic approval path is introduced.
6. Read-only stateful views remain read-only and can be inspected without an
   approval when policy permits.
7. Claim scopes may carry class-specific stateful extensions:
   - `stateful`
   - operation class
   - initial/expected states
   - transition and security invariant
   - file stage and validation/processing expectations
   - explicit `subclass_ids`
8. `subclass_ids` are validated against the taxonomy dimension, the claim's
   vulnerability family, and an implemented mock runtime. Unsupported
   subclasses such as `SRF-06` and `BL-02` cannot receive coverage credit.
9. Coverage remains subclass-level and Evidence-backed. Evidence links remain
   Engagement-scoped. A successful stateful test does not promote sibling
   subclasses or imply live readiness.
10. Dashboard, browser control center, and CLI expose workflow state, file
    lifecycle, processing jobs, and provenance without raw file content.

## Consequences

- Business Logic and File Handling are now coherent stateful mock slices rather
  than only request/response examples.
- The control plane authorizes every state-changing operation; the runtime does
  not self-approve.
- Deterministic sequential scenarios demonstrate modeled invariants but do not
  establish real-world concurrency, parser, malware, or live-target coverage.
- No SSRF, XXE, deserialization, injection, or unrelated class is claimed as
  covered merely because a file-processing surface exists.
