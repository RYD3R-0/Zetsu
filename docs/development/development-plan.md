# Development plan

## Safe incremental sequence

1. **Foundation (current):** explicit records, local persistence, scope/policy
   checks, gateway, mock-only execution, evidence integrity, audit, tests.
2. **Design review:** settle scope grammar, policy version changes, evidence
   protection, and gateway threat model before any external runtime.
3. **Application intelligence:** only after safe contracts are reviewed; use
   local fixtures and simulated applications.
4. **Investigation records:** feature/hypothesis/test-plan state with distinct
   operational and security outcomes.
5. **Verification and review:** independent evidence-based contracts; no
   model consensus as a substitute.
6. **Researcher interface and reporting:** local control surface and draft-only
   reporting.

## Current acceptance criteria

- A new engagement persists in `DRAFT`.
- Exact-origin scope is stored with provenance.
- An engagement cannot activate without an engagement-bound confirmation and
  explicit scope.
- Pause, resume, `AWAITING_RESEARCHER`, and completion transitions persist with
  reasons and audit history; invalid transitions are rejected.
- A persistent global kill switch blocks new operations until explicitly
  disabled with confirmation.
- An inactive policy, malformed URL, unresolved destination, and out-of-scope
  destination do not reach the runtime.
- State-changing work is held; destructive methods are denied.
- Only the mock runtime exists.
- Mock exchanges and execution failures are preserved as hash-checked evidence.
- Audit and evidence metadata reject update/delete operations.
- Tests run without contacting external targets.
