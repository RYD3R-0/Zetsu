# Production transition — readiness assessment (review only)

**Status: ASSESSMENT — NOT A PRODUCTION AUTHORIZATION.**

This document records, for review, what the current code actually satisfies
against the existing execution-authority review
(`execution-authority-design-proposal.md`,
`execution-authority-proposal-review.md`). It does not approve a design, select
open scope semantics, or enable any live capability.

No live target, DNS, browser, external provider, mailbox, MCP, cloud, or
submission path is enabled. `DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`, `RWA09`,
and `RWA09.01` remain researcher-owned.

## 1. Pre-live blockers: current state

| # | Blocker | Before Phase 12/13 | Now | Still open |
|---|---|---|---|---|
| 1 | Direct/injectable runtime access | No guard | Dispatch grants (`dispatch.py`) + broker permit requirement | Same-process Python can still construct a runtime; no OS isolation |
| 2 | Policy-to-dispatch TOCTOU | `ALLOW` then unbound dispatch | Execution authority binds policy version, snapshot, stop generation, and consumes once | Not a kernel boundary; broker enforces at effect time only for enabled runtimes |
| 3 | Caller-asserted read-only | GET/HEAD only | GraphQL read-only derived from parsed document | Non-GraphQL route semantics still unproven |
| 4 | OS-enforced egress | None | Seccomp `socket` denial on x86_64; scrubbed env; no reparenting | No distinct UID, no network namespace, AArch64 profile absent |

The tool authority (Phase 13) adds a fifth, narrower guarantee: a *shared tool*
call is no longer authorized by a caller-supplied permission set. That is a
different path from target HTTP and does not make target execution safe.

## 2. What the tool authority now guarantees

Verified by `tests/test_tool_authority_boundary.py`:

- Permissions derive from a verified identity and a central role profile.
- A grant binds engagement, tool, argument fingerprint, policy version, policy
  snapshot, and expiry.
- Consumption rechecks **live** state: kill switch, policy version, policy
  snapshot, and current role permissions.
- Consumption requires the issuing principal's valid identity; a leaked grant id
  is not a bearer token.
- Grants persist and are consumed with a single atomic SQL update, so exactly one
  caller wins across processes.
- `revoke_all` invalidates **persisted** grants, not only in-memory state.
- Non-JSON argument types and non-finite floats are rejected instead of being
  coerced into a fingerprint.

### Explicitly not guaranteed

- Not an OS boundary. A same-UID process with database access can still alter
  state, and a Python caller can bypass the catalog entirely.
- Grant revocation is cooperative: it relies on the consumer calling through the
  authority. Nothing prevents a direct handler call in-process.
- Role profiles are process-level configuration, not an external IdP.

## 3. What must be true before any live runtime

These are unchanged from the existing review and remain mandatory.

1. **Distinct unprivileged runtime identity.** A separate UID or user namespace
   so the runtime cannot read the evidence keyring, the identity key, or the
   database.
2. **Deny-by-default network namespace.** The runtime process has no route except
   the broker socket. Seccomp `socket` denial alone is not equivalent.
3. **Broker as the only egress.** Every request, including redirects, browser
   subresources, WebSocket frames, and DNS, is authorized at the effect boundary
   against a current one-use permit.
4. **DNS and connection binding.** Resolve, then verify the resolved address
   still belongs to an in-scope host before connecting; recheck on every
   redirect hop.
5. **Scope semantics.** Canonicalization, IDNA, ports, paths, exclusions, shared
   infrastructure, and ambiguous-input rejection. `ODD-01`/`ODD-02` remain open.
6. **Approval binding.** Live state-changing operations need the approval model
   that `DDR-07` defers; that model does not exist.
7. **Uncertain-effect reconciliation.** A crash between dispatch and result must
   leave a visible `RECOVERY_REQUIRED` record and never be retried blindly.
8. **Adversarial lab evidence.** Bypass tests against a controlled local sink,
   not a real target.

## 4. Recommended sequence

1. Finish local correctness work (this phase).
2. Land the isolation prototype in a lab: distinct UID, network namespace,
   broker-only egress, seccomp retained as defense in depth.
3. Prove the four blockers close with adversarial tests against a local sink.
4. Bring the result back for explicit researcher approval before any real
   program.

## 5. Decision requested

Not approval to go live. The decision requested is whether the isolation
prototype described in item 2 may be built **in a lab**, with no external
network access and a local sink only.
