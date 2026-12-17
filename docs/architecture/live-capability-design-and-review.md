# Live Capability Design and Safety Review

**Status:** REVIEWED AND APPROVED FOR IMPLEMENTATION  
**Date:** 2026-12-17  
**Authority:** Repository owner / researcher authorisation to move Zetsu from
mock-only/read-only source gating to a policy-gated live path.  
**Scope:** `live_stack`, `live_transport`, `live_sender`, `live_runtime`,
`live_resolver`, `effect_authorisation`, `policy_enforcement`, `execution`,
`research_store`/`store`, `live_recovery`, and the `zetsu live` commands.

---

## 1. Decision

The live path is enabled in source (`LIVE_TRANSPORT_ENABLED = True`) with
read-only class probes and an explicit, approval-gated state-changing request
path.

The following was reviewed and decided:

1. **Credentials** stay researcher-supplied in owner-only (`0600`) header files
   outside Git, bound to exact hosts, read once per run and never written to
   Evidence, logs, state or exports. Header values are never echoed by errors.
2. **First/any target** requires an ACTIVE Engagement with approved policy, a
   reviewed program policy, an explicit destination allowlist derived from or
   narrowed by scope, and for local integration an explicit `--local-lab`
   argument. Private/loopback destinations remain refused without that argument;
   metadata, link-local, multicast, reserved and IPv4-embedded IPv6 transition
   addresses remain refused even with it.
3. **Human approval** is required for every live state-changing operation
   (`POST`, `PUT`, `PATCH`, `DELETE`, or any operation classified above
   `READ_ONLY`). Approval is bound to the exact operation fingerprint, which now
   includes method, URL, purpose, headers, rollback plan and request-body
   SHA-256/size. The researcher is the sole approval authority.
4. **Rollback** means the operation must state a recovery plan before approval.
   That is a planning requirement, not a claim that a remote target is
   reversible. Uncertain state-changing outcomes become `RECOVERY_REQUIRED` and
   are reconciled by a human, never automatically retried.

---

## 2. Enforced controls

| Risk | Control | Enforcement |
|---|---|---|
| Unintended live egress | Source flag + explicit activation token with no default + optional allowlist | `live_transport.py`; `test_live_transport.py`, `test_live_runtime.py` |
| Out-of-scope / excluded target | Scope validator and reviewed program-policy scope check at both issuer and effect boundary | `live_stack.py`, `policy_enforcement.py`, `program_policy.py` |
| DNS rebinding / SSRF | Strict resolver, pinned addresses, sender dials only pins, no re-resolution | `live_resolver.py`, `live_sender.py`, `live_transport.resolve_and_validate` |
| Redirect abuse | 3xx returned as result; sender never follows redirects; next hop needs a new permit | `live_transport.py`, `live_sender.py` |
| Method misuse | `GET`/`HEAD` require `READ_ONLY`; `POST`/`PUT`/`PATCH`/`DELETE` require `STATE_CHANGING`; all others refused | `live_transport._require_allowed_operation`, `policy.py` |
| Unapproved state change | Effect classification + explicit researcher approval + effect tier bound into permit + approval consumed at effect boundary | `effect_authorisation.py`, `live_transport.py`, `research_store.validate_approval/consume_approval` |
| Body substitution / replay | Request body digest in operation fingerprint; approval single-use; permit single-use per permit and operation | `authority.operation_fingerprint`, `live_transport.py` |
| Request smuggling / framing | Transport and sender own `Content-Length`; caller framing headers refused; bounded body/header/response sizes; strict response framing | `live_transport.py`, `live_sender.py`, `content_decode.py` |
| Policy rate/header breach | Policy enforcer checks scope, required headers and sliding-window rate at issuance; transport advances the durable rate window before dispatch | `policy_enforcement.py`, `live_transport._record_policy_dispatch` |
| Kill switch / cancellation / stale state | Re-read active engagement, approved policy, kill switch and cancellation at effect boundary | `live_transport._validate_store_state` |
| Uncertain effect | State-changing timeout/malformed response poisons the transport and marks the operation `RECOVERY_REQUIRED` | `live_transport._record_uncertainty`, `execution.py`, `live_recovery.py` |
| Credential leakage | Forbidden headers, owner-only session files, redaction of request headers and Evidence scrubbing | `cli.py`, `execution.py`, `live_runtime.py` |
| Fabricated findings | Mock runtimes refused on live assets; live findings require deterministic verifier + Evidence | `execution.py`, `orchestrator.py`, `verification.py` |

---

## 3. Explicit live surface

- **Read-only class sweep (`zetsu live hunt`, `zetsu live recon`)**: 22
  read-only classes using `GET`/`HEAD` probes through the existing policy,
  permit, transport, Evidence and verifier path.
- **Single exact operation (`zetsu live request` and the dashboard `/live`
  page)**: both call the shared `live_request.execute_live_request` service and
  send one request through the full stack. State-changing methods create a
  pending approval on the first call; after approval (`approvals approve` or the
  dashboard decision form), re-running with the approval ID sends once and
  consumes the approval at the transport's effect boundary.
- **Not enabled automatically**: autonomous state-changing class sweeps,
  exploit chains, shell/scanner execution, OOB callback infrastructure,
  external research providers, and active browser DAST. A `GET` on a path that
  itself mutates target state remains a residual risk mitigated by path/query
  filters, scope and rate limits.

---

## 4. Reviewer sign-off checklist

- [x] Activation token still has no default and cannot be configured.
- [x] Allowlist/scope validation occurs before resolution and re-checked at
      effect time.
- [x] State-changing methods cannot be dispatched as `READ_ONLY` by transport
      construction or by the policy engine.
- [x] Every live state-changing operation requires explicit approval even when
      the generic effect classifier would consider the change low risk.
- [x] Approval consumption and permit burning happen at the effect boundary;
      replay and altered body are refused.
- [x] Program policy rate limits are advanced by real dispatches, not merely
      checked.
- [x] State-changing timeouts/parse failures become `RECOVERY_REQUIRED` and
      poison the transport.
- [x] Loopback end-to-end tests cover approval creation, body delivery,
      Content-Length ownership, Evidence capture, replay refusal, policy method
      allowlist, rate limiting, timeout recovery and the CLI flow.
- [x] `AGENTS.md`, README, architecture documentation and the generated registry
      describe the enabled state accurately.
