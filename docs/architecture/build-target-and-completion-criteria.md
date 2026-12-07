# Build target and completion criteria

## What Zetsu is

Zetsu is a **general-purpose, autonomous bug-bounty system**. It is not built for
any single target. Scope, eligibility, policy, execution, evidence, and
investigation are dimensions of the product, not of a demo.

## How Juice Shop fits

OWASP Juice Shop is the **first target used to smoke-test the finished system**.
It is a test harness, not a design influence: no Zetsu feature, schema, taxonomy
entry, or runtime should exist because Juice Shop needs it. If a capability is
built, it must generalize to an arbitrary in-scope web target.

Any Juice Shop-specific artifact in this repository would be a defect unless it
is confined to an optional target profile used by a smoke test.

## Current boundary

The runtime is mock-only. No HTTP client, browser egress, DNS resolution,
scanner, or target-testing workflow is enabled. The user has authorized bringing
Zetsu up against a real target when it is ready; that authorization does not by
itself satisfy the safety prerequisites below.

## Definition of ready for a real target

Zetsu may be pointed at a live target only when each item is demonstrated, not
asserted. Each names its evidence.

1. **Deny-by-default egress.** Every request — including redirects, browser
   subresources, WebSocket frames, and DNS — is authorized at the effect boundary
   against a current, single-use permit. Default state refuses.
   Status: not built.
2. **Scope enforcement at the effect boundary.** Canonicalization, IDNA, port,
   path, exclusion, and ambiguous-input rejection are decided and enforced at
   request time, not only at planning time. Status: partial; `ODD-01`/`ODD-02`
   open.
3. **Distinct runtime identity and network namespace.** The runtime cannot read
   the evidence keyring, identity key, or database, and has no route except the
   broker. Status: not built.
4. **Resolve-then-pin.** The resolved address is verified in scope before
   connecting and rechecked on every redirect hop. Status: **half built.** The
   resolver and the resolve-and-pin step exist and are tested
   (`live_resolver.StrictResolver`; `resolve_and_validate` returns a validated
   pin set, `live_transport.py:586`), but nothing on the product path supplies a
   resolver, no sender connects to the pins, and redirects are not followed at
   all, so there is no hop to recheck.
5. **State-changing approval model.** Enforced for any operation that mutates
   target state. Status: **built for mock scope, missing for live.** Policy
   returns `REQUIRE_APPROVAL` for state-changing operations and execution
   requires a consumed approval (`policy.py:238-245`, `execution.py:624-664`,
   pinned by `test_state_changing_operation_requires_approved_consumed_approval`).
   What `DDR-07` defers is the live state-changing execution approval model.
6. **Uncertain-effect reconciliation.** A crash between dispatch and result
   leaves a visible `RECOVERY_REQUIRED` record; never blindly retried.
   Status: **built for mock scope, missing for live.** `RecoveryService`
   transitions any operation left in `STARTED` to `RECOVERY_REQUIRED` with
   `replay_permitted: False` (`recovery.py:26-45`), and the behaviour is pinned
   by `tests/test_operations.py` and `tests/test_full_mock_integration.py`. What
   is missing is durable reconciliation for a live sender whose effect may have
   landed.
7. **Balanced verification.** Every class that can report a conclusion can also
   report the opposite conclusion, demonstrated by a control pass. A
   positive-only harness is not verification. Status: in progress.
8. **No phantom work.** No plan, attempt, or coverage entry exists that cannot
   reach a conclusion. Status: plan-precision guard added; gap types corrected.
9. **Knowledge approved before it executes.** Technique knowledge derived from
   authored, unreviewed playbooks may propose candidates but cannot drive
   execution until **approved**. Status: enforced — approval plus integrity is the
   gate (`technique_hypotheses.py:244-253`). Note the deliberate distinction:
   an approved playbook may still be `source_review == "UNREVIEWED"`; source
   review is provenance transparency, not an execution gate. The heading says
   "reviewed", the enforced rule is "approved".
10. **Evidence integrity end to end.** Hash binding, tamper detection, redaction,
    encrypted backup/restore, cross-engagement isolation. Status: implemented and
    tested in mock scope **except redaction**, which is not end to end: it is
    applied at the protected viewer/export boundary
    (`evidence_viewer.py:20-26`) and not at the point where the execution engine
    writes an exchange into Evidence. Content-aware redaction at write time is
    recorded as open (`ODD-05`).

## Ordering

Items 1-6 are live-capability prerequisites. They are built as an explicit,
separately-gated transport with enforcement tests that prove refusal by default,
and only enabled once each is demonstrated against a local sink. Items 7-10 are
correctness properties that can be completed and tested now, in mock scope, and
they come first because a working live transport pointed at an incoherent
conclusion engine produces confident nonsense faster.
