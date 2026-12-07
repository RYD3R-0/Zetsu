# Phase 14 — scope separation, write-time binding, structured stops

This phase continues the long-session plan. It closes correctness and honesty
gaps found in the Phase 13 review rather than adding features. The Mock-Only
boundary is unchanged; no live capability was enabled.

Verification: `set -o pipefail; ./scripts/test.sh` → **556 tests, exit 0**
(4,378 s). Exit status is the test process's, not a pipeline tail.

## 1. Authority scope separation (EE03, RA16, GI02)

Phase 13 had one grant type. That conflated two different questions: *may this
principal read learned state?* and *may this operation have an external effect?*
Conflating them forced a bad choice — either block inspection whenever paused, or
let a pause fail to block effectful work.

`AuthorityScope` now separates them:

- `LOCAL_INSPECTION` — reads persisted records, changes nothing. Allowed while an
  Engagement is `PAUSED` so a researcher can still review what was learned.
  Refused once `COMPLETED`.
- `EXECUTION` — reserved for network access or state-changing/external-effect
  risk. Requires the Engagement to be `ACTIVE` with an approved policy, at both
  **issue** and **consumption**.

Scope is derived from the tool contract at construction time, never supplied by
the caller. The CLI has no scope flag, and a test asserts a read-only tool is
issued `LOCAL_INSPECTION` through the catalog regardless.

## 2. Nested argument canonicalization

Phase 13 validated only top-level argument types. A permitted `dict` could smuggle
a `set`, `bytes`, or non-finite float one level down, where `str()` coercion would
erase the difference between two payloads.

`_validate_arguments` now recurses through every level, rejecting:

- non-string keys at any depth;
- unsupported types at any depth;
- `NaN`, `Infinity`, `-Infinity`.

`argument_fingerprint` accepts nested JSON and is order-independent, verified by
test. This closes a fingerprint-collision path, not a cosmetic one.

## 3. Token-file handling (RA11, RA43)

The Phase 13 `identity issue` command printed the token by default and used a
truncating open. Both are credential-handling defects.

Now:

- Defaults to writing `<data-dir>/identity.token` at mode `0600`; the token is
  **not** printed unless `--print-token` is explicit.
- Refuses to follow a symlink.
- Refuses to clobber an existing file without `--force`.
- `fsync`s and re-applies `0600` after write.

Tests cover the default no-print path, mode bits, clobber refusal, forced replace,
and symlink refusal with the target left intact.

## 4. Evaluation-to-write race (SHE05, GI01)

`ConclusionVerificationService.verify()` reads the hypothesis and attempts, then
writes a verification later. If the claim or attempt set changed in between, the
record would claim to have reviewed state it never saw. A version check alone does
not close this: a revision and a conclusion both increment the version.

`record_conclusion_verification` now accepts `expected_claim_fingerprint` and
`expected_attempt_ids` and performs a compare-and-set inside the write
transaction. The verifier passes what it actually evaluated. A mismatch raises
rather than recording a misleading result.

## 5. Structured stop basis (STF02, RA40, OR04)

Phase 13 inferred exhaustion by searching the free-text reason for phrases like
"orchestration pass completed". That is not evidence, and a researcher could
reproduce the phrase by accident.

`await_researcher(reason=..., stop_basis=...)` now records a structured basis in
an `AWAITING_RESEARCHER_BASIS` event:

`SCHEDULER_EXHAUSTION`, `BOUNDED_COMPLETION`, `RESEARCHER_REQUEST`,
`POLICY_BLOCK`, `APPROVAL_REQUIRED`, `RESOURCE_EXHAUSTED`, `EXECUTION_FAILURE`,
`EXPLICIT_TRANSITION`.

Callers pass their real basis: the orchestrator reports `SCHEDULER_EXHAUSTION`;
the dashboard and CLI report `RESEARCHER_REQUEST`. The handoff reads the recorded
basis; only `SCHEDULER_EXHAUSTION` produces the "no further justified work"
claim. `BOUNDED_COMPLETION` explicitly says completion is not exhaustion.

## 6. Held-out multi-round scenarios (Phase 2 exit gate)

`tests/test_multi_round_scenarios.py` (6 scenarios) is deliberately separate from
the scripted `full-demo`:

- **Cross-tenant authorization** — a qualified finding must carry a verification
  record; the label alone is not evidence.
- **Blocked attempt** — a `BLOCKED_BY_POLICY` attempt leaves the hypothesis
  `UNRESOLVED`, never `VERIFIED_NEGATIVE`.
- **Lead retention** — Leads are reported with lifecycle status, not assumed to be
  verified vulnerabilities.
- **Reassessment** — after reopen, a stale verification cannot re-apply the old
  conclusion.
- **Truthful stop** — scheduler exhaustion is attributed as such; a researcher
  pause is not, and state remains inspectable.

## Boundary statement

No live target, DNS, browser, external provider, mailbox, MCP, cloud, or
submission operation was enabled. The tool authority remains an application-level
boundary: same-UID code with database access can still bypass it, and it is not
a substitute for the OS isolation described in
`production-transition-readiness-v2.md`.

## Still open

- Structured event contracts with causation and schema versions (work package G).
- Genuine model-assisted reasoning; the contract is enforced, the reasoning is
  still deterministic (work package E, partial).
- Lab isolation prototype — requires the separate approval recorded in
  `production-transition-readiness-v2.md`.
