# Phase 13 — authority hardening, truthful handoff, grounded reasoning

This phase hardens the Phase 12 foundations. It is an adversarial-review pass,
not a feature expansion. The Mock-Only boundary is unchanged and no live
capability was enabled.

Verification: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
→ **539 tests, OK** at the end of this phase. The later Phase 14 run reached
**556 tests, exit 0**; see `phase14-scope-binding-structured-stops.md`.

## 1. Tool authority defects found and fixed

Five real defects existed in the Phase 12 implementation. Each is now covered by
a regression test in `tests/test_tool_authority_boundary.py` (9 tests).

### 1.1 Policy was bound but never rechecked

`ToolGrant` recorded `policy_version`, but consumption never compared it to the
engagement. A grant issued before a policy change or kill-switch activation
remained usable.

**Fix:** `_recheck_live_state()` now runs at consumption and fails closed on:
global kill switch, missing engagement, changed `policy_version`, changed active
policy snapshot, missing role profile, or revoked role permission. The grant now
also records `policy_snapshot_id`, so a policy *edit* that keeps the version
number but replaces the snapshot is still caught.

### 1.2 A grant id was effectively a bearer token

`tools grant` printed the grant id; any process could then consume it. The
issuing principal was recorded but never verified at consumption.

**Fix:** consumption requires the issuing principal's signed identity. A leaked
or guessed grant id is denied with `consuming_principal_mismatch`. Role,
engagement, and identity binding are all checked.

### 1.3 Revocation did not revoke

`revoke_all()` cleared only the in-memory dict. Persisted grants stayed usable in
any other process — precisely the scenario revocation exists for.

**Fix:** `revoke_all(engagement_id=..., reason=...)` now also calls
`store.revoke_tool_grants()`, which consumes outstanding rows atomically. The
test asserts a **fresh authority instance** cannot use a revoked grant.

### 1.4 Argument fingerprints could collide

The fingerprint used `json.dumps(..., default=str)`. Sets, bytes, and arbitrary
objects were silently stringified, and `NaN`/`Infinity` serialized as bare
tokens. Two different payloads could produce the same fingerprint, letting a
caller consume a grant for data it never had authorized.

**Fix:** only JSON-native values are accepted; `allow_nan=False`; non-string keys
rejected. Violations raise `ToolAuthorityDenied` rather than being coerced.

### 1.5 No CLI way to obtain an identity

After requiring a token, the CLI had no command to issue one, making
`tools grant` / `tools call` unusable in practice.

**Fix:** `identity issue` writes an owner-only (0600) token file. Covered by
tests for issuance, permission bits, unknown-engagement rejection, and a full
grant → call → replay-refused cycle.

## 2. Claim binding verified through the public paths

`tests/test_claim_evidence_binding.py` (4 tests) exercises
`evaluate_conclusion`, `reopen`, and the verifier rather than a hash helper:

- an unresolved hypothesis with no attempts stays `UNRESOLVED`;
- reopening a `DISPROVEN` hypothesis forces `UNRESOLVED` — a stale verification
  cannot re-apply the old conclusion;
- a materially revised claim cannot inherit the previous verification;
- a `BLOCKED_BY_POLICY` attempt never yields `VERIFIED_NEGATIVE`.

Note on the binding rule itself: **two** guards are required and both are in
place — the claim-content fingerprint and a one-step version window. The
fingerprint answers "was this claim verified?", the version window answers "has
the state moved since?". The Phase 12 conclusion-bump change removed the second
guard and was caught by the full suite; this phase restores and tests both.

## 3. Researcher handoff no longer over-claims

Two honesty defects were fixed in `researcher_handoff.py`.

### 3.1 Manual pause was described as exhaustion

`AWAITING_RESEARCHER` can be entered manually. The handoff previously asserted
"No further justified autonomous work remains" for every entry.

**Fix:** the stop reason is derived from the recorded lifecycle transition. A
scheduler completion is attributed as `SCHEDULER_EXHAUSTION`; a manual or
researcher-directed transition is reported as an explicit transition that is
**not** a proven exhaustion. `stop_evidence` exposes the basis and reason.

### 3.2 Qualification labels were trusted without verification

`_qualified()` matched label strings such as `QUALIFIED`, which the system never
actually writes (`REPORTABLE` is the real value), and it never checked whether a
verification record existed.

**Fix:** qualification now requires the `REPORTABLE` label **and** a stored
`VERIFIED` verification with the approved deterministic provenance. A label-only
finding is not counted; `tests/test_researcher_handoff.py` asserts this.

## 4. Reasoning output grounding is verified, not asserted

`StructuredReasoningService.reason()` now validates every supplied evidence id
against the store before emitting a task:

- nonexistent evidence → `ReasoningContractViolation`;
- evidence owned by another engagement → `ReasoningContractViolation`.

Previously, "supplied" was accepted as "valid", so a caller could widen the
grounding set with an arbitrary string. The acceptance event now records
`grounded_evidence_ids` and `reasoning_performed: false`, so a local
deterministic run is never mistaken for model reasoning.

## 5. Production transition

`docs/architecture/production-transition-readiness-v2.md` records what the
current code satisfies against the pre-existing execution-authority review. It
is an assessment, not an authorization, and it asks only whether a **lab**
isolation prototype may be built.

## 6. Boundary statement

No live target, DNS, browser, external provider, mailbox, MCP, cloud, or
submission operation was enabled. The tool authority is an application-level
boundary: it does not replace OS isolation, distinct UIDs, or a network
namespace, and it does not stop a same-UID Python caller from bypassing the
catalog. Those limits are stated in the readiness assessment, not hidden.
