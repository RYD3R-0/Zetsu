# Phase 12 — trust, handoff, and reasoning contracts

This wave closes three concrete gaps identified in the architecture review. It
does not change the Mock-Only boundary and does not enable live execution.

## 1. Shared-tool authority is no longer caller-supplied

**Approved behaviour:** RA21 (shared catalog with central enforcement), EE03
(capability-based execution), GI02 (authorization before execution), GI03
(agents propose, engines enforce).

**Previously:** `ToolCall.granted_permissions` let a caller name its own
permissions. The Phase 11 checkpoint correctly recorded this as “not a trusted
authority boundary.”

**Now:**

- `research_core/tool_authority.py` issues operation-bound grants from a signed
  identity token via `LocalIdentityAuthority`.
- Permissions come from a role profile (`ROLE_TOOL_PERMISSIONS`), not from the
  request.
- A grant binds Engagement, tool name, argument fingerprint, role permissions,
  and an expiry.
- Grants are persisted in the `tool_grants` table and consumed with a single
  atomic SQL update, so exactly one caller wins across processes.
- Replay, argument mutation, tool substitution, foreign Engagement, expiry,
  unknown grant, and insufficient permission all fail closed and are audited.
- `SharedToolCatalog` refuses to execute without a configured authority.
- `ToolCall` no longer has a `granted_permissions` field at all.

**Verification:** `tests/test_ra21_tool_catalog.py` (22 tests) including forged
permission, duplicate consumption, mutation, substitution, foreign Engagement,
expiry, and role-profile denial. CLI `tools grant` / `tools call --grant-id`
exercise the persisted path end to end.

**Limit still not claimed:** this is an application-level boundary. Direct
Python callers with database owner rights remain outside it. It does not make
external tools executable.

## 2. Conclusion verification binds to claim content, not just a version number

**Approved behaviour:** SHE05/SHE07 (separate lifecycle and conclusion, versioned
claims), GI04 (operational state separate from security conclusion).

**The defect found:** the hypothesis `version` increments both on a claim
revision *and* on conclusion. Coverage accepted `current_version` or
`current_version - 1`. That combination could (a) accept a verification for a
revised claim, or (b) reject the legitimate post-conclusion case.

**Now:**

- Conclusion verification records a `claim_fingerprint` (SHA-256 of claim text
  plus structured scope).
- Coverage and the conclusion consumer require the recorded fingerprint to equal
  the current claim fingerprint.
- Legacy records without a fingerprint fall back to a narrow version window, so
  old data is not silently reinterpreted.
- Migration adds the column idempotently.

**Verification:** `tests/test_conclusion_version_binding.py` plus the existing
stateful, Phase 2, and Phase 9 coverage tests.

## 3. AWAITING_RESEARCHER now produces a real researcher handoff

**Approved behaviour:** RA40 (researcher handoff), STF02 (`AWAITING_RESEARCHER`
preserves state and explains itself), OR04, UI01, UI05.

**Previously:** the service entered `AWAITING_RESEARCHER` and published an event,
but no handoff object existed.

**Now:** `research_core/researcher_handoff.py` builds, from persisted records
only:

- completed work by stage;
- attack surface (assets with origin/scope/eligibility, applications, features);
- findings split into confirmed, disproven, unresolved, context-blocked,
  operationally blocked, and deferred;
- qualified findings, open approvals, open Critic objections;
- Leads with Evidence references;
- Evidence metadata references only (no raw bytes);
- blockers;
- researcher decisions required;
- suggested next steps with a stated basis.

It never treats unresolved as disproven and never claims coverage completeness.
It is exposed at `zend handoff researcher <engagement>` (CLI), in the dashboard
summary (`researcher_handoff`), and rendered on the overview page while the
Engagement is `AWAITING_RESEARCHER`.

**Verification:** `tests/test_researcher_handoff.py` (5 tests) and
`tests/test_awaiting_researcher_ui.py` (3 tests), plus a real `full-demo` run
that reached `AWAITING_RESEARCHER` and produced a populated handoff.

## 4. Model-assisted reasoning has an enforceable output contract

**Approved behaviour:** AM02/AM03 (task-based selection, context isolation),
GI01 (evidence before claims), GI03, plus the prompt-injection and
no-authority concerns from the review.

**Now:** `research_core/reasoning_contract.py` validates any reasoning output
before it can influence persisted state:

- must be a JSON object with `claims`, `unknowns`, `limitations`;
- every claim is labelled `OBSERVED`, `VERIFIED`, `INFERRED`, or `HYPOTHESIS`;
- `OBSERVED`/`VERIFIED` claims must cite Evidence;
- cited Evidence must have been supplied to the task — invented provenance is
  rejected;
- undeclared claim fields are rejected;
- forbidden authority fields (`permission`, `policy_outcome`, `grant_id`,
  `approved`, `execute`, `bypass`, …) anywhere in the payload cause rejection;
- prompt-injection patterns in untrusted text are flagged, never obeyed;
- output can never set `authority_granted`.

`LocalStructuredProvider` produces a contract-valid deterministic payload, and
`StructuredReasoningService` runs it through the gateway and records acceptance.
This proves the enforcement path without any external model call.

**Verification:** `tests/test_reasoning_contract.py` (13 tests) including nested
authority fields, invented Evidence, unlabelled “observed” claims, and injection
flagging.

## Boundary statement

No live target, DNS, browser, external provider, mailbox, MCP, cloud, or
submission operation was enabled. All new capabilities are local and
deterministic. Runtime security claims remain as stated in
`docs/security/execution-security-boundaries.md`; the tool authority strengthens
an application-level boundary and does not replace OS isolation.

## Verification

- Full suite: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
  → **518 tests, OK** (5,173 s).
- `full-demo` reaches `AWAITING_RESEARCHER` with a populated researcher handoff.
- New modules: `tool_authority.py`, `researcher_handoff.py`,
  `reasoning_contract.py`, `structured_provider.py`.
- New tests: `test_ra21_tool_catalog.py` (rewritten, 22),
  `test_researcher_handoff.py` (5), `test_awaiting_researcher_ui.py` (3),
  `test_reasoning_contract.py` (13), `test_conclusion_version_binding.py` (3).

## Defect found and corrected during this wave

The first version of the claim-binding change replaced the version guard with a
fingerprint guard in the conclusion consumer. That silently removed a
*state-freshness* check: `reopen()` promotes a `DISPROVEN` hypothesis back to
`UNRESOLVED` and increments the version, so a pre-reopen verification became
acceptable again. `test_hypothesis_conclusion_integrity_scenarios` caught it as
`DISPROVEN != UNRESOLVED`.

The two guards answer different questions and both are required:

- **Content guard** (fingerprint): was *this claim text and scope* what was
  verified?
- **Freshness guard** (version window): has the hypothesis state moved since?

The conclusion consumer and coverage service now apply the same two-guard rule.
The two apparent hypothesis-count failures were a cascade of the same defect:
the raised error aborted `control_execute`, so downstream quality records were
never written. Both pass after the correction.

