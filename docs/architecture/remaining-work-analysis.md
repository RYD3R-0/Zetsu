# Remaining work: what is actually left

## Why this note exists

The requirement registry holds 334 `PARTIAL` entries, which sounds like a large
backlog. Measured by `remaining_work`, it is not:

Counts below were measured from the registry in this pass; they drift as entries
are reworded, so re-measure rather than quoting these numbers from memory.

- **0 of 334** carry the same placeholder string, which is now retired: every
  entry carries either specific prose or a statement derived mechanically from
  registry facts (runtime status, cited test count, resolvable evidence paths)
  (`"See the implementation matrix and Phase 5 report ..."`).
- **29** carry specific remaining work. Closed or decided items such as
  `DDR-02`, `DDR-05`, `D11` and `DDR-07` keep their residual notes only where
  open; the remaining **305** carry a derived statement assembled from verifiable
  registry facts instead of the retired shared sentence.
- **4** `PARTIAL` entries cite no test at all; the rest cite at least one.

So the useful backlog is 29 specific items, not 334; this note records what they
are and why they are open, so planning does not mistake label count for work.

## The 29 specific items

**13 adapters (`ADP-01` … `ADP-13`)** — each concerns an external or platform
integration: live engagement/gateway isolation, resolver and egress review,
browser process isolation, IMAP credentials, an external provisioner, provider
secrets, external research privacy, source licensing, external MCP approval,
storage key custody, platform API onboarding, or submission credentials.
`ADP-01` is active after the reviewed live safety design and remains gated by
token/scope/policy/permit/approval; `ADP-03` has an opt-in read-only MCP browser
adapter with active browser DAST still disabled; `ADP-05` remains
`SYNTHETIC_OR_MOCK` with external provisioner integration remaining; the other
adapters are contracts or local-only paths with their external integrations
absent or deliberately disabled. Do not treat the registry-wide `DISABLED`
count as an adapter count.

**12 class-runtime entries (`CLS-*`)** — `CLS-INJ`, `CLS-XSS`, `CLS-SSRF`,
`CLS-XXE`, `CLS-TRAV`, `CLS-DESER`, `CLS-BRW`, `CLS-CACHE`, `CLS-MIS`,
`CLS-CLOUD`, `CLS-AUTH-SESSION`, `CLS-BUSINESS`. The reviewed read-only sweep
covers 27 classes (Batch 1 added MIS-01, MIS-03, MIS-07 and BRW-03: credential-
value signatures, anonymous storage listings, cross-identity cache hits and
framing-protection probes — all GET/HEAD, verifier-decided, precision-matrix
seeded); DOM XSS uses a governed browser probe; AUTH-05 and XXE request bodies
have approval-bound loopback workflows; and BL-01/BL-03/BL-06 have a governed
loopback scenario runner. Remaining limits are explicit: DOM probing needs an
explicitly configured host browser, XXE body testing and AUTH-05/session and
scenario workflows are loopback-only with exact approvals, request-smuggling
(BRW-05) and INJ-10 remain unrepresentable, and cloud provider inventory plus
stored-XSS live execution are absent.

**2 researcher-owned decisions with open work (`DDR-03`, `DDR-07`)** — both are
now decided. `DDR-03`'s governance machinery (sanitisation, source registry,
knowledge lifecycle) is implemented, and external egress is still disabled by
explicit decision, so what remains is the provider, controlled practice, and the
separate safety review. `DDR-07`'s classification, escalation and live
state-changing approval model is implemented and enforced at the permit and
transport effect boundary; it remains `PARTIAL` because the ownership
intelligence and autonomous minimum-harm planning the decision also requires
are not built.

`DDR-02` (taxonomy ownership), `DDR-05` (composite-chain conclusion semantics)
and `DDR-07` (live state-changing approval model) were decided. DDR-02 and DDR-05
are implemented: subclass IDs are now a permanent, APPROVER-gated, append-only
identity with a retired-entry rule and an adaptive proposal engine
(`taxonomy_intelligence.py`), and chains aggregate by weakest link across
`SUPPORTED` / `NEGATED` / `UNTESTED` steps instead of collapsing "tested and
negated" into "never tested". DDR-07's classification, escalation and
live state-changing approval model is implemented and enforced at the mock
egress broker and live permit/transport effect boundary
(`effect_authorisation.py`, `live_transport.py`), but it stays `PARTIAL` because
the ownership-intelligence and autonomous minimum-harm planning the decision
also requires are not built yet.

**2 requirement entries (`D07`, `D12`)** — their specific residual notes cover
making the investigation state machine consume finding qualification and
requiring verified Evidence for `CONFIRMED_VULNERABILITY`; the Critic ownership,
Evidence binding and review panel closed with `D11`.

Totals: 13 + 12 + 2 + 2 = 29.

## Conclusion

Apart from those 29, the remaining `PARTIAL` labels reflect requirements whose
local/mock portion is implemented and tested, with the remaining external or
broader live capability unavailable by design. The honest statement is:

> Mock-only scope is nearly exhausted. The remaining work is the live boundary
> and the researcher decisions that gate it.

That is why the current build effort is concentrated on the live transport and
its safeguards rather than on adding more mock fixtures. Adding mock breadth now
would increase the label count without increasing real capability.

## Implementation ledger — Batch 1 (governed read-only sweep extension)

- **Was incomplete:** MIS-01, MIS-03, MIS-07 (partial/discovery-only) and
  BRW-03 (declared unrepresentable) had registered verifiers or observation
  layers but no governed execution path; acceptance statuses were
  32 ACCEPTED_WITH_RESTRICTIONS / 16 PARTIAL / 3 UNREPRESENTABLE / 2
  DISCOVERY_ONLY.
- **Implemented:** all four are governed GET/HEAD live classes now.
  `verify_sensitive_disclosure` (MIS-01), `verify_storage_exposure` (MIS-03)
  and `verify_clickjacking_framing` (BRW-03) are new verifiers in
  `access_verifiers.py`; MIS-07's verifier gained a cache-hit-evidence
  requirement. Registry entries in `claim_integrity.LIVE_CLASS_SOURCES`,
  `DEFAULT_ENABLED_SUBCLASSES`, hunting rules, orchestrator priority/impacts,
  phase mapping and coverage vectors were extended. Evidence projections store
  bounded facts only (a boolean for secrets/listings/forms, an inert identity
  marker, and the cache-status headers were added to the safe response-header
  allowlist); no secret value, listing content or page markup reaches Evidence.
- **Runtime paths changed:** hunting candidate generation
  (`_live_class_rules`, four new path classes), `live_class_attempt`
  (MIS-07 joined the two-distinct-identity boundary set), orchestrator sweep
  dispatch (generic), the control-plane batch bound
  (`run_ready(limit=max(500, features*12+50))`, the fixed 500 undercounted the
  per-feature stage chains) and the DEEP crawl floor (`_MAX_CRAWL_PAGES` 25→40,
  a fixed 25 silently truncated deep crawls past a landing page's 25th link).
- **Tests exercising production behavior:** `tests/test_live_orchestration.py`
  (end-to-end sweep confirms all four on vulnerable fixtures, refuses on safe
  controls, and refuses a same-session MIS-07 boundary),
  `tests/test_access_verifiers.py` (positive/negative/failure-path units),
  `tests/test_precision_matrix.py` (39 seeds / 38 controls, 0 false positives
  across 27 live classes), plus updated declaration/readiness tests.
- **Results:** full suite `./scripts/test.sh` green after fixes (2591 tests);
  `scripts/verify_engines.py` 13/13; practical benchmark all six scenarios
  PASS; coverage/matrix artifacts regenerated: 36 operational /
  15 partial / 2 unrepresentable / 0 discovery-only.
- **Still incomplete:** the 15 remaining PARTIAL classes (AUTH-02/03/04/06/07,
  AZ-03/05/07, INJ-02, SRF-04/06/07, BRW-01/09, MIS-06) have verifiers whose
  evidence shape requires a state-changing or request-body exchange — they
  await a governed state-changing class-probe path (approval-bound, exact
  fingerprint); BRW-05 and INJ-10 remain unrepresentable pending real
  transport/browser primitives; MIS-06/MIS-01-style configuration probing is
  signature-bounded.
- **Next task:** extend the state-changing probe machinery to the AUTH family
  (AUTH-02 identity-change chain, AUTH-04 MFA-skip, AUTH-07 registration
  duplicate), AZ-07 cross-interface reads, INJ-02 stored XSS, SRF-04/06/07
  (upload/parser/deserialization) and BRW-01/09 (CSRF/origin), each with
  deterministic plans, fixture controls and the same approval discipline.

## Implementation ledger — Batch 3 (AUTH-06, AUTH-03, MIS-06)

- **Was incomplete:** AUTH-06 (read-only-feasible but unregistered), AUTH-03
  and MIS-06 (single-write verifiers with no probe plan).
- **Implemented:** AUTH-06 joined the governed read-only sweep
  (`generated-live-oauth`: authorization endpoint redirects a code to a foreign
  redirect_uri, verifier-decided from the recorded Location, never followed).
  AUTH-03 and MIS-06 joined the approval-bound state-changing path with
  deterministic plans (recovery request for a lab identity; default-credential
  login) and stated recovery plans. AUTH-03's Evidence projection records the
  *disclosure* as a synthetic token-shaped marker so the verifier stays
  decisive without storing the live token value.
- **Runtime paths changed:** `claim_integrity.py` (three registry entries),
  `live_class_attempt.py` (subclass sets, plans, rollback plans),
  `hunting.py` (recovery/login/oauth path gates, per-shape rule selection),
  `orchestrator.py` (priority/impacts, budget 29→32, and the standard
  per-feature attempt no longer consumes STATE_CHANGING live scopes — those
  belong to the approval-bound sweep), `execution.py` (projections),
  `live_recon.py` (DEEP sitemap budget 50→100), coverage matrices.
- **Tests:** `test_the_auth_and_credential_classes_confirm_end_to_end`
  (AUTH-06 confirms read-only; AUTH-03/MIS-06 blocked → fingerprint read from
  the audit trail → approved → confirmed; both safe controls refuse), and the
  precision matrix extended to 44 seeds / 43 controls across 32 live classes
  (28 read-only, 4 approval-bound), 0 false positives, run twice with the
  operator approval loop between passes.
- **Results:** precision matrix 3 tests OK; benchmark all six scenarios PASS;
  `verify_engines.py` 13/13; acceptance matrix now **41 accepted /
  10 partial / 2 unrepresentable / 0 discovery-only**.
- **Still incomplete:** AUTH-02/04/07, AZ-07, INJ-02, SRF-04/06/07, BRW-01/09,
  MIS-06-scope-declared variant; BRW-05/INJ-10 unrepresentable.

## Implementation ledger — Batch 2 (approval-bound state-changing class probes)

- **Was incomplete:** the shared blocker for 13 verifier-backed-but-unexecuted
  classes: the live-class attempt path executed GET/HEAD only and refused any
  request body, so AZ-03 and AZ-05 (whose verifiers need a write exchange)
  could never run end to end.
- **Implemented:** a governed state-changing probe path.
  `claim_integrity` accepts `STATE_CHANGING` scopes (`live_class_claim_scope`
  gained `operation=`); `LiveClassAttemptService` gained a state-changing
  subclass set (`AZ-03`, `AZ-05`), per-class deterministic write plans
  (under-privileged write + same-identity read-back, privileged baseline
  control), stated per-class recovery plans (DDR-07), and a pre-send check
  that an approved store approval exists for the exact operation fingerprint
  (body digest included) before anything is sent. The engine consumes the
  approval at the transport's effect boundary as before. `LiveClassRuntime`
  now admits a state-changing intent only when it carries the stated recovery
  plan and an exact request body — everything else is still refused before the
  transport. Hunting generates the candidates for JSON write-shaped endpoints
  (`_LIVE_WRITE_PATH`) with `STATE_CHANGING` scopes; the orchestrator passes
  researcher-supplied approvals (`live_state_changing_approvals`) through the
  sweep. A missing approval records `BLOCKED_BY_POLICY` (not INCONCLUSIVE) and
  the sweep retries such hypotheses after approval — a blocked attempt never
  sent a request, so this does not replay an executed test.
- **Evidence:** the request body reaches Evidence only as a bounded,
  credential-scrubbed projection for AZ-03/AZ-05 (`_project_exchange` gained
  the intent body for those classes); responses are bounded scrubbed excerpts.
- **Runtime paths changed:** `claim_integrity.py`, `live_class_attempt.py`,
  `live_runtime.py` (class-runtime guard), `execution.py` (projection),
  `hunting.py` (write-path candidates), `orchestrator.py` (approvals
  passthrough, BLOCKED_BY_POLICY mapping, retry semantics, budget 27→29),
  `live_recon.py` (DEEP sitemap budget 50→100 — a 51-URL sitemap was silently
  truncated), coverage matrices.
- **Tests exercising production behavior:**
  `tests.test_live_orchestration.test_the_state_changing_probe_is_approval_bound_end_to_end`
  (refusal without approval → operator reads the fingerprint from the audit
  trail → approves → probe sends through policy gateway/permit/effect boundary
  → verifier confirms; safe control refuses), and the precision matrix now
  runs the real operator loop: first pass blocks AZ-03/AZ-05, approvals are
  created from the audit trail, second pass confirms both seeds — 41 seeds /
  40 controls, 0 false positives across 29 live classes.
- **Results:** precision matrix 3 tests OK; targeted suites OK
  (live_orchestration + live_class_runtime: 73 tests; verifier/coverage/
  readiness suites: 198 tests); `verify_engines.py` 13/13.
- **Still incomplete:** AUTH-02/03/04/06/07, INJ-02, SRF-04/06/07, BRW-01/09,
  MIS-06, AZ-07 still lack probe plans; BRW-05/INJ-10 unrepresentable. The
  next batch extends the state-changing probe machinery to the AUTH family
  (AUTH-02 identity-change chain, AUTH-03 reset-token reuse, AUTH-07
  registration duplicate) and MIS-06 default-credential login, each with
  deterministic plans, fixture controls and the same approval discipline.

## Derived descriptions are not a substitute for engineering decisions

305 entries carry mechanically derived statements assembled from registry facts.
They no longer share one placeholder sentence, but they still distinguish only
runtime status, cited tests and resolvable evidence paths; a derived description
is not a judgement that the remaining live semantics are implemented. Keep the
29 specific items and the per-requirement evidence fields as the engineering
backlog, and re-measure after each capability increment.
