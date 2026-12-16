# Session 2026-12-12 — review hardening and the first real-target findings

Code commit: `93c3359`. Engagement: `b40a3b6c-06f6-47e4-83c9-34ba3895f20e`
(Linktree). Findings: `~/Desktop/Zetsu-Engagement/findings/`.

## Clean start

The old test engagements and scratch state were deleted at the researcher's
direction: `Zetsu-Auth`, `Zetsu-Auth2`, `Zetsu-Linktree`, `Zetsu-Recon`,
`Zetsu-Recon2`, and the `/tmp/opencode` logs. The pre-fix contaminated evidence
went with them. A fresh engagement was onboarded from the program page and
activated.

Authenticated reconnaissance recorded 13 assets, 4 applications, and 47 features.
The session was bound to `linktr.ee` only; the store kept the label and header
name, never a credential value. The supplied cookie is outside Git and was
owner-only.

## What the target run found

The read-only live pipeline plus the bounded class sweep produced **36
findings**, every one `MIS-04` (a document response missing browser-security
headers). Each is `SUPPORTED` at the attempt, `VERIFIED` by the deterministic
verifier, and `CONFIRMED` at the finding. No debug exposure, backup exposure,
CORS, open redirect, authentication bypass, or IDOR finding was confirmed on the
target in this run.

The findings report labels all 36 as **informational header hardening** and does
not present them as submittable vulnerabilities. Evidence is
`RUNTIME_EXCHANGE`; bodies are projected or hashed, and no session value appears
in the report. The same URL can appear under more than one feature title when
discovery reached it through both a sitemap and a link crawl.

## Fixes landed

- **MIS-05 false positive / false negative:** `body_is_html` now comes only from
  the safe `content-type` projection, parses the media type before `;`, and
  accepts only `text/html` / `application/xhtml+xml`. A `text/plain;
  name="backup.html"` response is no longer skipped, and a real non-HTML dump
  beginning with `<html` is still evaluated. The test drives the projection
  through the MIS-05 verifier.
- **Live hunt safety:** `--resume` is explicit; non-ACTIVE engagements are
  refused without it and the sweep cannot run without it. `--allow-host` only
  narrows the scope-derived allowlist and refuses any out-of-scope or malformed
  entry. `--session-host` must be covered. Negative limits are refused before
  any network. A failed sweep exits 1.
- **Credential-safe errors and hand-back:** live paths emit only the exception
  type; a last-resort wrapper catches an escaped failure and returns an ACTIVE
  engagement to `AWAITING_RESEARCHER`. A returned transition failure is also
  handed back. The post-pipeline skips a redundant await when the engagement is
  already awaiting.
- **Authenticated browser surfaces:** `--browser-url` seeds the real browser
  with an absolute, allowlisted, credential-free page. Seeds are matched by
  scheme/host/port; cookies are attached only when the seed host is in
  `--session-host`. A non-matching seed spends no page budget.
- **Session reaches class probes:** the orchestrator passes
  `live_request_headers` to `LiveClassAttemptService.execute`, so class probes,
  not only recon, carry the researcher's session. Scope, endpoint, and
  application still come from stored records.
- **Verification wording:** a live class is verified against the registered
  class verifier's live baseline and alternate exchanges. The stored rationale
  for the 36 pre-fix findings still says "mock Evidence"; the report substitutes
  the live wording and records that the stored text predates the fix.

## P4 read-only increment — commit `af30645`

- Added **BRW-06** host-header injection (`X-Forwarded-Host:
  zetsu-host-probe.invalid`) and **INJ-09** HTML injection (`q=<b>zetsu-inj-probe</b>`),
  both read-only and inert.
- Added **SRF-03** path traversal. The alternate probe sends
  `file=../../../../etc/passwd`; Evidence stores only the matched file signature
  (`[traversal signature: ...]`), never the file. Extraction requires a 2xx,
  non-HTML response, so a benign HTML page containing a generic marker cannot
  become a false finding; a private key projects only its `BEGIN ... PRIVATE KEY`
  header. The secure `/file/safe` variant returns 404 and produces no finding.
  The probe now sends the same traversal through six common file-parameter names.
- Added **INJ-07** server-side template injection (`q={{7*7}}`). The verifier
  requires `49` without the expression being echoed; a baseline that already
  contains `49` makes the alternate non-attributable. The `/ssti` lab endpoint
  evaluates to 49; `/ssti/safe` escapes the echo and produces no INJ-07/INJ-09
  finding.
- Added **INJ-05** NoSQL injection. Three probes: baseline `q=test`, true
  `q[$ne]=1`, false `q[$eq]=1`; true and false share the operand and context.
  Evidence stores only a numeric `body_length`; the verifier requires true >
  false and treats a missing/non-2xx response as INCONCLUSIVE. `/nosql`
  differentiates; `/nosql/safe` does not.
- Added **BRW-08** cache deception. The live request record carries a non-secret
  `authenticated` boolean for a known session/auth header; Cookie,
  Authorization, and X-Api-Key values are dropped from the projection. The
  response keeps the scrubbed `Cache-Control` and only a size/SHA-256 body
  marker. The verifier parses directives: public/positive s-maxage is
  shared-cacheable; private/no-store/no-cache/s-maxage=0 is not. `/account`
  returns private content with `Cache-Control: public` under the session;
  `/account/safe` is private/no-store.
- The sweep now interleaves candidates by class, so every class is offered
  before any class repeats; defaults are 12 per feature and 100 hypotheses.
  This closes the class starvation caused by a global priority order.
- Added **BRW-07** cache poisoning. The probe appends an inert marker and a
  cache-buster to the endpoint query; the verifier requires the marker in a
  response a shared cache may serve without revalidation. `Cache-Control` is
  parsed rather than substring-matched: private/no-store/no-cache, zero
  freshness, and a bare `public` are not findings. Evidence stores only
  `[reflected marker: ...]`. Writing an unkeyed value into a shared cache is an
  external effect, so the class is generated only for a loopback origin and the
  attempt service refuses a non-loopback scope before sending a probe. The guard
  validates the final URL (root-relative path, HTTP(S) scheme, loopback host)
  and runs before `_probes_for`; an interlock test patches the execution engine
  and asserts it was never called. The verifier also refuses `Vary: *`,
  cookie/authorization-keyed responses, and Authorization-bearing requests; the
  sender folds repeated `Cache-Control`/`Vary` fields before verification.
  `/cache` reflects with `Cache-Control: public, max-age=60`; `/cache/safe` is
  private/no-store. The cache-buster is the attempt id, not a constant.
- The live sweep accepts an optional feature filter (`--feature-id`) so a
  researcher can sweep one feature's remaining classes without spending the
  global budget on unrelated features. The BRW-08 end-to-end test uses it.
- Started **P3** with two-identity session custody. `live hunt` accepts a second
  owner-only session file (`--session-file-b`) with its own host bindings and
  label; the class service selects credentials per probe identity. Boundary
  identities must each use exactly one recognized credential mechanism, must not
  share canonical token values (cookie values, Bearer/Basic tokens, lowercased),
  and must both be host-bound. The loopback exception and the B-host fallback do
  not apply to boundary classes.
- Added **AZ-01** object authorization as the thirteenth live class. The probe is
  baseline A, alternate B, and an anonymous control. The verifier requires
  distinct authenticated identities, 2xx responses from both on the same path, a
  shared numeric/UUID object id, and a 401/403 control; a public object is not an
  IDOR and a 5xx control is inconclusive. The AZ-01 response projection stores
  only the object ids; the request record keeps the non-secret account label and
  authentication booleans. The lab's `/orders/5512` returns the object to both
  identities but 401 anonymously; `/orders/5512/safe` refuses B.
- Added **AUTH-01** authentication bypass as the fourteenth live class. It is
  generated only for a nested auth-shaped path with an auth-shaped parent;
  public suffixes are excluded. The probes are baseline A, an anonymous
  candidate, and an anonymous parent control. The verifier requires the parent
  to be refused 401/403, the baseline to return the object, and the anonymous
  candidate to return the same numeric/UUID id. A baseline session is required
  before dispatch; B is ignored so its host binding cannot block the class. The
  lab's `/private` is the protected reference, `/private/broken` the broken
  child, and `/private/open` the excluded decoy.
- The parent control proves an authentication boundary exists, not that the
  child is protected: a public child of a protected parent without a public
  suffix can still look like AUTH-01. The suffix list is heuristic in both
  directions (a protected `/private/status` is excluded, a public
  `/private/preview` is not).
- The two-identity target run produced 54 `MIS-04` findings and no `AZ-01` or
  `AUTH-01` candidates: the crawl reached no JSON object endpoint and no nested
  auth-shaped endpoint. The sessions are owner-only outside Git; a plaintext
  scan found no token in Evidence.
- Started **P6** with an opt-in live report path. `live hunt --draft-reports`
  drafts a report for a verified live finding only after the critic returns
  NO_OBJECTION and all four review-panel roles pass. The report is created while
  the finding is CONFIRMED and promoted to REPORTABLE only after it is READY; a
  failed draft leaves the finding CONFIRMED, and a failed promotion leaves the
  report DRAFT. The live renderer uses a sanitized scheme://host[:port] target
  label, live wording, class-specific impact statements, and never writes a
  session value. Qualification is no longer part of the panel snapshot, so
  promotion does not stale the panel that just passed. `BROWSER_SECURITY` joins
  the criteria with a coverage test.
- SPA bundle discovery now follows every crawled and sitemap-discovered shell,
  resolves relative scripts against the declaring page, and deduplicates paths
  per run. Budgets are global: Standard 6 bundle scripts / 25 declared paths /
  10 probes, Deep 10/40/20. A multi-page test with a patched budget of 2 proves
  the cap is global; the default values share the same enforcement path. On the
  live target run the in-scope chunks declared no literal `/api` path; the
  admin app's assets were outside the registered scope, so the target API was
  not observed and no route was invented.
- The two session labels are researcher assertions. A read-only probe cannot
  prove that two different cookies are different server-side accounts; the
  system proves the credentials differ, the object is protected from anonymous
  access, and the second session can read it. The baseline identity's successful
  read is the ownership assumption, so a protected object legitimately shared by
  both identities can look like IDOR without an owner/ACL oracle.
- The scope marker is canonical: construction auto-sets the registered marker and
  rejects a caller-supplied mismatch; `live_class_identity` rejects a stored scope
  whose marker is not the registered one. A widened marker cannot make a benign
  baseline verify.
- INJ-09/BRW-06 Evidence keeps a bounded, credential-scrubbed body excerpt centred
  on the injected marker, so a reflection beyond the first 4 KB is still proven.
  Safe response headers are scrubbed too, so a token in `Location` never reaches
  Evidence.
- The bounded sweep now **verifies and promotes** the findings it creates. Before
  this, a finding the class verifier had confirmed still read as `CANDIDATE`.
- The sweep's per-feature bound now counts only live-class attempts. A generic
  pipeline attempt no longer consumes a live-class slot, so a second class on the
  same feature can run.
- The lab gained `/host-header` (302 `Location` reflection) and `/reflect`
  (unescaped HTML reflection); the end-to-end test asserts both findings are
  `CONFIRMED`/`VERIFIED` with the marker visible in projected Evidence.
- Validation: 61 unit/verifier/P4 tests and the 21-test live-orchestration suite.
  The full suite on `af30645` is recorded below.

## Review record

- `R-18d00e9` found four blocking issues: raw-body HTML detection, silent
  resume, raw exception text, and a widening `--allow-host`. All four were
  fixed and re-tested.
- `R-all-3` reviewed the full 1,042-line diff and returned **APPROVE with
  notes**. The material notes were applied: media-type parsing, guarded second
  resume, hand-back on returned failure, port/query seed validation,
  auth-host normalization, fixed error text, and JSON-safe sweep fallback.
- `R-delta-2` returned **APPROVE** on the fixes.
- `R-delta-3` is the final tiny re-check of the live rationale, engine port, and
  fallback-type changes.

## Validation observed

- P4: 61 unit/verifier/P4 tests, 18 SRF-03 unit/live tests, 23 SSTI/live tests,
  7 NoSQL/e2e tests, 33 BRW-08 cache/sweep/projection tests, 40 BRW-07/cache and
  live-class regression tests, and the live-orchestration suite.
- P3-a: 44 focused verifier/projection/guard/e2e tests, 34 live-class
  regression tests, and 12 verifier/IDOR re-runs; all OK.
- AUTH-01: 30 focused verifier/projection/rule/e2e tests and 41 live-class
  regression tests; all OK.
- P6: 27 review-panel tests and 70 panel/report/live tests, including the
  failed-draft CONFIRMED state, AUTH-01 anonymous wording, BRW-08 REPORTABLE,
  target-label sanitization, snapshot content/qualification split, and criteria
  coverage; all OK before the full suite.
- Prior increment: 100 helper/recon/projection/verifier/live tests and 44 focused
  live tests, including the live class end-to-end and the session-threading
  assertion.
- Full suite on `93c3359`: **2,233 tests, OK (1 skipped), 0 failures** in 6,749 s.
- Full suite on `af30645`: **2,237 tests, OK (1 skipped), 0 failures** in
  5,670.962 s.
- Full suite on `42cad2b`: **2,239 tests, OK (1 skipped), 0 failures** in
  6,277.127 s.
- Full suite on `a19f933`: **2,241 tests, OK (1 skipped), 0 failures** in
  5,237.763 s.
- Full suite on `988a330`: **2,246 tests, OK (1 skipped), 0 failures** in
  5,395.481 s.
- Full suite on `06368fd`: **2,256 tests, OK (1 skipped), 0 failures** in
  5,513.670 s.
- Full suite on `31ae2bf`: **2,270 tests, OK (1 skipped), 0 failures** in
  6,742.693 s.
- Full suite on `54e618b`: **2,282 tests, OK (1 skipped), 0 failures** in
  5,743.810 s.
- Full suite on `c56f1eb`: **2,292 tests, OK (1 skipped), 0 failures** in
  7,914.874 s.
- Full suite on `9eb0abf`: **2,294 tests, OK (1 skipped), 0 failures** in
  9,023.682 s.
- Full suite on `03532ef`: **2,297 tests, OK (1 skipped), 0 failures** in
  6,261.533 s.
- The P3-a code commits are `a468835`, `4f54281`, `3fa1f21`, `ab7ad7a`,
  `1bd0bc1`, and `54e618b`; the AUTH-01 attempt/revert/redesign commits are
  `20a937e`, `ed10eb1`, and `c56f1eb`; the bundle-discovery commit is `9eb0abf`;
  the P6 code commit is `9623962`; the critic call-site guard is `03532ef`; the
  documentation commit follows them.

### P3 BFLA increment — AZ-02

- Added **AZ-02** function authorization as the fifteenth live read-only class.
  It is generated only for a non-document path whose first segment is `admin`,
  `manage` or `internal` (optionally under `/api/`). Three exchanges: an
  anonymous baseline, a privileged control with account A, and an
  under-privileged alternate with account B.
- The verifier reports VULNERABLE only when the control and the alternate return
  the same non-empty object id and the anonymous baseline is refused with
  401/403. A live mapping without the anonymous witness is INCONCLUSIVE; an
  anonymous 200 shows the function is public; a 404/302 does not prove an
  authentication boundary; different ids do not demonstrate the same function.
  Legacy mock mappings without an authentication flag keep their old behaviour.
- The evidence mapper exposes an explicit `anonymous` bucket; the verifier also
  derives the witness from `authenticated: false` / `account_context:
  anonymous` so a hand-built mapping is judged the same way.
- Every live class rule now refuses a path or query that contains a
  state-changing word (`logout`, `signout`, `delete`, `reset`, `checkout`,
  `confirm`, `verify`, and similar), including hyphenated and camelCase
  compound names, percent-encoded separators and action-style queries, because a
  GET on such a request can mutate state. This covers the class sweep; recon's
  first fetch of the same link remains a P7 residual.
- The anonymous probe is built fresh (no inherited headers), and the verifier
  treats the live scope source as authoritative, so a live mapping cannot lose
  the anonymous requirement when a per-record flag is absent.
- Tests: the live BFLA end-to-end (anonymous 401, control A and alternate B
  object ids, safe-path NOT_SUPPORTED, no credential value in evidence), the
  verifier branches (public, 404, privileged failure, missing anonymous
  witness, no object id, different ids, under-privileged refusal), the probe
  tuple, the evidence projection, admin/state-changing rule generation, and the
  default sweep budget covering every enabled class.
- Suite numbers are recorded in the readiness plan after the run.
- The AZ-02 code commits are `54a6dc4` (class), `f3dedf7` (path filter and
  anonymous witness), and `0e77eb2` (compound paths and legacy witness). Full
  suite on `0e77eb2`: **2,315 tests, OK (1 skipped), 0 failures** in
  8,686.480 s.

### P7 hardening increment

- Added `origin_policy.is_state_changing_path` as the single predicate for paths
  and queries that can mutate on GET. It decodes percent escapes in bounded
  passes, splits camelCase compounds and matches state-changing words; the
  class-rule generator, crawler link extraction and sitemap parser all use it.
  `is_traversal_path` applies the same decoding to `..`, so `%2e%2e` and
  double-encoded entries are refused.
- Added a seeded fuzz suite over link markup, sitemap XML, target URLs and
  request headers. It found that `_sitemap_paths` accepted `..` entries; fixed
  and pinned by a test.
- Added the mock-only soak harness (`scripts/soak.py`). It refuses to run while
  the live transport is enabled, reports per-cycle wall time, on-disk state,
  live allocations and high-water RSS, and evaluates growth thresholds only with
  at least two cycles.
- Added `scripts/release_check.sh` and `docs/operations/release-checklist.md`
  as the release gate and operator runbook. P5 state-changing classes remain
  blocked pending the separate safety review.
- The P7 code commits are `c147823` (crawl safety and fuzzing) and `8aedb10`
  (soak and release gate). Full suite on `8aedb10`: **2,333 tests, OK
  (1 skipped), 0 failures** in 7,760.746 s.
- Reconciled the entry documentation with the live read-only reality: `README.md`
  now lists the fifteen enabled classes, the authorized target result, the
  session model and the disabled state-changing set; `current-capabilities.md`
  points at this log; `operations/README.md` states the read-only transport and
  the disabled flag instead of claiming no network client exists.

### P5 control plane (lab-only)

- Added `effect_execution.LabEffectExecutor`, an approval-bound executor over the
  synthetic workflow. It refuses on an active kill switch, a non-ACTIVE
  engagement, a missing/mismatched approval, an action/URL mismatch, or a
  duplicate operation fingerprint.
- It consumes the approval and records the `STARTED` row (with the pre-effect
  hash) in one transaction, applies one synthetic action, resets the fixture,
  re-reads the resource and records `ROLLED_BACK` / `NO_EFFECT` /
  `RECOVERY_REQUIRED` from whether the resource actually changed. A failed
  effect, read or reset is never replayed.
- Added the `effect_executions` table and store methods. It executes only against
  the synthetic domain; no live transport or target is involved. The live
  state-changing capability remains blocked pending the separate safety review.
- The P5 lab code commit is `861f8b4`. Full suite on it: **2,355 tests, OK
  (1 skipped), 0 failures** in 11,492.256 s.

### Dashboard upgrade (methodology, risk, printable reports)

- Added `risk.py`: deterministic per-subclass triage bands (not CVSS),
  `finding_subclass` derivation from hypothesis scope/title, and summary counts.
- Added `assessment_phases.py` (original name `methodology.py` was renamed to
  keep Zetsu's original methodology namespace uncontested): the 22 public
  assessment phases mapped onto all 53 Zetsu taxonomy subclasses (each once),
  live/mock status, and per-Engagement progress from persisted hypotheses,
  attempts and findings. Zetsu's original WSTG-sourced playbook methodology and
  `methodology_research` service are untouched and remain authoritative.
- Console: Overview risk strip and assessment-phase progress; new `/phases`
  page (nav label "Phases"); findings risk column + band/class filters; finding detail risk and
  validation counts; read-only `/settings` page; header tag `LOCAL · MOCK-ONLY`.
- Added `report_render.py` and a rendered report body with `@media print` rules
  and a Save-as-PDF hint on the report page.
- Not added (safety boundary): external scanners, exploit re-execution, active
  DAST, OOB callbacks, provider keys, toolchain auto-install, external webhooks.
- Tests: risk rubric, assessment-phase mapping/progress, report rendering,
  dashboard HTTP views and filters; existing console/dashboard suites re-run
  green. Code commit `1d70bc4`; full suite on it: **2,381 tests, OK
  (1 skipped), 0 failures** in 8,833.525 s.

### Methodology live engine

- Added `live_engine.py`: `MethodologyLiveEngine` schedules the 22 phases over
  the existing orchestrator/recon/class-attempt/verification/reporting stack;
  dispositions per phase; shared budget; kill-switch checks; resume semantics;
  `LIVE_ENGINE_*` events.
- `run_live_class_sweep` accepts a `phases` filter; `zetsu live hunt --phases`
  delegates its sweep stage to the engine.
- Added `docs/architecture/live-engine-design.md` (design + safety review) and
  linked it from the docs index.
- Tests: `tests/test_live_engine.py` (unit gates, phase scheduling, budget,
  resume, kill switch, telemetry) and a live-stack integration test in
  `tests/test_live_orchestration.py`.
- The assessment-phase table was renamed from `methodology.py` to
  `assessment_phases.py` (and the page to "Phases") to keep Zetsu's original
  WSTG-sourced playbook methodology and methodology research service untouched
  and authoritative.
- Code commit `d665fcd`; full suite on it: **2,398 tests, OK (1 skipped),
  0 failures** in 6,483.892 s.
- The `/phases` page now summarises the latest `LIVE_ENGINE_*` run (status,
  counts, timestamp, per-phase last-run badge) from persisted events;
  incomplete runs are labelled `INCOMPLETE`. Code commit `46dd8b0`; full suite
  on it: **2,405 tests, OK (1 skipped), 0 failures** in 6,381.389 s.

## Security state

The supplied session's access token expired during the session. The refresh
token is valid until 2027, but the token exchange is not implemented in the
read-only path. The owner-only session file remains outside Git and should be
shredded after rotation; the researcher must rotate the session before the next
authenticated phase. No new evidence leak was observed. The old contaminated
records were deleted with the old engagement.

## Remaining work

- **P3 auth/IDOR:** AUTH-01, AZ-01 and AZ-02 are live. AUTH-05 and MIS-06 need
  login/session and default-credential flows (state changes). AZ-04 needs a
  researcher-declared tenant per session, which the session format does not
  carry yet. AZ-06 duplicates AZ-01's object boundary and is not enabled.
  AUTH-05/AZ-04 remain the read-only-adjacent work, but both need a session
  contract change; the next permitted block is P7 hardening.
- **Authenticated admin SPA:** the `/admin` browser seed navigated but returned
  no rendered text in the 1.5 s capture window. Add a bounded render wait (and
  perhaps a second snapshot) and retest with a fresh session.
- **P4 remaining:** SRF-03 path traversal with signature-only evidence, INJ-05
  NoSQLi, INJ-07 SSTI, BRW-07 cache poisoning, BRW-08 cache deception.
- **P5** state-changing classes, **P6** report path, **P7** soak/fuzz.
  See `docs/architecture/real-world-readiness-plan.md`.
