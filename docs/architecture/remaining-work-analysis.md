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
- **33** carry specific remaining work. Closed or decided items such as
  `DDR-02`, `DDR-05`, `D11` and `DDR-07` keep their residual notes only where
  open; the remaining **305** carry a derived statement assembled from verifiable
  registry facts instead of the retired shared sentence.
- **4** `PARTIAL` entries cite no test at all; the rest cite at least one.

So the useful backlog is 29 specific items, not 334; this note records what they
are and why they are open, so planning does not mistake label count for work.

## The 33 specific items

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
`CLS-CLOUD`, `CLS-AUTH-SESSION`, `CLS-BUSINESS`. The reviewed live class sweep
covers 42 classes: 30 read-only (including MIS-01, MIS-03, MIS-07, BRW-03,
AUTH-06, AZ-07 and AUTH-04 with researcher MFA context) and 12 approval-bound
state-changing (AZ-03, AZ-05, AUTH-03, MIS-06, AUTH-07, SRF-04, SRF-06, SRF-07,
BRW-01, BRW-09, INJ-02, AUTH-02). INJ-10 uses a governed loopback browser
client-flow probe and BRW-05 a governed loopback native parser-pair probe.
DOM XSS uses a governed browser probe; AUTH-05 and XXE request bodies have
approval-bound loopback workflows; and BL-01/BL-03/BL-06 have a governed
loopback scenario runner. Remaining limits are explicit: DOM, client-flow and
parser-pair probing require an explicitly configured browser or explicit
loopback `local_lab=True`; XXE body testing, AUTH-05/session, scenario and
parser-pair workflows are loopback-only with exact approvals; AUTH-04 requires
a researcher-supplied pending/completed MFA context and skip vector; cloud
provider inventory remains absent.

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

**4 report-writing, feature-review and synthesis entries (`RWA03`, `RWA04`, `HE04`, `RA20`)** —
RWA03/RWA04 now implement governed generic public report-reference research with
advisory-only provenance (engagement-specific external sources still DDR-03
gated); HE04 now consumes/persists a contract-validated structured advisory
review while deterministic reconstruction remains authority (external model
semantic review still ADP-06/A12 gated); RA20 now triggers event-driven during
adaptive reassessment with correlation-fingerprint replay dedupe (deterministic
advisory correlation, not model-backed synthesis). The detailed section below
records their specific residual boundaries.

Totals: 13 + 12 + 2 + 2 + 4 = 33.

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
- **Still incomplete at that point:** AUTH-02/04/07, AZ-07, INJ-02,
  SRF-04/06/07, BRW-01/09 (all resolved by Batches 4–5 except AUTH-04);
  BRW-05/INJ-10 unrepresentable.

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

## Implementation ledger — Batch 4 (single-write classes) and Batch 5 (multi-step + cross-interface)

- **Was incomplete:** AUTH-07, SRF-04, SRF-06, SRF-07, BRW-01, BRW-09
  (single-write approval-bound), plus INJ-02 (stored XSS write + read-back),
  AUTH-02 (identity change + login) and AZ-07 (cross-interface authorization)
  still had no governed live probe plan.
- **Implemented:**
  - Single-write plans with deterministic bodies and stated recovery plans:
    AUTH-07 registration, SRF-04 upload, SRF-06 parser, SRF-07 deserialization,
    BRW-01 CSRF control/token comparison, BRW-09 foreign-Origin probe. All are
    approval-bound; safe controls are asserted in tests and precision matrix.
  - Companion-exchange primitive: `live_class_claim_scope` accepts a
    root-relative `companion_path`/`companion_method`; `map_attempt_evidence`
    accepts only the declared companion exchange; the attempt service requires
    the companion path to be among the Engagement's recon-recorded feature
    endpoints. Used for INJ-02 (POST write + GET read-back) and AUTH-02
    (identity-change POST + login POST on a discovered login companion).
  - AZ-07 uses a read-only two-interface plan; the companion interface is a
    recon-discovered path sharing the resource tail (never invented).
  - AUTH-02 verifier false-positive fix: a login request carrying an email
    field is no longer counted as the identity-change leg; the change exchange
    must be a non-login URL.
  - Evidence projections extended for the new classes (bounded/scrubbed bodies;
    INJ-02 marker excerpt; SRF-04 active marker; no new secret retention).
- **Runtime paths changed:** `claim_integrity.py` (registry, markers, companion
  dims, evidence path/method allowance), `live_class_attempt.py` (sets, plans,
  companion validation, INJ-02 verifier routing), `access_verifiers.py`
  (AUTH-02 FP fix), `hunting.py` (upload/parser/deserialize/register/state/
  stored/identity path rules; login + cross-API companion discovery),
  `execution.py` (projections), `orchestrator.py` (priority/impacts/budget),
  `live_recon.py` (crawl/sitemap ceilings), `coverage.py`,
  `vulnerability_coverage.py`, precision lab + fixtures.
- **Tests:** `test_the_single_write_classes_confirm_end_to_end` (all new classes
  positive + safe control with iterative exact-approval loop);
  `tests.test_access_verifiers` (AUTH-02 FP regression fixed); precision matrix
  extended with seeds/controls for every new class and iterative approval
  operator loop; total **54 seeds / 53 controls across 41 live classes**,
  0 false positives.
- **Results:** full suite `./scripts/test.sh` → **2595 tests OK (skipped=1)**;
  practical benchmark all 6 scenarios PASS (39 tests); `scripts/verify_engines.py`
  13/13; coverage and acceptance matrices regenerated after the benchmark.
- **Still incomplete:** AUTH-04 (partial — verifier needs a distinct MFA-bypass
  context not derivable from a generic plan; blocker documented), BRW-05 and
  INJ-10 (unrepresentable — require a real HTTP parser pair and browser API
  surface respectively). Acceptance matrix: **50 accepted with restrictions /
  1 partial (AUTH-04) / 2 unrepresentable / 0 discovery-only**.
- **Next task:** either add a researcher-declared MFA challenge/bypass context
  for AUTH-04, or leave it explicit; no competitor code was copied. See
  `archive/development-history/superseded-documents/competitive-capability-matrix.md`.

## Implementation ledger — Batch 6 (AUTH-04, INJ-10, BRW-05 closure)

- **AUTH-04 MFA/2FA weakness:** implemented as a governed read-only live class
  (`generated-live-mfa`) with researcher-supplied MFA context. The attempt
  service refuses to send any probe until the researcher supplies distinct
  pending/completed session contexts and an explicit skip query/header vector;
  the plan then sends baseline (pending), control (completed) and
  alternate-account (pending + skip vector) exchanges. Evidence stores only the
  scrubbed response bodies; the verifier confirms only when the control succeeds,
  the challenged baseline fails and the skipped exchange returns protected
  content. Tests cover missing/invalid context (no request sent), positive,
  safe control, origin/loopback/gate checks and the full orchestrator sweep.
- **INJ-10 client-side data-flow/DOM security:** implemented a governed
  loopback browser client-flow service (`browser_flow_attempt.py`) and adapter
  operation `flow_probe` using a constant init-script that instruments
  executing sinks (innerHTML, outerHTML, insertAdjacentHTML, document.write/
  writeln, eval, string setTimeout, postMessage receipt). Evidence records
  bounded/scrubbed source, transformation, sink, execution-context, origin,
  marker value and timing. Verifier `verify_client_side_flow` only confirms a
  marker reaching an executing sink in the claimed origin; textContent and
  static presence are not findings. Tests include fake-adapter governance tests
  and real Playwright MCP async-innerHTML vs safe textContent tests.
- **BRW-05 HTTP request smuggling:** implemented a native parser-pair module
  with two independently implemented HTTP/1.1 framing models (CL-preference
  front-end vs TE-preference back-end), bounded parsing, malformed-input
  refusal, probe construction and a loopback-only `ParserPairAttemptService`.
  The service requires an active approved Engagement, scope, reviewed policy
  permitting POST, kill switch off, explicit `local_lab=True`, and a single-use
  researcher approval bound to the exact raw probe digest. Evidence stores both
  models' parsed boundaries plus bounded response facts; the verifier requires
  both model disagreement and an observed smuggled marker reaching the back end.
  A real loopback front/back TCP lab (`lab/smuggling_lab.py`) uses the same
  parser models independently; safe strict-parser control returns 400.
- **Capability intelligence / dynamic tool selection:** added
  `capability_router.py` with explicit capability profiles (input/output
  contracts, limitations, trust, risk, reliability, cost, evidence quality,
  restrictions, configured state), deterministic ranking, redundant-attempt
  avoidance, missing-capability improvement proposals recorded as events,
  contract-matched catalog tool recommendations (external MCP excluded) and
  conflicting-result reconciliation. It is advisory only and never grants
  authority; orchestrator live sweep records/uses it when configured.
- **Autonomous lifecycle verification:** added
  `tests/test_autonomous_research_lifecycle.py` proving discovery -> understanding
  -> competing hypotheses -> adaptive prioritization -> specialist assignment
  -> plan -> evidence-gated execution -> verification -> critic/panel -> report
  -> learning boost changes the next campaign decision -> new discovered feature
  re-enters recon and produces hypotheses, plus tool-catalog grant/audit
  provenance and inconclusive-attempt REVISE_OR_REOPEN behavior.
- **Benchmark:** added `client_flow_inj10`, `parser_pair_brw05`,
  `autonomous_research_lifecycle` and `dynamic_capability_and_tool_selection`
  scenarios to `scripts/run_practical_benchmark.py`.
- **Status:** all 53 canonical classes now have a governed runtime/verifier
  path with honest restrictions (revalidated through class readiness, coverage,
  precision matrix and dedicated tests); no class remains declared
  unrepresentable. Precision matrix: **55 seeds / 54 controls across 42 live
  classes (30 read-only, 12 approval-bound)**, 0 false positives. Acceptance
  matrix: **53 accepted-with-restrictions / 0 partial / 0 unrepresentable /
  0 discovery-only**.
- **Final verification:** `./scripts/test.sh` → **2624 tests OK (skipped=1)**;
  practical benchmark → **10 scenarios / 67 tests, all PASS (479s)**;
  `scripts/verify_engines.py` → **13/13**; coverage and acceptance artifacts
  match generators; working tree clean at the implementation commit.

## Implementation ledger — Final integration & completeness pass

- **CLI integration for governed specialized paths:** added `live flow-probe`
  (INJ-10 browser client-flow, with bounded wait and explicit `--local-lab`),
  `live parser-pair-probe prepare|execute` (BRW-05 exact pending approval from
  `ParserPairAttemptService.prepare`, then approved execution), and
  `--mfa-skip-query` / `--mfa-skip-header` / `--mfa-pending-context` /
  `--mfa-completed-context` on `live hunt` with validation before any run.
- **Live defaults fixed:** `live hunt --max-per-feature` and
  `MethodologyLiveEngine.run(max_per_feature=...)` now default to the full
  enabled class count (42) instead of stale 23/15 limits that silently excluded
  lower-priority live classes from CLI hunts.
- **Runtime wiring:** `build_mock_system` now installs an advisory
  `CapabilityRouter` on the Orchestrator (also exposed in the system map), and
  `live hunt` rebuilds it from the actual browser/OAST configuration. The live
  class sweep consults it before executing a hypothesis and records selections;
  the router does not match generic mock capabilities to classes that have a
  dedicated unconfigured capability, so missing capabilities surface as
  governed improvement proposals.
- **Coverage transparency:** dedicated governed paths (`_GOVERNED_SPECIALIZED`)
  are labelled `GOVERNED_SPECIALIZED_PATH` in the universe artifact rather than
  `MOCK_FIXTURE_ONLY`.
- **Tests:** `tests/test_final_capability_integration.py` verifies CLI surface,
  default budget, and factory router wiring; `test_request_smuggling_attempt`
  now exercises the prepare -> pending approval -> approve -> consume flow.
- **Results:** full suite `./scripts/test.sh` → **2629 tests OK (skipped=1)**;
  practical benchmark → **10 scenarios / 67 tests, all PASS (542.747s)**;
  `scripts/verify_engines.py` → **13/13**; coverage and acceptance generators
  match checked-in artifacts (53 canonical / 53 operational / 53
  accepted-with-restrictions).

## Implementation ledger — Competitive capability adoption pass

- **Native technology fingerprinting (`technology.py`):** bounded signatures over
  response headers, cookie names, and body markers identify servers, languages,
  frameworks, CMS platforms, CDN/WAF/cloud, API/GraphQL/generator markers. Cookie
  and body values are never returned; only a short evidence label is stored.
  Integrated into LiveRecon application identity and exposed as the native
  `technology_lookup` catalog tool.
- **Native JavaScript bundle analysis (`js_analysis.py`):** bounded static
  analysis extracts API/modern path literals, GraphQL operation names/types,
  WebSocket endpoints, source-map declarations, and secret-indicator categories
  (counts only, never values). LiveRecon bundle Evidence now stores these facts
  and creates categorized leads for GraphQL operations, WebSocket endpoints,
  source maps, and potential secret indicators without fetching maps or storing
  bundle bodies; exposed as the granted/audited `bundle_surface_lookup` tool.
- **Live browser capture ingestion:** same-origin captured browser traffic is
  normalised into durable `browser_traffic_events` and analyzed into endpoint
  templates/parameters/anomalies by the existing TrafficAnalysis pipeline.
  Off-origin traffic is refused, header/query credentials are redacted, response
  bodies are omitted (length retained), and the captured data remains bounded.
- **Tool catalog:** registered two real, read-only, grant-gated native tools
  (`technology_lookup`, `bundle_surface_lookup`) with contracts, audited calls
  and provenance; existing `mcp:external` remains disabled.
- **Benchmark:** added `recon_intelligence_and_native_tools` scenario.
- **Results:** full suite `./scripts/test.sh` → **2635 tests OK (skipped=1)**
  in 1054.608s; practical benchmark → **11 scenarios / 73 tests, all PASS**
  (535.806s); `scripts/verify_engines.py` → **13/13**; class acceptance matrix
  regenerated from the benchmark artifact and checked: **53 canonical / 53
  accepted-with-restrictions / 0 not accepted / 17 candidates**. The first
  suite run caught two stale expectations (an exact ToolCatalog list in
  `tests/test_mcp_tool_access.py` and the checked-in acceptance artifact that
  embeds benchmark results); both were fixed and the full suite rerun clean.

## Implementation ledger — Advanced API, browser, replay and recon expansion (post-`94e87da`)

- **Native API intelligence (`api_intelligence.py`):** OpenAPI 3.x/Swagger 2.x
  analysis resolves bounded local `$ref`/`allOf` only, and extracts servers,
  environment hints, version prefixes, security schemes/requirements, per-operation
  parameters (location, type, required, enum count), request/response schema
  fields, operation classes, public/security mismatch indicators, mass-assignment/
  credential-query/file-upload/redirect/sensitive-response risk indicators, and
  nested resource relationships. Server userinfo/query secrets, examples, and
  response values are not retained. GraphQL SDL and introspection JSON analysis
  extracts query/mutation/subscription operations, arguments, return fields,
  authorization/risk directives, deprecation, sensitive return fields, sink/
  pagination arguments, type counts, and object-field relationships. Both schema
  forms are exposed through native read-only analysis and the granted/audited
  `api_surface_lookup` tool.
- **Schema-to-observation correlation and lifecycle integration:** the API service
  correlates documented operations with captured endpoint templates and browser
  traffic, reporting undocumented observed endpoints/methods/parameters,
  documented-public-but-auth-observed differences, undocumented statuses/content
  types/response fields, and documented-unobserved operations. Correlations are
  stored as `API_BEHAVIOR_CORRELATION` Evidence, create deduplicated API Leads,
  and turn undocumented observed endpoints into Evidence-backed Features
  (`API_OBSERVED_ENDPOINT`). `SurfaceImportService` now enriches OpenAPI/GraphQL
  feature Evidence with operation intelligence, preserves a scrubbed
  `API_SCHEMA_SUMMARY`, and supports GraphQL SDL/introspection artefacts through
  `context import` (including `context import-evidence` for a stored approved
  live introspection response). `HypothesisEngine` turns operation/observation/browser
  metadata into testable `NEEDS_CONTEXT` hypotheses and verifies then links the
  matching Lead to the persisted Hypothesis (`OBSERVATION -> VERIFIED_LEAD ->
  HYPOTHESIS`). `context report` shows the evidence-backed attack-surface map.
- **Governed traffic replay and differential analysis (`traffic_replay.py`):**
  captured browser exchanges produce credential-safe baselines (method, origin,
  parameter template, header names, status/content type, length/hash, JSON key
  names only). Replay executes only through `live_request.execute_live_request`,
  inheriting scope, program policy, single-use permit, effect authoriser, kill
  switch and exact state-changing approval consumption. Captured Authorization/
  Cookie values are never replayed automatically; redacted/placeholder URLs and
  missing recovery plans refuse before send. Response/request comparison records
  `TRAFFIC_REPLAY_DIFF` Evidence and creates a `TRAFFIC_BEHAVIOR_DIFF` Lead on
  behavioral change. `traffic replay` CLI and the read-only `traffic_event_lookup`
  tool expose the workflow. State-changing replay was proven against a loopback
  server: pending approval sends nothing, approved replay delivers the exact body
  and consumes the approval, and reuse sends nothing.
- **Browser-driven research (`browser_research.py` + adapters/live recon):**
  real browser session capture now returns bounded per-page links, form actions/
  methods, and input names/types/required/autocomplete metadata while excluding
  input values and filtering risky side-effect links before navigation. Passive
  browser modeling derives forms/risks, input surfaces, same-origin dynamic
  routes, normalized API call templates, multi-step workflows, and a reproducible
  model digest. Live recon stores the model in browser Evidence, persists
  `BROWSER_RESEARCH_MODEL` Evidence, creates deduplicated browser discovery Leads,
  and exposes browser candidates to `HypothesisEngine`. Active form submission
  and client-side testing remain approval-bound; no active browser DAST was added.
- **Recon metadata and input-surface analysis (`recon_metadata.py`):**
  observed HTML responses yield bounded form/input/link/manifest/generator
  metadata; `robots.txt` yields allow/disallow/sitemap/crawl-delay policy and
  sensitive-looking disallow observations; `manifest.json` yields same-origin
  start/scope/shortcut routes; observed OpenAPI documents yield a bounded schema
  summary. Live recon embeds metadata in feature Evidence and creates
  deduplicated discovery Leads without submitting forms, fetching declared
  robots/manifest paths automatically, or treating declarations as findings.
- **Tool ecosystem:** added two real local read-only grant-gated tools
  (`api_surface_lookup`, `traffic_event_lookup`) with contracts, ownership checks,
  audit events and result provenance; `mcp:external` remains disabled. No
  ungoverned external scanner or shell tool was added.
- **Tests/benchmark:** added `tests/test_api_intelligence.py` (13),
  `tests/test_traffic_replay.py` (9), `tests/test_browser_research.py` (4) and
  `tests/test_recon_metadata.py` (5), plus real Playwright MCP form/input capture
  and CLI coverage; added four practical benchmark scenarios
  (`api_intelligence_and_autonomous_hypotheses`,
  `browser_research_model_and_forms`, `traffic_replay_differential`,
  `recon_metadata_and_input_surface`).
- **Verification results:** full suite `./scripts/test.sh` → **2667 tests OK
  (skipped=1)** in 994.167s; practical benchmark **15 scenarios / 104 tests,
  all PASS** (544.284s); the four new scenarios passed in 5.345s (API
  intelligence + Orchestrator lifecycle), 0.290s (browser research model),
  1.136s (traffic replay differential) and 0.121s (recon metadata). Class
  acceptance artifact regenerated and checked: **53 canonical / 53
  accepted-with-restrictions / 0 not accepted / 17 candidates**.
  `verify_engines.py` passed **13/13**.
- **Remaining restrictions:** GraphQL introspection analysis does not send a live
  introspection POST automatically; any live fetch remains an approved request
  through the single live path, followed by offline `import-evidence` analysis. API/browser/schema hypotheses remain `NEEDS_CONTEXT` until an
  authorized, precise test context is established. Browser active testing,
  external scanner orchestration, cloud inventory and unrestricted agent loops
  remain intentionally absent.

## Implementation ledger — Final protocol intelligence and re-entry closure (post-`de87e75`)

- **gRPC/Protobuf intelligence:** `protocol_intelligence.py` parses bounded
  proto2/proto3 schemas into packages, services, RPCs, client/server/
  bidirectional streaming, google.api.http transcoding bindings, request/
  response message fields (including maps, oneofs, nested fields), enums,
  message relationships, semantic operation class, and risk indicators
  (state-changing RPC, streaming, privileged input fields, sensitive output
  fields, URL/file sink arguments, deprecated/transcoded RPC). `SurfaceImportService`
  auto-detects `.proto` artifacts; imports create scrubbed
  `PROTO_SCHEMA_SUMMARY`/`PROTO_OPERATION_OBSERVATION` Evidence, Features,
  deduplicated Leads and traffic correlation; `HypothesisEngine` creates
  competing `NEEDS_CONTEXT` RPC hypotheses and links matching Leads.
- **WebSocket / stream message-flow intelligence:** transcript JSON and persisted
  `browser_stream_events` are analyzed into bounded message types, directions,
  ordered steps, transitions, top-level field shapes (no values), sensitive-field
  names, state-changing client action types, correlation-id presence, handshake
  auth/header-name properties, and query credential-name risk. Imports create
  `WEBSOCKET_FLOW_MODEL`/`WEBSOCKET_FLOW_OBSERVATION` Evidence, Features, Leads
  and `NEEDS_CONTEXT` hypotheses; `TrafficAnalysis` includes stream-flow
  summaries; CLI `context import-stream` analyses stored browser sessions;
  `api_surface_lookup` reads protocol/WebSocket Evidence. No payload, header,
  endpoint credential or query values are retained.
- **Automatic research re-entry:** `research_reentry.py` snapshots Features,
  Leads and Evidence; detects new surfaces; creates missing Feature
  Investigations and runs the existing Hypothesis Engine for new Features
  (bounded max 10 per call, idempotent, no execution authority, audit event
  `RESEARCH_REENTRY_APPLIED`). Wired into `CampaignLoopService`: each campaign
  round is bracketed by a snapshot and new surface work is queued for the next
  governed round rather than lost to `NO_PROGRESS`; factory exposes
  `research_reentry`.
- **Tests/benchmark:** added `tests/test_protocol_intelligence.py` (11) and
  `tests/test_research_reentry.py` (4); benchmark adds
  `protocol_intelligence_and_stream_evidence` and
  `research_reentry_and_campaign_loop` (17 scenarios / 119 tests, all PASS in
  506.343s; protocol scenario 0.948s, re-entry scenario 0.500s).
  `verify_engines.py` adds a protocol/re-entry check (14/14); acceptance artifact
  regenerated and checked (53 canonical / 53 accepted-with-restrictions / 17
  candidates). Full suite `./scripts/test.sh` → **2682 tests OK (skipped=1)** in
  988.587s (307 jobs, 4 workers).

## Implementation ledger — Operational black-box qualification closure (post-`15c07a5`)

- **Unfamiliar black-box labs and runner:** `lab/qualification_apps.py` provides
  two independent loopback applications with only HTTP entry points (a
  server-rendered freight portal and an SPA/API/browser chat app) and inert
  seeded findings plus safe controls. `scripts/run_operational_qualification.py`
  creates each Engagement from the origin URL only, activates it, ingests/reviews
  the program policy, uses owner-only `0600` session files and `0700` data
  directories, executes `zetsu live hunt --depth DEEP --resume --local-lab
  --draft-reports` (with browser opt-in for the SPA), verifies persisted
  runtime/Evidence, exercises real campaign research re-entry on a
  late-discovered surface, and emits
  `reports/operational-qualification-results.json` plus
  `docs/architecture/operational-qualification-report.md`.
- **Defects fixed during qualification:** same-origin redirect endpoint-path
  preservation with cross-host served-path provenance; cross-mechanism Feature
  deduplication; governed read-only probing of bundle WebSocket paths into
  Features; independent injection verification over all mapped exchanges;
  specialized INJ-01/02/04 conclusion adequacy routing; subclass-aware Novelty
  review; bounded observed-surface `security_assumptions` in live
  recon/browser Evidence so Feature Review can complete; and AZ-06
  integration-tested coverage vector declaration consistent with its shared
  runtime. Regression coverage lives in `tests/test_qualification_defects.py`
  (7 tests) and updated expectations in `tests/test_phase0.py`,
  `tests/test_live_recon.py`, and `tests/test_live_orchestration.py`.
- **Qualification results:** 2 unfamiliar apps; **11/11 seeded findings
  confirmed**, **0 false positives**, **0 false negatives**, **0 controls
  confirmed**; 11/11 findings REPORTABLE with VERIFIED verification, critic
  NO_OBJECTION, four-role panel PASS and READY draft reports; 314 hypotheses /
  328 plans / 189 attempts / 31 feature paths; 518/518 Evidence records
  integrity-verified; 0 sweep-skipped items; 1 real campaign re-entry event
  creating 1 investigation + 4 hypotheses with `execution_authorized=false`;
  all 523 operations read-only (479 ALLOW/COMPLETED, 44 DENY/BLOCKED_BY_POLICY);
  0 approvals / 0 effect authorisations consumed; no auto-submission;
  27.7s end-to-end runner wall time, child max RSS 198856 KB.
- **Verification:** targeted reduction/coverage/live tests **284 tests OK**;
  `scripts/verify_engines.py` **14/14**; `scripts/architecture_registry.py
  --check` OK; full suite `./scripts/test.sh` **2689 tests OK (skipped=1)** in
  723.881s (308 jobs, 4 workers).
  Class acceptance artifact remains **53 canonical / 53
  accepted-with-restrictions / 0 not accepted / 17 candidates**.
- **Honest restrictions:** controlled loopback labs only (no external-target or
  competitor-equivalent benchmark; competitor harnesses remain dependency-gated
  by provider keys/LLM, Docker/graph stack, generated assets and OpenCode
  runtime); 17 of 53 classes received live attempts, 10 were confirmed and 36
  remain unexercised black-box (30 live-enabled without authored unfamiliar-app
  scenarios, 6 with default live path disabled/approval-bound); read-only live
  hunt only (no live state-changing approvals consumed); one browser identity;
  draft reports require researcher review/CVSS triage before submission. The
  full 53-row matrix, per-app lifecycle traces, TP/FP/FN/control detail,
  Evidence hashes/integrity, governance/performance metrics, QF-01..QF-08 gap
  dispositions and pre-bounty steps are in
  `docs/architecture/operational-qualification-report.md`.

Delivery commit: `dc1dd3612066cd8c6bf045b5a9d834a0f3dfaad4` (`dc1dd36`) on top of baseline `15c07a5`; no push performed.

## Implementation ledger — Full 53-class operational qualification closure (post-`255f53d`)

- **Full-class qualification runner:** `scripts/run_full_class_qualification.py`
  exercises the 42-class live matrix (55 seeds / 54 controls) through the real live
  stack and explicit approval loop, the 11 specialized governed workflows through
  their real services, a real Playwright MCP two-identity browser session check, and
  an optional local soak. It writes `reports/full-class-qualification-results.json`
  and `docs/architecture/full-class-qualification-report.md`.
- **Specialized lab:** `lab/specialized_lab.py` provides loopback-only routes for
  AUTH-05 session fixation/secure modes, INJ-03/INJ-10 real browser DOM/flow pages,
  SRF-02 XML entity callback endpoint, two real browser identity accounts, and
  BL-01..BL-06 governed scenario steps (workflow, economic, concurrent race, TOCTOU,
  replay and state-transition shapes). `tests/test_full_class_qualification.py` adds
  3 regression tests for identity routing, scenario body conversion, and all
  non-browser specialized positive/negative/approval/evidence checks.
- **Results:** **53/53 canonical classes** exercised: 42 live matrix classes with
  **55/55 seeds**, **54/54 controls tested**, **0 controls confirmed**, 95 consumed
  state-changing approvals, 2,680 operations (2,585 read-only / 95 state-changing;
  162 policy-denied requests blocked before send), and 2,606/2,606 live Evidence
  verified; 11/11 specialized workflows completed with positive VULNERABLE / negative
  non-VULNERABLE controls and all exact approvals consumed. Combined: **66/66 positive
  controls**, **0 confirmed negative controls**, **2,659/2,659 Evidence verified**;
  122 approvals created / 121 consumed; real duration **195.864s** (child max RSS
  197,624 KB); two identity browser sessions isolated correctly; **2-cycle mock soak
  OK** (9.661s / 9.274s, 10 findings each, growth checks clean).
- **Verification:** full suite `./scripts/test.sh` **2692 tests OK (skipped=1)** in
  752.633s (308 jobs, 4 workers);
  `scripts/verify_engines.py` **14/14**; `scripts/architecture_registry.py --check`
  OK; class acceptance matrix OK (53 canonical / 53 accepted-with-restrictions / 17
  candidates).
- **Delivery:** `77c38e075a2f663d5f68d3d644fac98923c763c8` (`77c38e0`) on top of `255f53d`; no push performed.
- **Honest remaining scope limits:** external-target benchmarking and direct
  five-system competitor execution remain dependent on an authorized external target
  and competitor provider/LLM keys, Docker/Neo4j/Postgres/LangGraph stack, generated
  assets and runtime credentials. Unfamiliar-app black-box breadth remains 10 confirmed
  subclasses; all 53 classes are now covered by controlled loopback qualification.
  Direct submission and unrestricted active browser/DAST remain intentional governance
  restrictions.

## Derived descriptions are not a substitute for engineering decisions

305 entries carry mechanically derived statements assembled from registry facts.
They no longer share one placeholder sentence, but they still distinguish only
runtime status, cited tests and resolvable evidence paths; a derived description
is not a judgement that the remaining live semantics are implemented. Keep the
29 specific items and the per-requirement evidence fields as the engineering
backlog, and re-measure after each capability increment.

## Competitive reassessment and next-phase priorities (2026-12-19, post-`dc5b6e6`)

Assessment-only pass: no production code changed, no external target tested, no
push. Full comparative report:
`archive/development-history/phase-reports/competitive-reassessment-final-2026-12-19.md`. Verified
baseline remains `main` HEAD `dc5b6e6c10051eb33a55e1b035ae05210461f03d` on top of
full-class implementation `77c38e075a2f663d5f68d3d644fac98923c763c8`.

### Re-verified evidence and baseline corrections

- Full-class closure verified from `reports/full-class-qualification-results.json`:
  53/53 canonical classes controlled (42 live matrix + 11 specialized), 55/55
  live seeds, 54/54 live controls with 0 confirmed, 66/66 positive controls, 0
  negative-control confirmations, 2,659/2,659 Evidence integrity checks (2,606
  live + 51 specialized + 2 browser identity), 122 approvals created / 121
  consumed, real two-identity browser check, 2-cycle mock soak OK, 195.864s, max
  RSS 197,624 KB; full suite 2692 tests OK (skipped=1) in 752.633s.
- **Do not repeat the stale conflation:** the reported “95 state-changing
  operations” is the live-matrix subset only. The JSON also contains 58
  specialized operation records (10 read-only / 48 state-changing; 24 completed
  approved steps + 24 prepare-stage `AWAITING_APPROVAL` records) and 2 BRW-05
  native parser-pair probes consuming approvals outside the HTTP map. The maps
  sum to 143 state-changing operation records, not 143 unique executed writes.
- Unfamiliar-app black-box qualification remains limited: 2 loopback apps,
  11/11 seeds across **10 confirmed subclasses**, zero FP/FN, 11 REPORTABLE
  drafts, 518/518 Evidence, 523 read-only operations (44 denied before send),
  1 real re-entry event, 27.488s. 17 classes were live-attempted (10 confirmed,
  7 attempted only); **36 classes were not exercised black-box** (30 no authored
  scenario + 6 live path not enabled). This is narrower than the 53-class
  controlled qualification and must not be conflated with it.
- Two specialized negative controls (BL-02, BL-06) returned `INCONCLUSIVE`
  instead of `NOT_VULNERABLE`; aggregates record 0 negative controls confirmed.
- Competitor snapshots refreshed: Xalgorix `a1c8c087` (+3 non-core commits,
  `v4.6.237`), Vigolium `ef97262b` (unchanged, `v0.6.1`), RedAmon `c0dc5f83`
  (23 commits, 8.0.7), AgntX-Hunter `78ff100d` (unchanged). Practical local
  benchmark: Vigolium npm binary quick scan completed partial (292 requests,
  29.387s, 1 info finding, curtailed at 300-request budget, 0 seeded Borealis
  findings); Xalgorix made 0 target requests because local LLM shims returned
  quota/usage errors (HTTP 402/429); RedAmon NOT EXECUTED (no Docker Compose
  plugin/images/provider config); AgntX NOT EXECUTED live (framework DB
  uninitialized, demo scope pending authorization, no shipped tests). No
  five-system equivalent benchmark exists; competitor leads remain source/test
  evidence except where directly observed.

### Current backlog classifications (post-full-class closure)

| Item | Classification | Evidence / disposition | Priority |
|---|---|---|---|
| Unfamiliar-app black-box coverage only 10 confirmed subclasses / 36 classes unexercised | **Genuine engineering/evidence gap** | Capabilities exist (53/53 controlled) but discovery proof does not; 2 apps/17 attempted. Competitors have broader active discovery by source inspection but no equivalent controlled benchmark | P0: author new unfamiliar-app scenarios across remaining classes, read-only first, then approval-bound/specialized; measure recall/FP/FN and fix workflow defects |
| All 53 accepted-with-restrictions; state-changing/XXE/scenario/session/parser-pair/browser paths loopback-only/opt-in; AUTH-04 researcher MFA context; BL-02/BL-06 negatives INCONCLUSIVE | **Intentional governance restriction** + **evidence gap** for two negative verdicts | Live design/AGENTS boundaries preserved; `accepted-with-restrictions` is honest, not a defect. BL-02/BL-06 need clearer negative fixture/verifier reasons | Improve negative verdicts/fixtures; keep loopback/approval gates; any non-loopback release requires explicit safety review |
| Active browser testing under governed approvals absent (passive browser model + loopback read-only DOM/client-flow only) | **Intentional governance restriction**, capability gap vs Vigolium/RedAmon/Xalgorix | No form submission/active DAST/arbitrary code by approved boundary; competitors have active browser crawlers/sessions | P1/P2: explicit safety design + loopback-first approval-bound browser research workflow design; do not add active DAST incidentally |
| Protocol-specific live verification limited: offline OpenAPI/GraphQL/proto/WebSocket models; no live gRPC invocation/reflection, no live WS frame injection/CSWSH; GraphQL introspection requires manual approved `live request` + offline import; binary FileDescriptorSet absent; live WS frame capture unverified | **Dependency-gated + genuine engineering gap** + **governance restriction** on active injection | Competitors lead live protocol breadth (Vigolium native GraphQL/gRPC/WS/MCP modules; RedAmon GraphQL/capture; Xalgorix skills/tools) | P1: approved GraphQL introspection convenience; design approved gRPC/Protobuf reflection/unary and WebSocket transcript/active-probe policy, loopback qual first; no unapproved injection |
| State-changing execution reliability narrow: 143 state-changing records loopback-only, 121/122 approvals consumed (1 live approved-unused), 24 specialized prepare-stage records, manual `RECOVERY_REQUIRED` reconciliation, no real-target write evidence | **Intentional governance restriction + operational evidence gap** | Live design exact approvals/recovery; competitors allow unapproved writes/batch/race with weaker safety; Zetsu strongest safe write model but narrowest breadth | Explain unused live approval in runner; add approval-bound loopback scenarios/negative/uncertain-outcome recovery tests; controlled real-program write pilot only with explicit approvals |
| Long-running/multi-hour campaign stability unproven (only 2-cycle mock soak 19.186s + 195.864s/27.488s loopback runs) | **Genuine evidence gap** | Mock soak growth clean; competitors have durable checkpoints/queues but were not run multi-hour here either | P1: multi-hour/large-corpus soak + failure-injection campaign harness; measure RSS/DB/latency/recovery, approval and Evidence integrity |
| Scalability/worker coordination: single-node SQLite, one active Engagement, no distributed workers/multi-tenant service API | **Local-first architectural choice** (platform completeness gap only if team/server product desired) | Competitors lead distributed/server/RBAC/sandbox platforms (RedAmon/Vigolium/Xalgorix); Zetsu deployment simplest | Keep local-first default; treat distributed mode as separate architecture/threat decision; local performance/indexing improvements P3 |
| Recon/application intelligence breadth narrower: same-origin bounded crawl/sitemap/bundles/wordlist; no subdomain/asset/ports/OSINT/external tools, active crawler forms/login, param mining, JS AST/taint/source-map fetching, cloud/supply-chain/takeover, capture proxy | **Genuine engineering gap** + deliberate same-origin/no-external-tool boundary | Competitor leads: Vigolium native content/param/browser/jstangle/API; RedAmon broadest recon/capture/OSINT/AI/supply-chain; Xalgorix external tools/import | P1 selected read-only native enhancements: richer static JS route/param extraction, bounded param mining/soft-404, optional planned discovery adapter design; no unapproved external scanners/OSINT |
| Browser/session/auth research depth: no live login/reauth state machine, cookie-store import/profile cloning, authenticated browser workflows beyond host session files; AUTH-05 loopback-only | **Genuine engineering gap + governance restriction** | Competitors lead: Vigolium live session/OAuth/browsercookie clone; RedAmon AuthProfile/operator capture/browser | P1: owner-only host-bound session profiles, approved login/reauth loopback-first, origin-scoped browser profile import with explicit review; combine with browser research design |
| Non-canonical candidates uneven (prototype pollution/JWT/rate limit/CRLF/email/TLS/takeover/WS auth/param pollution/supply chain/path normalization/GraphQL overlap/secret/TLS): discovery-only, partial, unsupported, or disabled by approved design; taxonomy additions DDR-02 APPROVER-gated | **Intentional governance restriction + coverage gap** | `reports/vulnerability-coverage-matrix.json`; competitors cover many via modules/checks/skills | P2: prioritize DDR-02 proposals (JWT validation, supply-chain/SBOM, TLS posture, param pollution, WebSocket auth) with governed execution/verification; never inflate canonical counts |
| Report/export/tool ecosystem gaps: draft library/HTML only; no PDF/Markdown/SARIF/CSV/JUnit/webhooks; 10 local read-only tools; external MCP disabled | **Genuine engineering gap (low-medium priority) + governance restriction** | Competitors lead multi-format exports/SARIF/bundles/UI/notifications; record queue | P2: redacted SARIF/PDF/CSV/JUnit/Markdown exports from qualified findings, machine plan/outcome envelopes; optionally read-only loopback MCP exposure; keep auto-submission/external execution disabled |
| Optional integration friction: Playwright MCP host dependency, explicit OAST base URL, external providers disabled, live WS capture depends on Playwright frames and is unverified, GraphQL introspection request prep manual | **Dependency-gated + minor runtime integration** | Live design/protocol docs/tests; no external provider use | P2: bounded CLI convenience for GraphQL introspection request prep + clearer diagnostics; keep optional dependencies explicit/honest |
| Qualification bookkeeping: 96 live approvals (95 consumed, 1 approved-unused), 24 specialized `AWAITING_APPROVAL` records, BL-02/BL-06 INCONCLUSIVE, mock-only soak | **Evidence/bookkeeping gap** | Qualification JSON; does not invalidate qualification but should be clarified | Assert every created approval is consumed or explicitly annotated unused with reason; sharpen negative control fixtures/verifiers; keep soak mode explicit |
| Unrestricted shell/LLM agents, external scanner auto-install, active browser DAST, unapproved gRPC/WS injection, external MCP auto-exec, auto report submission, cloud inventory without adapter, multi-tenant server | **Intentional governance restriction / rejected by architecture** | Matches AGENTS/live design and competitor unsafe patterns analysis | Do not implement incidentally; any change requires explicit design, safety review, enforcement tests, and architecture decision |

### Adoption dispositions from the reassessment

- **ADAPT (next bounded phase):** expand unfamiliar-app qualification harness;
  long-run soak/failure-injection campaign tooling; governed live protocol
  research design (GraphQL introspection convenience, gRPC/Protobuf descriptor
  and reflection/unary call design, WebSocket capture/active-probe policy);
  governed browser/session research depth (session profiles, approved
  login/reauth, origin-scoped profile import); selected read-only recon
  enhancements (richer static JS route/param extraction, bounded parameter
  mining/soft-404 calibration); response-differential robustness ideas
  (token-multiset introduced-content diff, endpoint volatility sampling) into
  deterministic verifier evidence; optional OAST scanner-origin calibration;
  redacted multi-format report exports/machine envelopes; local performance
  indexing/parallel-safe optimization.
- **ADAPT / RESEARCH (requires explicit design and scope decision):** active
  browser research workflows under approvals; live protocol probes beyond
  approval-bound read-only/loopback; source-assisted sink/route hypothesis
  seeding; supply-chain/OSINT/cloud discovery adapters; distributed/multi-tenant
  operation only if product requirements change.
- **REJECT / keep disabled:** unrestricted shell/LLM agent loops; external
  scanner/Kali auto-install; active browser DAST without explicit reviewed
  design; unapproved gRPC/WebSocket injection; external MCP auto-discovery/
  execution; auto report submission/notification exfiltration; LLM/keyword-only
  finding confirmation replacing deterministic verifiers; permissive scope/ROE
  defaults or prompt-only scope; copying competitor source/wordlists/skills/
  playbooks/corpora; default public OAST/external harvest; cloud credential
  inventory without authorized adapter design.
- **ALREADY_COVERED:** class-specific deterministic verifiers with baseline/
  control; send-time scope/pinned DNS/no-redirect/egress enforcement; controlled
  OAST token correlation/redaction; 53-class controlled qualification/Evidence;
  exact-execution governance/permits/approvals; loopback AUTH-05 session
  lifecycle; governed browser capture/replay differential; proof-based promotion/
  Critic/panel/report readiness; SQLite leases/fencing/checkpoints/recovery;
  atomic report/evidence handling. No competitor source was copied; all future
  items must be native Zetsu implementations preserving governance.

### Next-phase acceptance criteria (proposed, not yet executed)

1. **Black-box qualification:** new authored unfamiliar loopback scenarios cover
   the currently unexercised canonical classes (at least all read-only-authorable
   classes, then approval-bound/specialized classes) with positive + safe
   controls, 0 false-positive control confirmations, and documented per-class
   recall/precision; every workflow defect fixed with regression tests.
2. **Reliability:** multi-hour mock + governed-loopback campaign soak and
   failure-injection (crash/kill/restart/uncertain outcome) with clean growth,
   integrity, approval and recovery assertions; every qualification approval
   explicitly consumed or annotated unused; BL-02/BL-06 negative verdict clarity.
3. **Protocol/browser design:** explicit reviewed safety designs and enforcement
   tests for any live protocol probes and browser/session workflows; loopback
   positive/negative/approval/Evidence qualification before any non-loopback
   release; no weakening of existing policy gateway, permit issuer, effect
   authoriser, scope/allowlist, activation token, kill switch or Evidence store.
4. **Recon/verification/exports:** measurable lab recall/precision or endpoint/
   parameter improvements with strict sparsity/scrubbing; multi-format redacted
   exports from qualified drafts; no automatic submission or external egress.
5. **Onboarding gate:** after items 1–3, begin a small explicitly authorized
   controlled real-program pilot (read-only first) to measure external efficacy,
   false positives/negatives, latency and operator burden; external testing is
   out of scope for this assessment phase and any pilot requires separate
   authorization/scope.

## Capability convergence implementation status (2026-12-19, post-`c95233a`)

This section records the follow-on implementation mission that converted selected
reassessment priorities into native runtime integrations and practical
qualification. Full per-capability inventory and final dispositions:
`docs/architecture/competitor-capability-convergence-ledger.md`; batch/restart
state: `archive/development-history/development-notes/competitor-capability-convergence-progress.md`;
qualification evidence:
`reports/convergence-qualification-results.json` and
`docs/architecture/capability-convergence-qualification-report.md`.

### Completed convergence batches

- **Reports:** `report_formats.py` adds dependency-free PDF, SARIF 2.1.0, CSV and
  JUnit XML alongside existing Markdown/JSON/HTML; CLI `reports export` and
  dashboard `/report?download=` support all formats; new formats redact known
  secret patterns; HTML escaping and Markdown compatibility preserved.
  `tests/test_report_formats.py` + `tests/test_report_export.py`.
- **Recon inventory:** `recon_inventory.py` parses host/subdomain lists, DNS
  records (A/AAAA/CNAME/MX/NS/SRV/CAA/TXT; TXT values length-only), httpx
  JSON/JSONL and Nmap XML; auto-detected in `context import`; scope/policy
  filtered; creates encrypted Evidence, Assets/Applications/Features/Leads/
  relationships and triggers bounded research re-entry (no network; headers/body/
  query/TXT values withheld). `tests/test_recon_inventory.py`.
- **Protocol:** `protobuf_descriptor.py` decodes bounded binary
  FileDescriptorSet `.pb/.desc/.protoset/.pbset` into existing proto-analysis
  pipeline; `graphql_introspection.py` + `live graphql-introspect` provide
  prepare-only plan, approval-bound POST execution once, schema import, research
  re-entry and replay refusal; `graphql_protocol.py` validates exact standard
  introspection body without weakening mutation/read-only policy.
  `tests/test_protobuf_descriptor.py`, `tests/test_graphql_introspection.py`.
- **Differential robustness:** `response_differential.py` hash-only introduced-
  content token multiset + endpoint volatility sampling; integrated into governed
  replay diff Evidence. `tests/test_response_differential.py`,
  `tests/test_traffic_replay.py`.
- **Session import:** `session_import.py` + `live session-import` import
  researcher-owned browser cookie exports (Playwright/Chrome JSON or Netscape)
  into owner-only `0600` host-scoped Cookie header files with dot-boundary host
  filtering and out-of-scope/header-injection/symlink/overwrite refusal.
  `tests/test_session_import.py`.
- **Platform doctor:** `platform_health.py` + `environment doctor` inspect core
  and optional capabilities (crypto/SQLite/Evidence/DNS/OAST/browser MCP/report
  formats/local provider/GraphQL/descriptor), report missing dependency guidance
  and fail-closed external/disabled statuses with no network or secret output.
  `tests/test_platform_health.py`.
- **Verification/qualification:** `scripts/verify_engines.py` now **18/18** checks;
  new `scripts/run_convergence_qualification.py` runs **9/9** qualified local
  checks (including fresh two-app unfamiliar black-box qualification and committed
  53-class reference verification) in controlled loopback only with 0 failures;
  targeted new/related tests **140 tests OK**. Full-suite/release result is
  recorded in the final convergence report/progress entry.

### Remaining items after convergence

| Item | Classification | Evidence / exact position | Disposition |
|---|---|---|---|
| Live gRPC reflection/unary calls and active WebSocket injection/CSWSH | **Dependency/governance integration required** | Offline `.proto`/descriptor/WebSocket models and hypotheses complete; no live protocol transport/probe design or safety review | Not claimed; requires explicit reviewed transport/probe design and enforcement tests; keep offline + approved GraphQL introspection path |
| Real-time browser WebSocket frame capture | **Dependency integration required** | Persisted stream-event analysis works; real-time frame dependency on host Playwright MCP support unverified | Keep honest; qualify when host adapter exposes frames |
| External model-provider HTTP adapter/credential onboarding | **External configuration + policy required** | Model gateway/catalogue/assignment/telemetry/fallback/local deterministic provider work; external providers fail closed; no enabled HTTP provider adapter | Requires provider/privacy/credential review and explicit integration; platform doctor reports current status |
| External OSINT/cloud inventory | **Dependency/configuration required** | Local synthetic storage-policy observation only; no external lookup or credential adapter | Requires authorized adapter/credentials/privacy design; no fake external success |
| Non-canonical emerging candidates: JWT validation, TLS posture, subdomain takeover, supply-chain/SBOM, CRLF/email header, rate-limit/brute-force, HPP, full prototype-pollution verification | **Governance/taxonomy dependency required** | Tracked in `vulnerability-coverage-matrix.json`; canonical additions require DDR-02 APPROVER decision and dedicated verifier/transport design | Not accepted into this convergence batch; no duplicate taxonomy or false coverage claim |
| Active browser DAST/form submission, external scanner/Kali orchestration, unrestricted shell/LLM loops, external MCP auto-execution, auto report submission, permissive scope defaults, competitor corpus copying, cloud credential harvesting, incidental multi-tenant platform | **Intentional governance restriction / rejected** | AGENTS.md/live safety review; preserved unchanged through convergence | Remain rejected/restricted; do not fix incidentally; any future change needs separate explicit design/safety review |

### Next steps

1. Finalize and run the full regression/release gate after documentation updates
   (record exact result in convergence report/progress and final session report).
2. For future phases, prioritize only evidence-backed gaps that require explicit
   researcher/governance decisions: governed live protocol probe design, external
   provider/OSINT adapters, and DDR-02 candidate taxonomy/verifier proposals.
3. Preserve local-first single-node operation and the existing authority,
   approval, Evidence, Critic/Panel and researcher-submission boundaries.

## Final-completion addendum (2026-12-19)

Post-mission registry counts (validated by `scripts/architecture_registry.py --check`):
355 entries — implementation `COMPLETE=20 / PARTIAL=334 / MISSING=1`;
runtime `LOCAL_REAL_IMPLEMENTATION=222 / SYNTHETIC_OR_MOCK=122 / DISABLED=10 /
BLOCKED=1`; governance `APPROVED=353 / DEFERRED_BY_RESEARCHER=2`; operational
availability `ACTIVE=341 / DEFERRED_BY_APPROVED_DESIGN=4 /
INACTIVE_BY_APPROVED_DESIGN=3 / NOT_OPERATIONAL=7`. The only `MISSING` entry is
D06 (external black-box/authenticated/source-assisted intelligence) pending an
authorized external source/provider.

Closed in this mission (see [`final-completion-matrix.md`](final-completion-matrix.md)):

- **ADP-12 / EA04 program-page extraction**: rendered public program pages now
  extract stated permitted methods, required headers, prohibitions and bounded
  rules in addition to scope/rate/safe-harbour; draft policy emits stated rules
  and labels the conservative GET/HEAD fallback only when the page states none.
  External platform API onboarding remains deferred.
- **RWA03 / ADP-09 / RWA04 report reference research**: explicit governed generic
  public reference research via DDR-03-sanitized `PublicWebResearchProvider`,
  stored as advisory library entries with URL/trust/quality metadata, escaped in
  draft markdown and clearly marked never-Evidence; exposed as
  `reference_research` in reporting workflow and OpenCode `report_manage draft`.
  Engagement-specific external research still requires DDR-03 approval.
- **HE04 structured advisory reviewer**: the IndependentReviewAgent now runs a
  contract-validated structured advisory review consumed/persisted in
  `feature_review_contexts.independent_review_json`, emitting
  completion/rejection events; unsafe/ungrounded/authority-bearing output is
  rejected without changing the deterministic checkpoint outcome. Semantic
  external-model review remains gated by ADP-06/A12.
- **RA20 synthesis**: cross-agent correlation now triggers during adaptive
  reassessment on significant discoveries/conflicts as well as at finalize, with
  correlation-fingerprint dedupe/replay safety and explicit `force` snapshots;
  advisory-only and non-voting behavior unchanged.

Remaining external/governance dependencies are unchanged in substance: DDR-03
engagement-specific research activation; ADP-06/A12 external model provider
selection/custody/privacy approval; RA11/ADP-04 real IMAP credentials/auth method/
folder-filter/custody approval; R24/G10 cloud/OSINT providers; ADP-12 external
platform API automation and ADP-13 submission credentials; RWA09 detailed
report-writing agent design (researcher-deferred); optional host browser MCP/OAST
configuration; and DDR-07 residual ownership-intelligence/autonomous
minimum-harm planning design scope.
