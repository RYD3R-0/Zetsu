# Zetsu — Comprehensive Web Vulnerability Coverage, Operational Capability Completion & Production Readiness

**Phase:** Comprehensive web vulnerability coverage and operational capability completion  
**Report date:** 2026-12-18  
**Starting commit:** `08873b35df9b44f57bfb3caaf53777ff6a2cb559` (`main`, clean, 3 commits ahead of `origin/main`)  
**Implementation commit:** `64587c6` (full implementation, coverage artifacts and report; report-finalization commit follows on `main`)  
**Explicit exclusion:** The 3D Case Board was not modified, redesigned, expanded, benchmarked, or used as a distraction in this phase.

---

## A. Executive Summary

### Engineering outcomes

This phase materially advanced Zetsu from the prior verified state (`08873b3`) by closing four concrete operational gaps and adding the missing comprehensive coverage audit:

1. **Comprehensive vulnerability-universe coverage matrix**
   - Added `src/research_core/vulnerability_coverage.py` and generated the checked-in artifacts:
     - `reports/vulnerability-coverage-matrix.json`
     - `reports/vulnerability-coverage-matrix.md`
   - The matrix maps all **53 canonical Zetsu subclasses** across **7 canonical families** to CWE, OWASP WSTG, ASVS, OWASP API Security Top 10, CAPEC and the four competitor-reference patterns, and adds **13 explicitly non-canonical universe candidates** covering classes/subclasses not yet in the approved taxonomy (for example prototype pollution, JWT validation weakness, rate-limit/brute-force, CRLF/email header injection, GraphQL abuse, TLS posture, subdomain takeover, WebSocket authentication, HTTP parameter pollution, dependency/supply chain and path normalization).
   - Every entry records discovery, investigation, governed test execution, evidence collection, independent verification, reportability, attack surfaces, root causes, controls, false-positive risks, safety classification, implementation paths, test evidence, remaining gap, acceptance criteria and an explicit support state. Candidate entries remain clearly non-canonical pending DDR-02 governance.
   - Added `zetsu vulnerability-coverage` and `scripts/generate_vulnerability_coverage.py --check`.

2. **Governed browser DOM XSS path (`INJ-03`)**
   - Added a bounded read-only `dom_probe` operation to `McpBrowserAdapter` using only `browser_navigate`, `browser_snapshot`, `browser_evaluate` and optional `browser_console_messages` in one browser session.
   - Added `src/research_core/browser_dom_attempt.py` (`BrowserDomAttemptService`) with stored canary/marker claim binding, ACTIVE Engagement/reviewed policy/scope/rate/kill-switch checks, loopback-lab opt-in, encrypted `BROWSER_DOM_OBSERVATION` Evidence, attempt/hypothesis binding, Evidence mapping and deterministic `INJ-03` verification.
   - Added CLI access through `zetsu live dom-probe` and real Playwright MCP acceptance tests proving an `innerHTML` sink is **VULNERABLE** and a `textContent` sink is **NOT_VULNERABLE**.

3. **Governed AUTH-05 session lifecycle**
   - Added `src/research_core/session_lifecycle.py` (`SessionLifecycleService`): pre-auth GET → approval-bound login POST → authenticated GET → approval-bound logout POST → post-logout GET, all through `execute_live_request` with exact operation-bound approvals consumed at the transport effect boundary.
   - Raw cookie/Set-Cookie values remain only in process memory; the `AUTH-05` Evidence projection records only SHA-256 session references and a status-only response marker. The deterministic AUTH-05 verifier now consumes those references to detect session fixation and failure to revoke.
   - Loopback-lab tests cover secure rotation/revocation, fixation, unrevoked logout, approval non-replay, credential non-persistence in Evidence, kill-switch refusal and non-loopback refusal.

4. **Governed loopback stateful business-logic and race/concurrency execution**
   - Added `src/research_core/scenario_runner.py` (`ScenarioExecutionService`): ordered multi-step scenarios (up to 20 steps) and bounded concurrent groups (2–4 identical state-changing operations) against one loopback origin.
   - Every state-changing step requires its own exact researcher approval; a prepared step carries a distinct non-secret `X-Zetsu-Scenario-Step` header in its fingerprint so two concurrent identical-body requests are two approved operations rather than a replayed approval.
   - Uncertain outcomes stop later steps as `RECOVERY_REQUIRED`; no retry occurs. Deterministic `BL-01`/`BL-03`/`BL-06` verifiers consume encrypted Evidence; the race verifier now uses live `request_body_sha256` as credential-safe operation equivalence material.
   - Loopback tests prove vulnerable concurrent double-redemption is **VULNERABLE**, serialized one-time redemption is **NOT_VULNERABLE**, missing approval sends nothing, approval replay does not resend, different concurrent operations are refused, and workflow-step bypass is confirmed.

5. **Approval-bound OAST-assisted XXE request-body workflow**
   - Added `src/research_core/oast_body_probe.py` (`XxeOastBodyService`): `prepare` issues one OAST token, builds a fixed inert XML external-entity document, creates a pending approval bound to the exact POST body digest and sends nothing; `execute` dispatches once after approval, waits for a bounded callback, validates token/Engagement/callback Evidence and asks the deterministic `SRF-02` verifier to decide.
   - Tests prove vulnerable XML parsing with a correlated callback is **VULNERABLE**, a safe endpoint without callback is **NOT_VULNERABLE**, no approval sends nothing, replay refuses, and non-loopback destinations refuse.

### Final readiness assessment

**Verdict: PARTIALLY READY — materially advanced.**

Zetsu is ready for controlled local-lab and authorized, reviewed policy-gated engagements using the existing live path plus the new explicit loopback-lab workflows. It is **not** yet a full-coverage or universally capable web security platform: active browser DAST, stored-XSS live testing, clickjacking/request-smuggling/INJ-10 primitives, live GraphQL/WebSocket execution, cloud-provider inventory, non-loopback release of the new loopback workflows, and live testing for 18 partial canonical classes and 13 non-canonical candidates remain open and are recorded explicitly in the coverage matrix.

---

## B. Starting Repository State

Revalidated at phase start:

- **Branch:** `main`
- **Initial HEAD:** `08873b35df9b44f57bfb3caaf53777ff6a2cb559` (`Record final verification results in capability acquisition report`)
- **Previous milestone commits:** `2087f33` (wordlist/OAST preservation), `3554c85` (OAST-backed live SSRF + soft-404 calibration), `08873b3` (report finalization); 3 commits ahead of `origin/main`.
- **Working tree at start:** clean.
- **Baseline full suite:** `./scripts/test.sh` → **Ran 2,532 tests in 717.090s (290 jobs, 4 workers) — OK (skipped=1)**.
- **Previous report read:** `reports/competitor-capability-acquisition-final-report.md`.
- **Registry baseline:** 353 entries; 20 complete / 332 partial / 1 missing; runtime 211 local real / 130 synthetic-mock / 11 disabled / 1 blocked.
- **Preservation:** previous commits were not reset, rewritten, or pushed; all new work was added on top of `08873b3`.

Workspace and environment:

- Python 3.12.3; Node v22.23.1; real Playwright MCP server available at the host-declared path used by existing discovery (`/home/ryder/.local/share/playwright-mcp/node_modules/@playwright/mcp/cli.js`); no external target was contacted.
- All practical tests used loopback HTTP servers and in-process OAST receivers only.

---

## C. Comprehensive Vulnerability Taxonomy

### External classification inputs

The universe matrix is mapped against:

- MITRE CWE identifiers (76 distinct CWE references across the canonical entries in the generated matrix).
- OWASP WSTG v4.2 categories/test IDs (51 distinct WSTG references; full 12-category framework catalog).
- OWASP ASVS v4.0.3 chapters (all 14 chapters catalogued; 9 distinct chapter mappings on canonical entries).
- OWASP API Security Top 10:2023 (all 10 items catalogued and mapped; 7 distinct API refs on canonical entries).
- CAPEC attack patterns (44 distinct CAPEC references).
- Competitor observations from Xalgorix, Vigolium, RedAmon and AgntX-Hunter (per-family reference patterns in both JSON and Markdown matrix).

### Zetsu canonical taxonomy mapping

Zetsu's canonical 53 classes remain authoritative across the seven families:

- `AUTH` (7): AUTH-01 … AUTH-07
- `AZ` (7): AZ-01 … AZ-07
- `INJ` (10): INJ-01 … INJ-10
- `SRF` (7): SRF-01 … SRF-07
- `BRW` (9): BRW-01 … BRW-09
- `BL` (6): BL-01 … BL-06
- `MIS` (7): MIS-01 … MIS-07

Each canonical subclass is also mapped to the existing multidimensional taxonomy dimensions (attack surfaces, root causes and expected impacts from `FAMILY_RELATIONS`) and external references. API remains an attack surface/domain (`SURF-API-REST`, `SURF-API-GRAPHQL`, `SURF-API-WORKFLOW`), never a substitute for a vulnerability family.

### Newly identified classes/subclasses and deduplication decisions

Thirteen universe-only candidates were added to the matrix **without** adding canonical taxonomy IDs:

| Universe candidate | Canonical mapping decision | State | Governance |
|---|---|---|---|
| `CAND-PROTOTYPE-POLLUTION` | Related to INJ-10; no canonical subclass yet | DISCOVERY_ONLY | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-JWT-WEAKNESS` | Related to AUTH-01/AUTH-06; credential-safe verifier needed | DISCOVERY_ONLY | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-RATE-LIMIT-BRUTE-FORCE` | Related to AUTH-01/AUTH-04; bounded testing prohibited without review | DISABLED_BY_APPROVED_DESIGN | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-CRLF-RESPONSE-SPLITTING` | Related to BRW-06/INJ-10; encoding differential absent | DISCOVERY_ONLY | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-EMAIL-HEADER-INJECTION` | Related to BRW-06/INJ-10; external mailbox disabled | DISABLED_BY_APPROVED_DESIGN | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-GRAPHQL-ABUSE` | Overlaps AZ-01/AZ-02/AZ-07; offline GraphQL fixtures exist | PARTIAL | CANDIDATE_OVERLAP_EXISTING_CLASSES |
| `CAND-INSECURE-TLS` | Related to MIS-04/MIS-01; no native TLS probe | NOT_SUPPORTED | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-SUBDOMAIN-TAKEOVER` | Related to MIS-03/BRW-06; no DNS intelligence | NOT_SUPPORTED | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-SECRET-EXPOSURE` | Overlaps MIS-01/MIS-05; scrubber exists, validator absent | PARTIAL | CANDIDATE_OVERLAP_EXISTING_CLASSES |
| `CAND-WEBSOCKET-AUTH` | Overlaps AUTH-01/AZ-02/BRW-02; no WS transport | NOT_SUPPORTED | CANDIDATE_OVERLAP_EXISTING_CLASSES |
| `CAND-HTTP-PARAM-POLLUTION` | Related to INJ-04/INJ-10/BRW-06; no canonical verifier | NOT_SUPPORTED | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-DEPENDENCY-SUPPLY-CHAIN` | Related to MIS-03; no SBOM/dependency observer | NOT_SUPPORTED | PROPOSED_CANDIDATE_PENDING_DDR02 |
| `CAND-PATH-NORMALIZATION-BYPASS` | Overlaps BRW-06/SRF-03; only simple traversal live | PARTIAL | CANDIDATE_OVERLAP_EXISTING_CLASSES |

Deduplication decisions:

- GraphQL, WebSocket, API versioning, pagination and rate-limit issues are mapped as surfaces/conditions or candidate overlaps rather than being added as duplicate vulnerability families.
- Prototype pollution, JWT weakness, CRLF/email header injection, HTTP parameter pollution, TLS, subdomain takeover, secret exposure and supply-chain weakness are recorded as candidate gaps; none is silently treated as canonical.
- The matrix does not blindly import generic CWE entries; only web-testing-relevant classes/subclasses and meaningful candidate gaps are recorded.

### Approval and governance

- No canonical identifier was added, renamed, repurposed, or deprecated in this phase. DDR-02's append-only, APPROVER-gated taxonomy governance remains intact.
- Universe-only entries are marked `canonical: false`, `source_kind: UNIVERSE_CANDIDATE_NOT_CANONICAL`, with a governance status; they are excluded from canonical denominators and operational production counts.
- `scripts/generate_vulnerability_coverage.py --check` and `tests/test_vulnerability_coverage.py` assert that checked-in artifacts match the generator and that non-canonical candidates cannot be counted as canonical classes.

### Known coverage boundaries

- The matrix is a coverage map, not a claim of universal detection.
- `FULLY_OPERATIONAL` is currently **0/53**; every live path has documented restrictions (read-only sweep limits, loopback-lab-only or explicit-approval limits, dependency on host browser/OAST configuration, etc.).
- `MOCK_OR_SYNTHETIC_ONLY` is **0/53** in the canonical matrix because deterministic verifiers/observation paths exist; synthetic fixtures remain test/runtime components but are not counted as live production capability.
- No canonical class is marked `NOT_APPLICABLE` or `NOT_SUPPORTED`; the canonical gaps are represented honestly as `PARTIAL`, `DISCOVERY_ONLY`, or `UNREPRESENTABLE`, while unsupported/disabled universe candidates carry `NOT_SUPPORTED`/`DISABLED_BY_APPROVED_DESIGN`.

---

## D. Complete Vulnerability Coverage Matrix

Artifacts:

- Machine-readable: `reports/vulnerability-coverage-matrix.json` (schema version 1.0, taxonomy version 1, generated by `research_core.vulnerability_coverage.build_universe`).
- Human-readable: `reports/vulnerability-coverage-matrix.md` (summary, framework coverage tables, 53-row canonical class matrix, universe-only candidate table).

Every canonical row/entry contains:

- Canonical ID, family, name/description, external references (CWE/WSTG/ASVS/API/CAPEC).
- Attack surfaces, root causes, expected impacts, required context, testing methodology, required verifier, safety classification.
- Discovery, investigation, governed test execution, evidence collection, independent verification, reportability.
- Positive controls, negative controls, expected false-positive risks.
- Competitor reference patterns.
- Actual implementation paths and test evidence paths.
- Runtime readiness (declared readiness/runtime, verifier present, live enabled).
- Completion support state, support-state reason, remaining gap, acceptance criteria.

Canonical support-state summary (**denominator 53**):

| State | Count | Canonical classes |
|---|---:|---|
| `FULLY_OPERATIONAL` | 0 | — |
| `OPERATIONAL_WITH_RESTRICTIONS` | 30 | AUTH-01, AUTH-05, AZ-01, AZ-02, AZ-04, AZ-06, INJ-01, INJ-03, INJ-04, INJ-05, INJ-06, INJ-07, INJ-08, INJ-09, SRF-01, SRF-02, SRF-03, SRF-05, BRW-02, BRW-04, BRW-06, BRW-07, BRW-08, BL-01, BL-02, BL-03, BL-06, MIS-02, MIS-04, MIS-05 |
| `PARTIAL` | 18 | AUTH-02, AUTH-03, AUTH-04, AUTH-06, AUTH-07, AZ-03, AZ-05, AZ-07, INJ-02, SRF-04, SRF-06, SRF-07, BRW-01, BRW-09, BL-04, BL-05, MIS-06, MIS-07 |
| `DISCOVERY_ONLY` | 2 | MIS-01, MIS-03 |
| `VERIFICATION_ONLY` | 0 | — |
| `MOCK_OR_SYNTHETIC_ONLY` | 0 | — |
| `DISCONNECTED` | 0 | — |
| `DISABLED_BY_APPROVED_DESIGN` | 0 | — |
| `UNREPRESENTABLE` | 3 | INJ-10, BRW-03, BRW-05 |
| `NOT_SUPPORTED` | 0 | — |
| `NOT_APPLICABLE` | 0 | — |

All-universe support-state summary (**66 entries = 53 canonical + 13 non-canonical candidates**):

| State | Canonical | All entries |
|---|---:|---:|
| `FULLY_OPERATIONAL` | 0 | 0 |
| `OPERATIONAL_WITH_RESTRICTIONS` | 30 | 30 |
| `PARTIAL` | 18 | 21 |
| `DISCOVERY_ONLY` | 2 | 5 |
| `VERIFICATION_ONLY` | 0 | 0 |
| `MOCK_OR_SYNTHETIC_ONLY` | 0 | 0 |
| `DISCONNECTED` | 0 | 0 |
| `DISABLED_BY_APPROVED_DESIGN` | 0 | 2 |
| `UNREPRESENTABLE` | 3 | 3 |
| `NOT_SUPPORTED` | 0 | 5 |
| `NOT_APPLICABLE` | 0 | 0 |

Operational entries counted by the matrix (`FULLY_OPERATIONAL` + `OPERATIONAL_WITH_RESTRICTIONS`): **30**. The 18 `PARTIAL` canonical classes all have deterministic verifiers/claim-scope support or fixture/observation coverage but lack a governed live execution path; they are not counted as production-capable.

---

## E. Browser and DOM Capabilities

### Runtime and integration

- Existing `McpStdioClient`/`McpBrowserAdapter` uses a real host-discovered Playwright MCP server over stdio. No hardcoded model/provider/path was added to product logic; host discovery supplies the command.
- Added `McpBrowserAdapter.execute(operation="dom_probe")` → `_dom_probe`:
  - Validates absolute http(s) URLs and a strict canary identifier, builds the canary read expression with `dom_xss_verification.read_canary_expression` (caller-supplied code is not evaluated).
  - Uses one MCP client session for both navigations: inert payload URL → snapshot + `browser_evaluate`; benign baseline URL → snapshot + `browser_evaluate`; optional console capture.
  - Refuses absent read-only tools; never invokes `browser_run_code_unsafe` or form submission.
- Added `BrowserDomAttemptService` (`src/research_core/browser_dom_attempt.py`):
  - Requires an ACTIVE policy-approved Engagement, approved Engagement policy, inactive global kill switch, stored `INJ-03` DOM claim with valid canary/marker, concrete GET endpoint bound to feature Evidence, active scope rule match, reviewed program policy `authorise`, destination validation and explicit `local_lab=True` for loopback.
  - Destination validation is currently **loopback-lab only** because browser MCP navigation does not use the pinned live resolver; metadata/link-local/multicast/reserved addresses remain refused.
  - Stores two encrypted `BROWSER_DOM_OBSERVATION` Evidence records (payload and benign variation) with Engagement/hypothesis/attempt/canary/marker binding, rendered snapshot, canary reads, console excerpt and untrusted-target-output metadata.
  - `claim_integrity.map_attempt_evidence` validates browser Evidence source, Engagement, attempt, endpoint/method, marker containment and canary equality before assigning baseline/alternate roles.
  - `claim_integrity.dom_xss_live_identity` gates the DOM live scope separately from the 23-class read-only sweep registry, preserving precision-matrix invariants.
  - `class_verifiers.verify_dom_xss` and existing `verification._verify_dom_xss_claim` consume the rendered observation; `evaluate_attempt_adequacy` also recognizes DOM live scopes.
- CLI: `zetsu live dom-probe <engagement> --hypothesis-id ... --attempt-id ... --local-lab` with host browser discovery; `--query-param` configures the inert marker parameter.

### Verification and tests

- Pure verifier tests in `tests/test_dom_xss_verification.py` cover canary execution, text-sink non-execution, source text in a text node vs real element, pre-existing canary baseline, markup-without-execution, invalid canary/snapshot.
- New `tests/test_browser_dom_attempt.py` (8 tests, ~6.6s on host) covers:
  - fake-browser positive confirmation with encrypted Evidence and complete mapping;
  - safe text-sink negative result;
  - loopback requiring explicit local-lab (browser not called);
  - kill-switch refusal before browser call;
  - marker tampering refusal;
  - attempt binding and wrong-attempt rejection;
  - central verification dispatch reaching the DOM verifier;
  - real Playwright MCP tests: `innerHTML` sink → `VULNERABLE`, `textContent` sink → `NOT_VULNERABLE` (skipped honestly only if the host browser server is unavailable).

### Limitations

- No active browser DAST, no form submission, no multi-step browser interaction, no arbitrary caller script, no `browser_run_code_unsafe` in the DOM path.
- No full JavaScript source-to-sink data-flow engine; DOM XSS is confirmed by controlled rendered execution of an inert payload, not by static taint analysis.
- Browser route/SPA discovery remains limited to existing read-only recon capture; no active authenticated form-driven browser crawl was added.
- Clickjacking (`BRW-03`) and client-side data-flow (`INJ-10`) remain unrepresentable without a framing/embedding verifier or a source-to-sink model.

---

## F. AUTH-05 Completion

### Behavior and identity boundaries

- `SessionLifecycleService` (`src/research_core/session_lifecycle.py`) sequences:
  1. pre-auth GET to the protected URL (records Evidence and captures any pre-auth Set-Cookie in memory);
  2. approval-prepare login POST (pending approval bound to exact method/URL/purpose/headers/body/rollback plan; no network request until approved);
  3. `complete_login` after researcher approval: one dispatch, in-memory cookie jar update, authenticated GET with the session cookie;
  4. approval-prepare logout POST with the authenticated cookie (separate pending approval);
  5. `complete_logout` after researcher approval: logout dispatch + post-logout GET using the old credential; deterministic AUTH-05 verifier decides rotation/revocation.
- Every request goes through `execute_live_request` with ACTIVE Engagement, approved policy, reviewed program policy, active scope, allowlist, activation token, single-use permit and effect-bound approval. The workflow is loopback-lab only in this release.
- Evidence projection (`execution._project_exchange(..., projection="AUTH-05")`) retains only SHA-256 session references (`request.session_ref` / `response.session_ref_after`) and a status-only body marker (`[auth response omitted]` when 2xx). Raw Cookie/Set-Cookie values are never persisted in Evidence, execution operation records, logs, or exports; the transport's existing header redaction remains unchanged.
- The AUTH-05 verifier (`access_verifiers.verify_session_management`) now compares session references across pre-auth/login responses for rotation/fixation and across logout/post-logout requests for revocation, while preserving backward compatibility with older cookie-only fixture recordings.

### Tests and results

`tests/test_session_lifecycle.py` (6 tests, ~2.1s):

| Test | Result |
|---|---|
| Rotated and revoked secure server | `NOT_VULNERABLE`; 5 Evidence records; no raw cookie values in Evidence/metadata |
| Pre-auth token reused as session (fixation) | `VULNERABLE`, reason confirms non-rotation |
| Logout does not revoke session | `VULNERABLE`, reason confirms signed-out session returned protected content |
| Reusing/re-invoking after completed login | refused by state check; no duplicate POST |
| Non-loopback URLs | refused before any request |
| Global kill switch | refused before any request |

### Limitations

- Loopback-lab only; non-loopback release needs a safety review and resolver-aware browser/HTTP handling.
- Cookie-based session login/logout is automated; MFA/SSO/browser session storage/expiry timing are not automated in the lifecycle workflow.
- Workflow state and raw cookie remain in process memory between `start`/`complete_login`/`complete_logout`; a process restart fails closed rather than persisting credentials.
- A full generic login flow parser (CSRF tokens, multi-step forms, JSON/API login variants) is not implemented; the caller supplies exact login/logout bodies and headers.

---

## G. Business-Logic Investigation

### Workflow and scenario model

- Existing deterministic `StatefulMockDomain` and `LabEffectExecutor` remain the lab control-plane foundation for synthetic workflow/file state, approval-bound effect execution, reset/read-back verification, no-replay and kill switch.
- New `ScenarioExecutionService` (`src/research_core/scenario_runner.py`) adds a generic, application-adaptable governed loopback scenario runner:
  - Explicit steps: stable step id, method, URL, purpose, body, headers, recovery plan.
  - Preconditions/validation: ACTIVE Engagement, approved policy, kill switch inactive, loopback-only same-origin URLs, 1–20 steps, duplicate step-id rejection, framing/Host header refusal, state-changing steps require a recovery plan.
  - `prepare()` creates exact pending approvals for state-changing steps and sends nothing; read-only steps are not sent during prepare.
  - `execute()` requires an exact approval id for every state-changing step before dispatching any step; refusal sends nothing.
  - Ordered execution stops on refusal/uncertainty; uncertain state-changing outcomes become `RECOVERY_REQUIRED` and no retry occurs.
  - Deterministic verifiers (`BL-01` workflow bypass, `BL-03` race, `BL-06` state-transition) consume encrypted exchange Evidence.

### Tests and results

`tests/test_scenario_runner.py` (7 tests, ~1.9s):

- Concurrent double redemption with same body → `BL-03 VULNERABLE` from two encrypted Evidence exchanges.
- Serialized one-time redemption → `BL-03 NOT_VULNERABLE` (second request 409).
- Missing approval → `ScenarioRefused` before any request.
- Replayed approvals → incomplete/blocked, no new requests.
- Approved later workflow step without predecessor → `BL-01 VULNERABLE`.
- Non-loopback scenario → refused.
- Concurrent group with differing operations → refused before sending.

### Limitations

- Loopback-lab only, bounded to 20 steps and 2–4 identical concurrent operations; no arbitrary application workflow DSL or durable cross-process scenario checkpoint yet.
- Scenario service has Python/API and tests; a dedicated CLI scenario subcommand was not added in this phase (coverage inspection and DOM probe have CLI entries).
- The generic engine takes researcher-supplied steps; it does not infer business rules from application semantics automatically.

---

## H. Race and Concurrency Investigation

### Scheduling, coordination and controls

- `ScenarioExecutionService.execute(..., concurrent_group=[...])` runs a bounded group (2–4 steps) through `ThreadPoolExecutor(max_workers=len(group))`.
- All group steps must share identical method, URL and body; each step has a distinct non-secret `X-Zetsu-Scenario-Step` header included in its prepared approval fingerprint. Therefore each concurrent request requires its own exact researcher approval and cannot be produced by replaying one approval.
- Concurrency count is bounded; no high-volume blaster, retry, or automatic loop exists. Exceptions during grouped execution are recorded as `RECOVERY_REQUIRED`, and later steps are not dispatched.
- Evidence is correlated by step/operation id; the race verifier (`access_verifiers.verify_race_condition`) compares successful results and uses either raw request body (mock/fixture) or credential-safe `request_body_sha256` (live Evidence) to establish same-operation equivalence, returning `INCONCLUSIVE` for different operations and idempotent identical results as `NOT_VULNERABLE`.

### Tests and results

- Positive: two concurrent loopback redemptions both return 200 with distinct slot bodies → `BL-03 VULNERABLE` (2 Evidence records).
- Negative control: serialized one-time redemption returns 200 then 409 → `BL-03 NOT_VULNERABLE`.
- Approval/replay/refusal tests as listed in Section G.

### Limitations

- No deterministic single-packet/start-barrier HTTP/2 primitive; loopback threading provides overlap but timing remains subject to OS scheduling.
- No timing-anomaly classification beyond deterministic verifier behavior; transient network errors/uncertain state changes fail closed with `RECOVERY_REQUIRED`.
- Cancellation hooks exist in the execution engine for individual operations, but the scenario service does not yet expose a scenario-level cancel/resume CLI; durable scenario checkpoints across processes are not implemented.

---

## I. Vulnerability-Class Implementation Changes

| Area | Repository paths | Implementation and verification evidence |
|---|---|---|
| Coverage universe & matrix | `src/research_core/vulnerability_coverage.py`, `scripts/generate_vulnerability_coverage.py`, `reports/vulnerability-coverage-matrix.json`, `.md`, `tests/test_vulnerability_coverage.py` | 53 canonical + 13 candidates, 7 canonical families, 5 framework catalogs, explicit support states, required fields, noncanonical candidate exclusion, artifact sync check and CLI test |
| DOM XSS `INJ-03` | `src/research_core/adapters.py` (`dom_probe`), `browser_dom_attempt.py`, `dom_xss_verification.py`, `claim_integrity.py` (`dom_xss_live_identity`, `dom_xss_claim_scope`, browser Evidence mapping), `class_verifiers.py` (`verify_dom_xss`), `execution.py`/`cli.py` wiring | Real Playwright positive/negative tests; stored canary/marker; encrypted Evidence; verifier dispatch; loopback opt-in; kill switch/marker tampering/attempt binding tests |
| AUTH-05 session lifecycle | `session_lifecycle.py`, `execution.py` (`AUTH-05` projection + session refs), `live_runtime.py` (`ObservingLiveRuntime`), `live_stack.py`/`live_request.py` response observer, `access_verifiers.py` | Approval-bound login/logout, hashed session refs in Evidence, fixation/logout/rotation verdicts, credential non-persistence, loopback/kill-switch refusals (6 tests) |
| Stateful/concurrent scenarios `BL-01/02/03/04/06` | `scenario_runner.py`, `access_verifiers.py` (live body-digest race equivalence), `stateful_mock.py`, `effect_execution.py` | Per-step approvals, bounded concurrency, recovery/unretried semantics, vulnerable/safe race and workflow bypass tests (7 tests) |
| XXE OAST body `SRF-02` | `oast_body_probe.py`, `live_runtime.py` (`request_body_declares_xml_entity`), `class_verifiers.py` (`verify_xxe` recognizes metadata flag), `oast.py` | Approval-bound XML POST, OAST token/callback Evidence correlation, positive/negative lab tests, replay/missing approval/non-loopback refusals (5 tests) |
| CLI additions | `cli.py` | `zetsu vulnerability-coverage [--format json|markdown] [--output ...]`; `zetsu live dom-probe ...`; existing `live request`/`live hunt`/`oast` unchanged |
| Registry/docs | `architecture_registry.py`, `architecture-requirement-registry.json`, phase10 ledger/inventory, `live-capability-design-and-review.md`, `ZETSU_v1.0_ARCHITECTURE.md`, `README.md`, `remaining-work-analysis.md`, `AGENTS.md`, `scripts/verify_engines.py` | Registry 355 entries, truthful availability for CLS-XSS/INJ/XXE/BRW/TRAV/MIS/CACHE + new CLS-AUTH-SESSION/BUSINESS, live review checklist, 13/13 engine checks |

Class support changes (canonical):

- `INJ-03`: `VERIFICATION_ONLY`/disconnected → **`OPERATIONAL_WITH_RESTRICTIONS`** (governed loopback browser DOM probe; configurable `dom_probe`; encrypted Evidence; deterministic verifier and central dispatch).
- `AUTH-05`: `MOCK_OR_SYNTHETIC_ONLY` → **`OPERATIONAL_WITH_RESTRICTIONS`** (governed loopback session lifecycle).
- `SRF-02`: `VERIFICATION_ONLY`/partial → **`OPERATIONAL_WITH_RESTRICTIONS`** (approved OAST body workflow).
- `BL-01`, `BL-02`, `BL-03`, `BL-06`: mock/single-request only → **`OPERATIONAL_WITH_RESTRICTIONS`** (governed loopback scenario/race runner).
- Other live read-only classes remain operational with restrictions as before; no class was claimed `FULLY_OPERATIONAL`.

---

## J. XXE and OAST

### Implemented capability

- Preserved `OastService` receiver/token/callback/Evidence behavior and `SRF-01` OAST-backed read-only SSRF live class from the prior phase.
- Added `XxeOastBodyService` (`oast_body_probe.py`):
  - `build_xxe_payload(callback_url)` creates a fixed inert XML document with `<!ENTITY xxe SYSTEM "callback_url">`.
  - `prepare()` requires ACTIVE approved Engagement, loopback-lab URL, recovery plan, explicit OAST base URL/receiver; issues one bounded-TTL token, builds payload, calls `execute_live_request` POST without approval and verifies a pending approval bound to the body digest exists; sends nothing.
  - `execute(prepared_id, approval_id)` validates Engagement/token/body digest, dispatches once with approval through `execute_live_request` under `SRF-02` Evidence projection, waits for callback with bounded timeout, verifies callback Engagement/token/type/Evidence ownership, and passes correlated callback mapping + execution Evidence to deterministic `SRF-02` verifier.
  - `verify_xxe` confirms only when a recorded request declared an XML entity (literal or non-secret `request_body_declares_xml_entity` flag) and a correlated OAST callback or file-signature evidence exists; otherwise returns `NOT_VULNERABLE`/`INCONCLUSIVE`.
- Safety gates: exact operation-bound approval for the state-changing POST, single-use permit/approval consumption, no replay, loopback-only, kill switch, explicit OAST receiver; the read-only sweep still sends no XML bodies.

### Tests and results

`tests/test_oast_body_probe.py` (5 tests, ~3.1s):

- Approved XML POST to vulnerable loopback parser → callback received/correlated → `VULNERABLE`, 2 Evidence records (`RUNTIME_EXCHANGE` + `OAST_CALLBACK`), execution Evidence carries only metadata flag and no raw `<!ENTITY` body.
- Safe endpoint without callback → `NOT_VULNERABLE`, 1 Evidence record.
- Prepare sends nothing; replay of prepared id after execution refused.
- Missing approval refused without sending.
- Non-loopback destination refused.

Existing regression tests (`tests/test_live_oast.py`, `tests/test_class_verifiers.py`, `tests/test_precision_matrix.py`) continue to cover SRF-01 and callback verifier correlation; precision matrix remains 34 seeds / 34 controls with 0 false positives.

### Remaining gaps

- No automatic read-only-sweep XML probing; each XXE body test requires exact researcher approval.
- Body workflow state (`prepared_id` token) is in process memory; cross-process resume/CLI exposure is not implemented.
- Callback receipt proves a request arrived and correlates to the probe/token; it does not independently prove remote exploit attribution beyond that correlation scope.
- Non-loopback XML testing requires a safety-review update.

---

## K. Competitor-Assisted Engineering

The previous phase's four-project assessment (`reports/competitor-capability-acquisition-final-report.md`) remained the source of reference patterns; no new competitor code was copied into Zetsu and no new dependency or license obligation was introduced.

How the references informed this phase's native implementations:

- **Browser/DOM:** Vigolium's browser/DOM confirmation modules and Xalgorix's browser route/confirmation workflow identified the missing linkage between a rendered-page verifier and a governed execution attempt. Zetsu implemented its own `dom_probe` adapter operation and governed attempt/Evidence/verifier service natively; no Rod/Playwright wrapper code was copied.
- **AUTH-05:** Xalgorix session/auth tests and RedAmon's capture/session-profile handling informed the emphasis on rotation, revocation, and credential separation. Zetsu implemented an original approval-bound lifecycle service using its own `execute_live_request`, hash-only Evidence projection and truth table; no session token/credential capture code was reused.
- **Business logic/race:** Vigolium's differential/race modules and RedAmon's replay prompts, plus Xalgorix's ledger/agent planning, confirmed the need for bounded, reproducible stateful/concurrent operations with distinct-evidence correlation. Zetsu implemented a new per-step-approved loopback scenario runner and extended its existing deterministic verifiers rather than adopting a competitor harness.
- **XXE/OAST:** Xalgorix's `verify_xxe`/OOOB patterns, Vigolium's OAST/XXE modules and RedAmon's capture/replay patterns informed the approval-bound XML-body flow built on Zetsu's own `OastService` and `execute_live_request`; the existing SRF-01 OAST path was preserved unchanged.

Licensing/attribution: no third-party code, skill corpus or wordlist was copied; implementation choices are original Zetsu code documented here. The prior report's unresolved-provenance/compliance cautions remain in force for all four reference projects.

---

## L. Before-and-After Capability Matrix

| Capability | Before this phase | After this phase | Actual execution path | Evidence / tests | Remaining limitation |
|---|---|---|---|---|---|
| Comprehensive coverage map | Registry/coverage snapshots only; not a mapped universe | 53 canonical + 13 candidate entries, 5 framework catalogs, support states, controls, paths/tests | `vulnerability_coverage.py` → JSON/MD; `zetsu vulnerability-coverage`; generator `--check` | `test_vulnerability_coverage.py` (8 tests); artifact sync | Coverage map is explicit inventory, not universal detection claim |
| DOM XSS `INJ-03` | Verifier + direct browser test; no governed attempt path | Governed read-only `dom_probe`, stored canary/marker, encrypted Evidence, central verifier dispatch, CLI | `BrowserDomAttemptService` → `McpBrowserAdapter` → `EvidenceStore` → `map_attempt_evidence` → `INJ-03` verifier | `test_browser_dom_attempt.py` (8 tests incl real Playwright positive/negative) | Loopback-lab only; no active DAST/forms/source-to-sink; browser host dependency |
| AUTH-05 session lifecycle | Synthetic auth domain + offline verifier; no live/gov lifecycle | Loopback governed pre-auth/login/protected/logout/post-logout workflow with per-step approvals and hashed Evidence refs | `SessionLifecycleService` → `execute_live_request` × 5 stages → Evidence projection → `verify_session_management` | `test_session_lifecycle.py` (6 tests) | Loopback cookie only; in-memory state/cookie; no MFA/SSO/expiry automation |
| Stateful business logic `BL-01/02/06` | Mock fixtures/lab-only effect executor; explicit single request | Generic loopback scenario runner with per-step approvals, fail-closed recovery, deterministic verifiers | `ScenarioExecutionService.prepare/execute` → `execute_live_request` → Evidence → `BL` verifier | `test_scenario_runner.py` (7 tests) | Loopback only; 20-step bound; no CLI/durable cross-process scenario checkpoint; no application workflow inference |
| Race/concurrency `BL-03` | Mock TOCTOU/race fixture only | Bounded 2–4 concurrent identical approved operations with distinct fingerprints and live Evidence correlation | `ScenarioExecutionService` concurrent group → `ThreadPoolExecutor` → per-step approval → `verify_race_condition` | `test_scenario_runner.py` (vulnerable + serialized control + replay/refusal) | Loopback only; no deterministic start barrier/HTTP2 single-packet; timing uncertainty remains |
| XXE `SRF-02` OAST | Verifier callback correlation; no live body path | Approval-bound OAST XML body prepare/execute with callback correlation and verifier | `XxeOastBodyService` → pending approval → `execute_live_request` → `OastService.wait_for_callback` → `verify_xxe` | `test_oast_body_probe.py` (5 tests) | Loopback only; explicit approval per body; in-memory prepared state; no automatic XML sweep |
| Live SSRF `SRF-01` | Connected OAST read-only path | Preserved and regression-tested | Existing live class sweep + OAST callback | `test_live_oast.py`, `test_precision_matrix.py` | Requires explicit OAST receiver/base URL |
| Taxonomy governance | DDR-02 implemented | Preserved; candidates explicitly non-canonical; no silent taxonomy mutation | `taxonomy.py`, `taxonomy_intelligence.py`, coverage governance fields | `test_taxonomy_intelligence.py`, `test_vulnerability_coverage.py` | Candidate promotion still requires DDR-02 approval/application |
| Safety/authority | Existing reviewed live controls | Preserved; new services all loopback-lab/approval-bound and documented in live review | Policy gateway/scope/permit/effect approval/Evidence store | Enforcement tests across new modules; registry/live review updated | Non-loopback release of new workflows and any new external effect require review |

---

## M. Code and Artifact Inventory

### New source files

| Path | Purpose |
|---|---|
| `src/research_core/vulnerability_coverage.py` | Canonical + candidate universe model, external framework catalog, support states, markdown/JSON rendering |
| `src/research_core/browser_dom_attempt.py` | Governed browser DOM XSS attempt service and DOM live identity/claim integration |
| `src/research_core/session_lifecycle.py` | Governed loopback AUTH-05 session lifecycle service |
| `src/research_core/scenario_runner.py` | Governed loopback ordered/concurrent scenario execution service |
| `src/research_core/oast_body_probe.py` | Approval-bound OAST-assisted XXE XML body workflow |

### New scripts/artifacts

| Path | Purpose |
|---|---|
| `scripts/generate_vulnerability_coverage.py` | Writes/checks `reports/vulnerability-coverage-matrix.{json,md}` |
| `reports/vulnerability-coverage-matrix.json` | Machine-readable coverage matrix (53 canonical + 13 candidates) |
| `reports/vulnerability-coverage-matrix.md` | Human-readable coverage matrix |
| `reports/operational-capability-completion-final-report.md` | This report |

### New test files

| Path | Tests | Purpose |
|---|---|---|
| `tests/test_vulnerability_coverage.py` | 8 | Denominator/state/fields/framework/artifact/CLI checks |
| `tests/test_browser_dom_attempt.py` | 8 | Fake and real-browser governed DOM XSS positive/negative/control tests |
| `tests/test_session_lifecycle.py` | 6 | Governed AUTH-05 approval, fixation, logout, credential hygiene and refusal tests |
| `tests/test_scenario_runner.py` | 7 | Governed stateful/concurrent execution, verifier, approval and refusal tests |
| `tests/test_oast_body_probe.py` | 5 | Approval-bound XXE OAST body positive/negative/replay/refusal tests |

### Modified source files

| Path | Purpose |
|---|---|
| `src/research_core/adapters.py` | Added read-only `dom_probe` operation over one MCP browser session |
| `src/research_core/claim_integrity.py` | DOM live identity/scope, browser Evidence mapping, DOM adequacy branch; preserved live sweep registry invariant |
| `src/research_core/class_verifiers.py` | Registered `verify_dom_xss`; XXE metadata-flag recognition |
| `src/research_core/access_verifiers.py` | Session reference aware AUTH-05 verifier; live body-digest equivalence in race verifier |
| `src/research_core/execution.py` | `AUTH-05` Evidence projection with hash-only session refs and status marker |
| `src/research_core/live_runtime.py` | `ObservingLiveRuntime`; non-secret XML entity declaration flag in request exchange |
| `src/research_core/live_stack.py` | Optional response observer wiring for governed session lifecycle |
| `src/research_core/live_request.py` | Optional `response_observer` parameter passed through shared live request path |
| `src/research_core/cli.py` | `vulnerability-coverage` and `live dom-probe` commands |
| `src/research_core/architecture_registry.py` | Truthful updated registry entries/availability for class/browser/XXE/session/scenario capabilities |
| `scripts/verify_engines.py` | Added capability-completion smoke check (13th check) |

### Modified tests/docs/artifacts

- `tests/test_phase5_registry.py` — updated obsolete "XSS/injection NOT_OPERATIONAL" expectations to assert the new ACTIVE-with-restrictions state and retain missing-implementation checks.
- `AGENTS.md`, `README.md`, `docs/ZETSU_v1.0_ARCHITECTURE.md`, `docs/architecture/live-capability-design-and-review.md`, `docs/architecture/remaining-work-analysis.md`.
- Regenerated `docs/architecture/architecture-requirement-registry.json`, `docs/architecture/phase10-requirement-ledger.md/.csv`, `docs/architecture/phase10-component-inventory.md`.

### Removed files

- None.

### 3D Case Board

- No files under `src/research_core/investigation_board.py`, `case_board.py`, `investigation_graph.py`, or related 3D Case Board rendering/tests were modified.

---

## N. Full Verification Results

### Baseline

- `./scripts/test.sh` at phase start:
  - **Ran 2,532 tests in 717.090s (290 jobs, 4 workers) — OK (skipped=1), exit 0.**

### Practical targeted verification

| Scenario / command | Result | Duration / notes |
|---|---|---|
| `python3 -m unittest tests.test_browser_dom_attempt -v` | **8 tests OK** | ~6.6s; includes real Playwright MCP innerHTML VULNERABLE and textContent NOT_VULNERABLE |
| `python3 -m unittest tests.test_session_lifecycle -v` | **6 tests OK** | ~2.1s; secure/fixation/logout/kill-switch/non-loopback/credential checks |
| `python3 -m unittest tests.test_scenario_runner -v` | **7 tests OK** | ~1.9s; race vulnerable/safe, approvals, replay, workflow bypass |
| `python3 -m unittest tests.test_oast_body_probe -v` | **5 tests OK** | ~3.1s; approved callback VULNERABLE, safe NOT_VULNERABLE, approvals/replay |
| `python3 -m unittest tests.test_vulnerability_coverage -q` | **8 tests OK** | ~0.27s; artifacts/fields/framework/CLI |
| `python3 -m unittest tests.test_browser_dom_attempt tests.test_session_lifecycle tests.test_scenario_runner tests.test_oast_body_probe tests.test_vulnerability_coverage tests.test_class_verifiers tests.test_verifier_integration tests.test_live_oast tests.test_access_verifiers -q` | **200 tests OK** | 19.474s |
| `python3 -m unittest tests.test_live_class_runtime tests.test_live_orchestration tests.test_precision_matrix tests.test_phase2_web_security tests.test_live_recon tests.test_live_state_changing tests.test_documentation -q` | Initially 1 failure (`test_ten_sets_and_classes_are_distinct` due to DOM source registry coupling); fixed by separating `dom_xss_live_identity`; reran `test_browser_dom_attempt` + `test_precision_matrix` → **11 tests OK**, 39.113s | Precision matrix 34/34, 0 FP |
| `python3 -m unittest tests.test_phase5_registry tests.test_documentation tests.test_remaining_work_documentation tests.test_registry_claim_honesty -q` | **30 tests OK (skipped=1)** | 77.260s |
| `PYTHONPATH=src python3 scripts/verify_engines.py` | **13/13 checks passed** | Includes new `capability_completion` check |
| `PYTHONPATH=src python3 scripts/architecture_registry.py --check` | **Registry OK: 355 entries**; 20 complete / 334 partial / 1 missing; runtime 219 local real / 124 synthetic-mock / 11 disabled / 1 blocked; governance 353 approved / 2 deferred | exact final registry output |
| `PYTHONPATH=src python3 scripts/generate_vulnerability_coverage.py --check` | **Vulnerability coverage artifacts OK: 53 canonical, 66 total entries, 30 operational** | artifact synchrony |
| `git diff --check` | clean | whitespace/diff validation |

### Final full suite and release gate

- **First release-gate attempt:** failed in one pre-existing exact-shape assertion (`tests.test_live_runtime.ResponseShapeTests.test_response_shape_is_complete`) because the new `request_body_declares_xml_entity` field was initially added to every runtime request record. Fixed by adding that non-secret field only when an XML entity declaration is actually present; `tests.test_live_runtime` + `tests.test_oast_body_probe` reran **26 tests OK** (3.193s).
- **Final `./scripts/release_check.sh --with-soak`:** **EXIT 0 / release check: OK**.
  - Full suite inside release gate: **Ran 2,566 tests in 546.623s (294 jobs, 4 workers) — OK (skipped=1)**.
  - Architecture registry: **Registry OK: 355 entries**; implementation 20 complete / 334 partial / 1 missing; runtime 219 local real / 124 synthetic-mock / 11 disabled / 1 blocked; governance 353 approved / 2 deferred.
  - Live transport gate: **enabled with activation token gate** (token still required; wrong token refused).
  - Mock soak: **status: OK, growth checks: evaluated**; cycle 1 `9.246s, 9839868 bytes, 3493203 allocated, RSS 64680 KB, findings 10`; cycle 2 `8.558s, 9802764 bytes, 3514016 allocated, RSS 66028 KB, findings 10`.
- **Precision matrix:** 34 seeds / 34 controls, 0 false positives, all 23 live classes covered and distinct.
- **Skipped tests:** 1 environment-dependent skip in the full suite (reported honestly; not counted as a pass).
- **Blocked / not executed:** no external-live target tests by design; external adapters/MCP/provider services remain disabled; non-loopback DOM/AUTH-05/XXE/scenario release tests were not executed because those paths are gated by design in this release.

---

## O. Remaining Gaps and Risks

| Priority | Gap / risk | Reason / impact | Prerequisites / recommended action |
|---|---|---|---|
| P0 | Canonical partial classes lack governed live execution (AUTH-02, AUTH-03, AUTH-04, AUTH-06, AUTH-07, AZ-03, AZ-05, AZ-07, INJ-02, SRF-04, SRF-06, SRF-07, BRW-01, BRW-09, BL-04, BL-05, MIS-06, MIS-07) | They have verifiers/fixtures but no complete governed live path; production coverage remains limited | Add approved read-only/body/state-changing class workflows in prioritized increments with compliance tests |
| P0 | UNREPRESENTABLE classes: INJ-10, BRW-03, BRW-05 | Missing browser source-to-sink, framing/embedding and HTTP parser-pair primitives; no verifier | Design bounded browser framing probe, JS taint/source-sink model, and local front/back parser-pair lab; safety review |
| P0 | New governed workflows are loopback-lab only (`browser_dom_attempt`, `session_lifecycle`, `oast_body_probe`, `scenario_runner`) | Non-loopback release needs safety review, pinned resolver integration for browser MCP, approval/credential handling and additional enforcement tests | Perform explicit safety-review update and host-independent loopback/authorized tests before enabling non-loopback |
| P0 | Three new complex services (AUTH-05 start/complete, XXE prepared state, scenario) are Python/API driven, not full CLI workflows | CLI cannot yet persist in-memory cookies/prepared tokens safely across processes; operators need API/process integration | Add durable non-secret workflow state + secure in-process/daemon CLI orchestration at next increment |
| P1 | 13 universe candidates mostly unsupported/partial (prototype pollution, JWT, rate-limit, CRLF, email header, GraphQL, TLS, takeover, secret exposure, WebSocket, HPP, supply chain, path normalization) | Identified classes/subclasses lack canonical mapping or verifier; coverage intentionally not inflated | DDR-02 proposals for canonical gaps; build only those with a safe, deterministic oracle and consumer demand |
| P1 | Browser/DOM limits | Loopback only, no active DAST/forms, no static source-to-sink analysis, no full SPA route/state model; browser MCP does not use pinned resolver | Extend browser workflow behind explicit design/safety review; add local framing/DOM data-flow tests |
| P1 | AUTH-05 MFA/SSO/expiry/multi-identity automation | Current workflow automates cookie lifecycle only; MFA/SSO/expiration not tested end to end | Extend auth mock/live fixtures and approval model for challenge/expiry transitions |
| P1 | XXE/OAST attribution scope | Callback proves receipt/correlation, not full server-side causal attribution beyond probe; prepared state in memory; no automatic XML sweep | Keep explicit approval; add proof-recipe metadata and bounded durable prepared-token state if needed |
| P1 | Scenario/race limits | 20-step bound, 2–4 identical concurrent ops, no deterministic barrier/HTTP2 single-packet, no scenario-level cancel/resume CLI, timing uncertainty remains | Add bounded start barrier/coordination, checkpoint/resume, cancellation surfaces and timing-uncertainty classification in controlled lab |
| P2 | Registry/documentation partial labels and test count drift | Registry implementation counts reflect broader requirements, not just vulnerability classes; release soak/soak metrics and README test count must be re-synchronized after final run | Update numbers/artifacts at each phase and run `scripts/architecture_registry.py --check`, coverage `--check`, `phase10_audit.py`, release gate |
| P2 | Test harness parallel timing fragility | Previous phase observed rare `test_cross_process_cancellation` parallel race; final baseline/full runs must be checked | Keep documented; if recurring, widen fixture cooperative window without weakening assertions |
| Out of scope | 3D Case Board | Explicitly excluded by prompt | Do not modify or prioritize |

Explicit list of known classes/subclasses for which Zetsu still lacks a reliable test or verification path:

- Canonical unrepresentable (no verifier): `INJ-10`, `BRW-03`, `BRW-05`.
- Canonical partial (verifier/fixture exists but no governed live execution): `AUTH-02`, `AUTH-03`, `AUTH-04`, `AUTH-06`, `AUTH-07`, `AZ-03`, `AZ-05`, `AZ-07`, `INJ-02`, `SRF-04`, `SRF-06`, `SRF-07`, `BRW-01`, `BRW-09`, `BL-04`, `BL-05`, `MIS-06`, `MIS-07`.
- Canonical discovery-only: `MIS-01`, `MIS-03`.
- Universe candidates without reliable production test/verification: all 13 candidates, with `CAND-RATE-LIMIT-BRUTE-FORCE` and `CAND-EMAIL-HEADER-INJECTION` disabled by approved design; `CAND-INSECURE-TLS`, `CAND-SUBDOMAIN-TAKEOVER`, `CAND-WEBSOCKET-AUTH`, `CAND-HTTP-PARAM-POLLUTION`, `CAND-DEPENDENCY-SUPPLY-CHAIN` unsupported; `CAND-PROTOTYPE-POLLUTION`, `CAND-JWT-WEAKNESS`, `CAND-CRLF-RESPONSE-SPLITTING` discovery-only; `CAND-GRAPHQL-ABUSE`, `CAND-SECRET-EXPOSURE`, `CAND-PATH-NORMALIZATION-BYPASS` partial.

---

## P. Architecture Preservation

| Architectural control/pillar | Assessment | Evidence |
|---|---|---|
| Research lifecycle (Discovery → Understanding → Hypothesis → Investigation → Verification → Learning → Discovery) | Preserved | Existing engines/orchestrator unchanged in contract; new services produce Evidence/verdicts consumable by existing verification/finding workflow; DOM attempt binds stored hypotheses/test attempts |
| Execution Authority | Preserved | All live requests still use `execute_live_request`/ExecutionEngine authority; new services do not add direct network paths; browser service uses explicit adapter context + scope/policy checks; no direct HTTP client added |
| Scope/ROE | Preserved and extended checks | Browser DOM validates active scope rules + program policy + loopback opt-in; session/XXE/scenario enforce loopback-only + scope/policy via shared live path; existing scope/ROE tests pass |
| Approval and escalation | Preserved | State-changing login/logout/XML POST/scenario steps still create pending approvals and require exact researcher approval; consumed at effect boundary; replay tests pass; no destructive automation added |
| Evidence integrity/ownership/integrity | Preserved and improved | Encrypted Evidence remains; DOM Evidence encrypted `BROWSER_DOM_OBSERVATION`; AUTH-05 projection stores only hashed session refs; XML body metadata flag non-secret; callback Evidence remains encrypted/correlated; tests assert raw cookies/XML bodies not in Evidence |
| Critic and Review Panel | Preserved | No bypass added; findings from existing live flow still use critic/panel/report gates; new services return verdicts/Evidence for existing verification; no report auto-submission |
| Researcher control | Preserved | Explicit opt-in (`--local-lab`, `--oast-base-url`, `--browser`/host MCP, `--approval-id`); loopback-only default; kill-switch checks in new services; no self-approval |
| Learning and memory governance | Preserved | No direct learning mutation added; existing learning hooks untouched |
| Engagement isolation | Preserved | All Evidence/claims are Engagement-scoped; DOM mapping verifies Engagement/attempt; session/XXE/scenario states keyed by Engagement; existing isolation tests pass |
| Taxonomy governance (DDR-02) | Preserved | Canonical taxonomy remains 53; no silent additions/renames; universe candidates explicitly noncanonical; `test_taxonomy_intelligence.py` unchanged/passing; coverage tests assert candidate separation |
| Separate state dimensions | Preserved | Scope/eligibility, policy, execution, evidence, investigation, verification, reportability remain separate; support-state matrix is reporting/planning only |
| 3D Case Board exclusion | Honored | No changes under Case Board modules/tests |

Justified changes: new explicit service modules and CLI commands are additive; registry/cluster records were corrected for stale class availability and new capabilities; live review and AGENTS boundaries were updated to document the reviewed loopback-only opt-in paths and enforced controls.

---

## Q. Final Readiness Verdict

**Verdict: PARTIALLY READY.**

What this verdict permits:

- Authorized controlled engagements using Zetsu's existing reviewed policy-gated live path, including the 23 read-only classes, approval-bound `live request`, OAST-backed SRF-01 (with explicit receiver), and the new loopback-lab explicit workflows for DOM XSS (`INJ-03`), AUTH-05 cookie session lifecycle, approval-bound XXE OAST bodies and bounded stateful/concurrent scenarios, provided the operator supplies required scopes, reviewed policies, host browser/OAST configuration and exact approvals where required.

What it does **not** establish:

- Universal or complete vulnerability detection/verification. 0/53 canonical classes are `FULLY_OPERATIONAL`; 30 are operational with restrictions; 18 are partial; 2 discovery-only; 3 unrepresentable. 13 identified universe candidates remain noncanonical/unsupported/partial/disabled.
- Non-loopback release of the new DOM/AUTH-05/XXE/scenario workflows.
- Active browser DAST, stored-XSS live testing, clickjacking/request-smuggling/INJ-10 primitives, live GraphQL/WebSocket execution, cloud-provider inventory, external MCP/adapters/providers, or autonomous exploit chains.
- A population-level precision claim; the 34/34 precision matrix is a curated deterministic loopback fixture result.

---

## R. Recommended Next Phase

Prioritized without making the 3D Case Board a priority:

1. **Productionize the new workflows through durable orchestration/CLI**: durable non-secret scenario/prepared-probe state, resumable/cancellable CLI commands for AUTH-05/XXE/scenario, and orchestrator wiring where appropriate, preserving exact approval and credential non-persistence rules.
2. **Close the highest-impact canonical live gaps**: stored XSS (INJ-02) approved state-changing flow; file upload/processing and deserialization body workflows; CSRF/weak-auth configuration; remaining AUTH/AZ classes; each with deterministic verifiers, negative controls and loopback enforcement tests.
3. **Browser/DOM depth**: bounded framing/clickjacking probe (BRW-03), client-side source-to-sink/DOM data-flow analysis (INJ-10), SPA route/state discovery and browser-originated request policy mediation; keep host independence and no active DAST without explicit review.
4. **Protocol/infrastructure primitives**: local front/back parser-pair lab for HTTP request smuggling (BRW-05), TLS/DNS/subdomain observation design, and GraphQL/WebSocket governed read-only/approved-body workflows.
5. **Safety-review release path for non-loopback**: resolver-pinned browser/HTTP mediation, host-independent execution, credential/scope checks and enforcement tests for the new services.
6. **Governance and proof recipes**: DDR-02 proposals/applications for validated universe candidates; portable `{attack, control, oracle}` proof-recipe export and differential reconfirmation; atomic host/rate admission controls.
7. **Verification/report hygiene**: keep coverage matrix/artifacts/README/registry synchronized; re-run release gate/soak after every increment; track the known parallel cancellation harness fragility.

---

# Coverage Verification Summary

## Denominator and methodology

- **Versioned universe schema:** `VULNERABILITY_UNIVERSE_VERSION = "1.0"`; canonical taxonomy version `1` (53 approved Zetsu subclasses, untouched in this phase).
- **Canonical vulnerability families:** **7** (`AUTH`, `AZ`, `INJ`, `SRF`, `BRW`, `BL`, `MIS`).
- **Canonical meaningful subclasses/classes:** **53**.
- **Universe-only candidate entries (not canonical):** **13**.
- **Total identified universe entries:** **66** (53 canonical + 13 non-canonical candidates; denominator for all-entry counts).
- **Methodology:** Canonical entries are derived from `taxonomy.CLASSES` and `FAMILY_RELATIONS`; support states are derived from actual code facts (live class whitelist, governed service availability, verifier registry, readiness declarations, DOM verifier) with explicit specialized overrides; external references and controls are curated static data; candidate entries are explicitly separated and require DDR-02 governance. Artifacts are generated deterministically and verified by `scripts/generate_vulnerability_coverage.py --check` and tests.

## Support states — canonical denominator 53

| State | Count | Classes / evidence |
|---|---:|---|
| `FULLY_OPERATIONAL` | **0** | No class meets the full unrestricted standard; exact claim evidence: none (do not claim any full operational class) |
| `OPERATIONAL_WITH_RESTRICTIONS` | **30** | AUTH-01, AUTH-05, AZ-01, AZ-02, AZ-04, AZ-06, INJ-01, INJ-03, INJ-04, INJ-05, INJ-06, INJ-07, INJ-08, INJ-09, SRF-01, SRF-02, SRF-03, SRF-05, BRW-02, BRW-04, BRW-06, BRW-07, BRW-08, BL-01, BL-02, BL-03, BL-06, MIS-02, MIS-04, MIS-05 |
| `PARTIAL` | **18** | AUTH-02, AUTH-03, AUTH-04, AUTH-06, AUTH-07, AZ-03, AZ-05, AZ-07, INJ-02, SRF-04, SRF-06, SRF-07, BRW-01, BRW-09, BL-04, BL-05, MIS-06, MIS-07 |
| `DISCOVERY_ONLY` | **2** | MIS-01, MIS-03 |
| `VERIFICATION_ONLY` | **0** | — |
| `MOCK_OR_SYNTHETIC_ONLY` | **0** | — |
| `DISCONNECTED` | **0** | — |
| `DISABLED_BY_APPROVED_DESIGN` | **0** | — |
| `UNREPRESENTABLE` | **3** | INJ-10, BRW-03, BRW-05 |
| `NOT_SUPPORTED` | **0** | — |
| `NOT_APPLICABLE` | **0** | — |

## Support states — all 66 universe entries

| State | Canonical | Universe-only candidates | All entries |
|---|---:|---:|---:|
| `FULLY_OPERATIONAL` | 0 | 0 | 0 |
| `OPERATIONAL_WITH_RESTRICTIONS` | 30 | 0 | 30 |
| `PARTIAL` | 18 | 3 | 21 |
| `DISCOVERY_ONLY` | 2 | 3 | 5 |
| `VERIFICATION_ONLY` | 0 | 0 | 0 |
| `MOCK_OR_SYNTHETIC_ONLY` | 0 | 0 | 0 |
| `DISCONNECTED` | 0 | 0 | 0 |
| `DISABLED_BY_APPROVED_DESIGN` | 0 | 2 | 2 |
| `UNREPRESENTABLE` | 3 | 0 | 3 |
| `NOT_SUPPORTED` | 0 | 5 | 5 |
| `NOT_APPLICABLE` | 0 | 0 | 0 |

## Exact class-level evidence for operational entries

All 30 operational canonical entries are explicitly **`OPERATIONAL_WITH_RESTRICTIONS`** with class-level implementation/test paths in `reports/vulnerability-coverage-matrix.json`. Evidence groups:

- **Read-only governed live sweep (23 classes; verified by `tests/test_precision_matrix.py` 34 seeds/34 controls, `tests/test_live_orchestration.py`, `tests/test_live_class_runtime.py`, class verifier tests):** MIS-04, MIS-02, MIS-05, AUTH-01, AZ-01, AZ-02, AZ-04, AZ-06, BRW-02, BRW-04, BRW-06, BRW-07 (loopback-only), BRW-08, INJ-01, INJ-04, INJ-05, INJ-06, INJ-07, INJ-08, INJ-09, SRF-01 (explicit OAST receiver), SRF-03, SRF-05.
- **Governed specialized loopback workflows (7 classes):**
  - INJ-03: `tests/test_browser_dom_attempt.py` (+ `tests/test_dom_xss_verification.py`) — browser rendered canary execution confirms; text sink negative control; encrypted `BROWSER_DOM_OBSERVATION` Evidence.
  - AUTH-05: `tests/test_session_lifecycle.py` (+ `tests/test_access_verifiers.py`) — approval-bound login/logout, fixation/rotation/revocation verdicts, hash-only session Evidence.
  - SRF-02: `tests/test_oast_body_probe.py` (+ `tests/test_class_verifiers.py`) — approval-bound XML POST + OAST callback correlation + `verify_xxe`.
  - BL-01/BL-02/BL-03/BL-06: `tests/test_scenario_runner.py` (+ `tests/test_stateful_phase1.py`, `tests/test_access_verifiers.py`) — per-step approvals, workflow bypass/economic/race/state-transition verifiers; race double-redemption positive vs serialized negative.

## Framework coverage counts

- API Top 10: 10 items, all mapped to canonical/universe entries, 0 unmapped.
- WSTG v4.2 categories: 12 categories, all mapped, 0 unmapped.
- ASVS v4.0.3 chapters: 14 chapters, all mapped, 0 unmapped.
- External reference breadth in canonical entries: 76 distinct CWE refs, 51 WSTG refs, 9 ASVS refs, 7 API Top 10 refs, 44 CAPEC refs.

## Classes lacking reliable production test/verification path (explicit list)

- **Canonical unrepresentable/no verifier:** `INJ-10`, `BRW-03`, `BRW-05`.
- **Canonical partial (verifier/fixture, no governed live execution):** `AUTH-02`, `AUTH-03`, `AUTH-04`, `AUTH-06`, `AUTH-07`, `AZ-03`, `AZ-05`, `AZ-07`, `INJ-02`, `SRF-04`, `SRF-06`, `SRF-07`, `BRW-01`, `BRW-09`, `BL-04`, `BL-05`, `MIS-06`, `MIS-07`.
- **Canonical discovery-only:** `MIS-01`, `MIS-03`.
- **Non-canonical universe candidates:** `CAND-PROTOTYPE-POLLUTION` (discovery-only), `CAND-JWT-WEAKNESS` (discovery-only), `CAND-RATE-LIMIT-BRUTE-FORCE` (disabled by approved design), `CAND-CRLF-RESPONSE-SPLITTING` (discovery-only), `CAND-EMAIL-HEADER-INJECTION` (disabled by approved design), `CAND-GRAPHQL-ABUSE` (partial), `CAND-INSECURE-TLS` (not supported), `CAND-SUBDOMAIN-TAKEOVER` (not supported), `CAND-SECRET-EXPOSURE` (partial), `CAND-WEBSOCKET-AUTH` (not supported), `CAND-HTTP-PARAM-POLLUTION` (not supported), `CAND-DEPENDENCY-SUPPLY-CHAIN` (not supported), `CAND-PATH-NORMALIZATION-BYPASS` (partial).
