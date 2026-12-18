# Zetsu — Complete Operational Capability, Vulnerability Coverage & Competitive Benchmark Report

**Report date:** 2026-12-18  
**Mission:** Complete Zetsu operational capability, expand/audit vulnerability coverage, integrate governed workflows, and perform an evidence-based competitive evaluation against Xalgorix, Vigolium, RedAmon and AgntX-Hunter.  
**Starting repository state:** `main` at `246d2e9`, clean working tree, 5 commits ahead of `origin/main`.  
**Explicit exclusion:** The deferred 3D Case Board was not modified, redesigned, expanded, or benchmarked.

---

## A. Executive Verdict

### Actual final readiness

Zetsu is **operationally usable for controlled local-lab and authorized, reviewed policy-gated engagements**, and this phase materially improved:
- coverage audit and governance traceability (**53 canonical classes + 17 non-canonical universe candidates = 70 universe entries**);
- governed browser DOM XSS (`INJ-03`);
- governed AUTH-05 cookie session lifecycle;
- governed loopback business-logic and race/concurrency scenarios, now including `BL-01`, `BL-02`, `BL-03`, `BL-04`, `BL-05` and `BL-06` tests and CLI scenario prepare/execute;
- approval-bound OAST XXE body verification (`SRF-02`);
- reusable practical benchmark artifact (`reports/practical-benchmark-results.json`).

However, Zetsu is **not complete** under the mission's strict definition. The honest certification is **PARTIALLY COMPLETE**:
- **0 of 53** canonical classes meet the unrestricted `FULLY_OPERATIONAL` standard;
- **30/53** are `OPERATIONAL_WITH_RESTRICTIONS`;
- **18/53** are `PARTIAL` (verifiers/fixtures exist but no governed live execution path);
- **2/53** are `DISCOVERY_ONLY` (`MIS-01`, `MIS-03`);
- **3/53** remain `UNREPRESENTABLE` (`INJ-10`, `BRW-03`, `BRW-05`);
- the new stateful/browser/session/XXE workflows are loopback-lab only in this release, and the automatic research orchestrator does not yet contextually select all of them for arbitrary multi-step investigations.

### Is Zetsu stronger than each competitor?

| Comparison | Engineering/capability verdict | Practical bug-bounty effectiveness verdict | Confidence |
|---|---|---|---|
| Zetsu vs **Xalgorix** | **Stronger in specific dimensions, not overall.** Zetsu has much stronger scope/ROE/approval/permit/Evidence/verifier/critic governance, deterministic verification and review gates. Xalgorix has broader autonomous LLM-driven tool orchestration, external tooling, browser-route/surface ingestion and exploit/verification workflows. | **Not demonstrably stronger.** Xalgorix is designed for autonomous broad scans with external tools; Zetsu is safer and more evidence-disciplined but much narrower in automated breadth. | High for architectural/governance comparison; low for real-target yield (neither was benchmarked end-to-end on an external authorized target in this environment). |
| Zetsu vs **Vigolium** | **Stronger in specific dimensions, not overall.** Zetsu has stricter execution authority, operation-bound approvals, encrypted Evidence, critic/review panel and taxonomy governance. Vigolium has 337 modules (218 active / 119 passive), much broader recon/crawling/JS/API/GraphQL/gRPC/WebSocket coverage, proof recipes and browser confirmation. | **Not demonstrably stronger.** Vigolium is much more likely to cover a broad authorized attack surface quickly; Zetsu is likely to produce more defensible, audit-trailed findings for the classes it actually tests. | High for breadth source evidence; low for real-target yield. |
| Zetsu vs **RedAmon** | **Stronger in specific dimensions, not overall.** Zetsu has stronger deterministic verification/evidence/approval architecture. RedAmon has a substantially broader recon pipeline, capture proxy/redacted corpus, multi-agent/LangGraph orchestration, sandbox broker/RBAC and production control plane. | **Not demonstrably stronger.** RedAmon's operational reconnaissance/capture/platform breadth is much larger; Zetsu's strict local-first deterministic core is safer and more testable but narrower. | High for platform/breadth; low for real-target yield. |
| Zetsu vs **AgntX-Hunter** | **Stronger in specific dimensions, comparable/stronger in operational testing implementation.** AgntX is an OpenCode agent/skill/playbook coordination framework with scope/lease/fencing/receipt patterns; Zetsu has real execution engines, deterministic class verifiers, encrypted Evidence, browser/stateful/OAST workflows and critic/review gates. AgntX's agent-skill interface/durable coordination patterns remain valuable. | **Zetsu is stronger in implemented security-testing capability**, but no equivalent end-to-end benchmark was executed and AgntX's agent orchestration may be more flexible for OpenCode-driven research. | Medium. |
| Zetsu vs **all four collectively** | **Not stronger overall.** The union of four projects covers far more scanner modules, recon/crawling/JS/API/GraphQL/WebSocket tooling, autonomous tool loops, traffic capture, sandboxing and agent orchestration. Zetsu retains materially stronger governance/evidence/verification discipline. | **No demonstrated supremacy.** | High for analytical combined-coverage assessment; low for real-world effectiveness comparison. |

### Direct answer to the mandatory question

**"Will Zetsu actually be stronger than all four repositories in real-world authorized bug-bounty research, and what concrete evidence proves that?"**

**No — not today, and the evidence does not prove that.** Zetsu has concrete, verified strengths in governed execution, deterministic verification, Evidence integrity, approval boundaries, and controlled stateful/browser/OAST workflows. It lacks demonstrated breadth, autonomous recon/tool orchestration, external integration enablement, and real-target validated finding yield needed to establish superiority over Xalgorix, Vigolium, RedAmon, AgntX-Hunter, or their combined capability set. The fair controlled benchmark results in Section N cover a curated loopback corpus and cannot substitute for equivalent end-to-end competitor execution on authorized targets.

---

## B. Zetsu Architecture

Zetsu remains a local-first, evidence-first, policy-gated research system:
- **Research lifecycle:** Discovery → Understanding → Hypothesis → Investigation → Verification → Learning → Discovery; investigation state, hypothesis lifecycle, and finding qualification remain separate dimensions.
- **Hybrid hunting:** Feature/Behavior + Opportunity/Evidence + Vulnerability-Class, with playbooks, claim scopes, lineage, reopening and adaptive planning.
- **Execution authority and policy gateway:** `ExecutionEngine` + `RequestPolicyGateway` + `PolicyEngine` + `ScopeRule` validation + reviewed `ProgramPolicyIngestor` + single-use permits; source-enabled live transport still requires activation token, ACTIVE policy-approved Engagement, explicit allowlist, pinned DNS resolution/StrictResolver, scope validation and single-use permit.
- **Approval model:** `READ_ONLY`, `STATE_CHANGING`, `DESTRUCTIVE` boundaries; state-changing requests require exact operation-bound researcher approval including body SHA-256, recovery plan and effect-tier match, consumed at the transport effect boundary; uncertain outcomes become `RECOVERY_REQUIRED` and poison the transport.
- **Evidence:** encrypted at rest (`EncryptedEvidenceStore`), immutable Evidence records, access audit, hash/integrity verification, projections/scrubbing for live class probes, OAST callback Evidence, browser DOM Evidence.
- **Verification/review:** deterministic class verifiers can withhold but never invent confirmation; adversarial Critic and four-role Review Panel gates; draft-only reports; researcher-controlled status transitions.
- **Learning/governance:** knowledge/learning with provenance, approval and engagement isolation; DDR-02 taxonomy governance with append-only versioned proposals; external adapters/MCP/providers remain approved-gated/disabled by design.

---

## C. Complete Vulnerability Universe

### Final taxonomy and universe denominator

Canonical Zetsu taxonomy remains unchanged and governed by DDR-02: **7 families, 53 canonical subclasses** (`AUTH`, `AZ`, `INJ`, `SRF`, `BRW`, `BL`, `MIS`), four taxonomy dimensions (`VULNERABILITY_CLASS`, `ATTACK_SURFACE`, `ROOT_CAUSE`, `IMPACT`).

Fresh universe audit added 17 explicitly non-canonical universe candidates (previous phase had 13; this phase added 4 modern browser/email/CMS gaps):
- Existing 13: prototype pollution, JWT weakness, rate-limit/brute-force, CRLF response splitting, email header injection, GraphQL abuse, insecure TLS, subdomain takeover, secret exposure, WebSocket auth, HTTP parameter pollution, dependency/supply chain, path normalization bypass.
- Added in this phase: `CAND-POSTMESSAGE-ORIGIN` (discovery-only), `CAND-DOM-CLOBBERING` (discovery-only), `CAND-EMAIL-AUTH-SPF-DKIM-DMARC` (not supported), `CAND-CMS-PLUGIN-EXPOSURE` (not supported).

**Total universe entries: 70 (53 canonical + 17 non-canonical candidates).** Candidate entries are not counted in the canonical denominator, carry explicit governance statuses (`PROPOSED_CANDIDATE_PENDING_DDR02` or `CANDIDATE_OVERLAP_EXISTING_CLASSES`), and remain non-canonical until approved through DDR-02.

### Framework mappings

The generated matrix maps canonical entries to CWE, WSTG, ASVS, OWASP API Security Top 10 and CAPEC, and the framework catalog covers:
- OWASP API Top 10:2023 — 10/10 items, all mapped to canonical/universe entries, 0 unmapped;
- OWASP WSTG v4.2 — 12/12 categories mapped, 0 unmapped;
- OWASP ASVS v4.0.3 — 14/14 chapters mapped, 0 unmapped;
- Canonical entry reference breadth: 76 distinct CWE refs, 51 WSTG refs, 9 ASVS refs, 7 API Top 10 refs, 44 CAPEC refs.

### Decisions and reasons

- API remains an attack surface/domain, not a vulnerability family.
- GraphQL/WebSocket/API inventory gaps are represented as surfaces or candidate overlaps, not duplicate families.
- New modern candidates are explicit gaps rather than unsupported completion claims; no competitor-sourced name was silently promoted to canonical identity.
- Universe candidates without a deterministic verifier are not counted as operational production capability.

---

## D. Per-Class Operational Coverage

Full per-class details (discovery, investigation, governed test execution, Evidence collection, independent verification, reportability, attack surfaces, root causes, required context, controls, false-positive risks, safety classification, implementation paths, tests, gap, acceptance criteria) are in `reports/vulnerability-coverage-matrix.json` and `.md`.

Canonical support-state summary (**53 classes**):
- `FULLY_OPERATIONAL`: **0**.
- `OPERATIONAL_WITH_RESTRICTIONS`: **30** — AUTH-01, AUTH-05, AZ-01, AZ-02, AZ-04, AZ-06, INJ-01, INJ-03, INJ-04, INJ-05, INJ-06, INJ-07, INJ-08, INJ-09, SRF-01, SRF-02, SRF-03, SRF-05, BRW-02, BRW-04, BRW-06, BRW-07, BRW-08, BL-01, BL-02, BL-03, BL-06, MIS-02, MIS-04, MIS-05.
- `PARTIAL`: **18** — AUTH-02, AUTH-03, AUTH-04, AUTH-06, AUTH-07, AZ-03, AZ-05, AZ-07, INJ-02, SRF-04, SRF-06, SRF-07, BRW-01, BRW-09, BL-04, BL-05, MIS-06, MIS-07.
- `DISCOVERY_ONLY`: **2** — MIS-01, MIS-03.
- `UNREPRESENTABLE`: **3** — INJ-10, BRW-03, BRW-05.
- `VERIFICATION_ONLY`, `MOCK_OR_SYNTHETIC_ONLY`, `DISCONNECTED`, `DISABLED_BY_APPROVED_DESIGN`, `NOT_SUPPORTED`, `NOT_APPLICABLE`: **0 each** canonically.

All-universe counts (**70 entries**): `FULLY_OPERATIONAL` 0, `OPERATIONAL_WITH_RESTRICTIONS` 30, `PARTIAL` 21, `DISCOVERY_ONLY` 7, `VERIFICATION_ONLY` 0, `MOCK_OR_SYNTHETIC_ONLY` 0, `DISCONNECTED` 0, `DISABLED_BY_APPROVED_DESIGN` 2, `UNREPRESENTABLE` 3, `NOT_SUPPORTED` 7, `NOT_APPLICABLE` 0.

Practical test evidence for operational classes:
- 23 read-only live classes: `tests/test_precision_matrix.py` (34 seeds/34 controls, 0 FP), `tests/test_live_orchestration.py`, `tests/test_live_class_runtime.py`, verifier suites.
- `INJ-03`: `tests/test_browser_dom_attempt.py` (real Playwright positive/negative).
- `AUTH-05`: `tests/test_session_lifecycle.py`.
- `SRF-02`: `tests/test_oast_body_probe.py`.
- `BL-01/02/03/04/05/06`: `tests/test_scenario_runner.py` (12 tests; includes negative/safe controls and CLI roundtrip).

Limitations: `FULLY_OPERATIONAL` requires complete discovery + investigation + governed execution + verification + reporting/learning with no material restriction; no class currently meets that bar. The 18 partial classes have verifier/fixture coverage but no governed live execution path. The 3 unrepresentable classes lack browser framing/embedding, parser-pair, and source-to-sink primitives.

---

## E. Production Implementation Audit

### Findings from source inspection

- **No literal `TODO`/`FIXME` capability placeholders found** in `src/research_core`.
- `_PanelCheck.review` raises `NotImplementedError` as an abstract base method; the four concrete panel checks implement `review`.
- `src/research_core/dashboard.py` retains a legacy static mock dashboard export path; the active web console (`web_ui.py`/`app_pages.py`) and live path are separate. This is an observability/reporting limitation, not a new finding capability.
- Adapter registry default selection is intentionally mock/disabled in the generic mock system (`build_adapter_registry` + `assert_mock_only` passes); the real product live path composes `LiveTargetHttpAdapter`/`LiveHttpRuntime`/`McpBrowserAdapter`/`OastService` explicitly and never substitutes a mock runtime for real assets (fabrication guard in ExecutionEngine).
- Mock/synthetic runtimes and class fixtures remain in `class_mock.py`/`stateful_mock.py`/`auth_mock.py` and tests. They are used for deterministic fixtures and tests; they are not counted as live production capability in the coverage matrix.
- External MCP execution, external adapters (IMAP/provider/research/submission), cloud provider inventory and non-loopback new stateful/browser/XXE workflows remain disabled/loopback-restricted by approved design.
- No disconnected new capability was claimed complete: DOM and scenario have real CLI entry points; AUTH-05 and XXE body workflows are real Python services with loopback tests, but are not yet automatic orchestrator-selected workflows and are documented as restricted/API-level.

### Practical proof of real paths

- `execute_live_request` is the shared governed live request composition; new stateful workflows call it rather than a private HTTP client.
- Browser DOM path uses real Playwright MCP in tests (`innerHTML` VULNERABLE vs `textContent` NOT_VULNERABLE).
- OAST callback receiver and token/Evidence correlation are exercised end-to-end over loopback.
- Scenario runner executes real loopback HTTP state changes with exact per-step approvals and encrypted Evidence.
- Production `EvidenceStore` is encrypted (`EncryptedEvidenceStore`) in loopback/release tests; secret redaction and hash-only session references were verified.

---

## F. Recon and Discovery

Actual implemented:
- Live read-only recon through the live stack: fixed well-known paths, bounded same-origin crawling, sitemap/index discovery, bounded JS bundle API path extraction, optional researcher wordlist with soft-404 calibration, bounded DNS label enumeration under wildcard scope, authenticated capture via host-bound sessions, browser-rendered capture via host-discovered MCP browser.
- Offline surface import (HAR/OpenAPI/Postman/Burp/WSDL/raw HTTP/cURL/URL list) with scope mapping and credential/body withholding.
- Recon readiness/budget/depth profiles, findings/leads/features/application map, custom sampling and traffic analysis.

Limitations:
- Not a full autonomous scanner: no native subdomain brute-force/DNS service sweep, no JS AST/data-flow route graph, no broad API/GraphQL introspection crawler, no technology fingerprint database, no automatic recon re-entry scheduler beyond orchestration passes. Imported surface lists are not equivalent to autonomous discovery.
- Discovery is intentionally bounded and scope/policy-gated, not high-volume external enumeration.

---

## G. Browser and DOM

Implemented:
- Host-discovered MCP stdio browser adapter (`McpBrowserAdapter`) with read-only capture, session cookie installation for SPA observation, crawl capture, and new bounded `dom_probe` operation (payload/benign two-navigation rendered snapshot + canary read in one session).
- `BrowserDomAttemptService`: ACTIVE Engagement, approved policy, scope/allowlist/rate checks, loopback-lab opt-in, stored canary/marker claim, encrypted `BROWSER_DOM_OBSERVATION` Evidence, attempt/Engagement binding, deterministic DOM XSS verifier, CLI `live dom-probe`.
- Practical tests: `tests/test_browser_dom_attempt.py` (fake governance tests + real Playwright positive/negative, where available; 8 tests in benchmark).

Limitations:
- No active browser DAST, form submission, multi-step browser interactions, arbitrary caller JS, browser frame/embedding verification (BRW-03), client-side source-to-sink DOM analysis (INJ-10), full SPA route/state model, or non-loopback browser release because MCP navigation does not use the pinned live resolver.
- Browser availability is host-dependent; absent browser skips explicitly.

---

## H. Authentication and Sessions

Implemented:
- Researcher-supplied owner-only session header files and validated session profiles; host-bound identity/system sessions; two-identity/tenant boundary live classes.
- AUTH-05 `SessionLifecycleService`: pre-auth GET → approval-bound login POST → authenticated GET → approval-bound logout POST → post-logout GET, loopback-only; raw cookie in process memory only; Evidence projection stores SHA-256 session references + status marker; verifier confirms fixation/non-rotation/logout non-revocation; tests cover secure, fixation and logout scenarios, kill switch, non-loopback refusal and no raw cookie leakage.
- Synthetic auth fixture supports MFA/reset/session rotation/logout for deterministic tests.

Limitations:
- Live lifecycle automates cookie login/logout; MFA/SSO/OAuth/session expiry timing, multi-identity concurrent live lifecycle and browser-captured sessions remain unautomated/incomplete.
- No non-loopback release; credentials never persist in Evidence; process restart fails closed.

---

## I. Business Logic and Stateful Workflows

Implemented:
- `StatefulMockDomain` + `LabEffectExecutor` lab control plane (approval-bound effect, reset/re-read, no replay, kill switch).
- `ScenarioExecutionService`: validated 1–20-step loopback scenarios; prepare creates exact pending approvals for state-changing steps without sending; execute requires every state-changing approval before dispatch; ordered steps stop on refusal/uncertainty; `RECOVERY_REQUIRED` no retry; deterministic verifiers read encrypted Evidence.
- New CLI: `zetsu live scenario prepare|execute` with JSON steps file, per-step `--approval STEP_ID=APPROVAL_ID`, bounded `--concurrent`, optional `--subclass-id`.
- Practical tests (`tests/test_scenario_runner.py`, 12 tests): workflow bypass BL-01, negative economic total BL-02 (positive and safe endpoint), concurrent double redemption BL-03 (vulnerable/serialized), TOCTOU check/revoke/use BL-04, URL nonce replay BL-05, state transition BL-06 path, missing approval, approval replay, differing concurrent operations refusal, non-loopback refusal, CLI prepare/execute roundtrip.

Limitations:
- Loopback-lab only; researcher supplies explicit steps; no automatic workflow inference from application behavior; no durable cross-process scenario checkpoints; a generic sequence runner alone is not broad business-logic coverage. Distinct class verifier scenarios are demonstrated but bulk real-application business-logic understanding remains limited.

---

## J. Race Conditions and Concurrency

Implemented:
- Bounded concurrent group (2–4 steps) in `ScenarioExecutionService`; all group steps must be identical operation method/URL/body; each has a distinct `X-Zetsu-Scenario-Step` header in its approval fingerprint; each requires its own approval (no one-approval replay); ThreadPoolExecutor bounded execution; exceptions/uncertain outcomes become `RECOVERY_REQUIRED` and stop later work; Evidence correlated by step/operation; race verifier uses live body SHA-256 for same-operation equivalence.
- Practical lab: concurrent double redemption vulnerable (distinct success bodies) vs serialized one-time redemption NOT_VULNERABLE; replay/missing approval tests; test `test_scenario_runner.py`.

Limitations:
- No deterministic start barrier or HTTP/2 single-packet primitive; timing remains scheduling-dependent; no general race condition sweep; no scenario-level cancel/resume CLI; no broad repeated-timing statistical inference.

---

## K. OAST and Out-of-Band Verification

Implemented:
- `OastService` controlled receiver: explicit opt-in, loopback-default bind (non-loopback requires flag), per-Engagement unguessable token/TTL, callback validation, header redaction, bounded body preview, encrypted `OAST_CALLBACK` Evidence, CLI `zetsu oast issue|tokens|callbacks|serve`.
- `SRF-01` live read-only SSRF end-to-end with explicit `--oast-base-url`/timeout; per-attempt callback URL; token-to-request correlation; deterministic verifier.
- `XxeOastBodyService` (`SRF-02`): approval-bound XML body prepare/execute; exact body digest in pending approval; one dispatch; bounded callback wait; Engagement/token/callback Evidence validation; deterministic XXE verifier; tests positive/negative/replay/missing approval/non-loopback.
- Practical tests: `tests/test_live_oast.py` 5 tests, `tests/test_oast_body_probe.py` 5 tests; precision matrix includes SRF-01 seed/control.

Limitations:
- Requires explicit local receiver/base URL; no autonomous public OAST service; callback proves receipt/correlation not full server-side causal attribution beyond scope; no dashboard OAST view yet; XXE body workflow loopback-only and in-memory prepared state; no automatic XML sweep.

---

## L. Research Intelligence

Preserved:
- Orchestrator pipeline, hybrid hunting, feature investigations, hypothesis lifecycle/lineage, claim scopes, test plans/attempts, playbooks/WSTG methodology, adaptive reassessment, lead lifecycle, critic/evidence derivation, four-role Review Panel, report readiness/outcomes, learning feedback/knowledge governance, coverage matrix and taxonomy governance.

Gaps:
- New AUTH-05, XXE body and scenario/race services are reachable through services/CLI and tests, but are **not yet automatically selected** by the orchestrator/hypothesis engine for arbitrary discovered application workflows; DOM has CLI and claim scope support but is not automatically generated as a live-class sweep rule.
- The research brain therefore remains stronger for the 23 read-only live class sweep + existing mock/fixture pipeline than for autonomous stateful/browser/API research strategy selection. This is a primary blocker to competitive superiority.

---

## M. Execution and Integration

Implemented/integrated:
- Shared live HTTP execution through `ExecutionEngine`/`execute_live_request`, real resolver/sender/transport/permit/effect/approval/Evidence stack; execution observer for governed session capture; metadata flag for XML entity declaration; raw-body hash approval binding.
- Real browser MCP client/adapter, host discovery, loopback DOM probe, CLI `live dom-probe`.
- Real OAST receiver + callback Evidence + CLI.
- Scenario runner CLI + per-step approvals.
- CLI coverage matrix command; registry/docs/Phase 10 artifacts; engine verification smoke 13/13.
- Cross-process broker/scheduler/recovery tests remain in full suite; soak release gate passes.
- External MCP/provider/research/mailbox/submission adapters remain disabled/fail-closed by approved design; model/provider abstraction remains local/advisory without external call.

Remaining integration gaps:
- Dashboard does not yet expose new AUTH-05/XXE/scenario controls; only CLI/API/tests.
- No automatic orchestrator workflow selection for new stateful classes; no durable cross-process prepared scenario/session/XXE state.
- Host portability: browser MCP discovery is host-config dependent; new loopback services use local URLs only; no hardcoded host paths in product logic.

---

## N. Practical Benchmark Results

### Zetsu controlled practical benchmark

Artifact: `reports/practical-benchmark-results.json`; command `python3 scripts/run_practical_benchmark.py`.

Environment: local loopback HTTP servers, in-process OAST receiver, Python 3.12, host-discovered Playwright MCP for browser tests; no external target contacted.

| Scenario | Kind | Tests | Reported seconds | Status | Positive detection / correct rejection |
|---|---|---:|---:|---|---|
| `live_readonly_precision_matrix` | controlled live loopback | 3 | 32.971 | PASS | 34/34 seeded vulnerable cases across 23 live classes; 34/34 secure controls; 0 FP |
| `browser_dom_xss` | real Playwright MCP + governance fakes | 8 | 6.009 | PASS | innerHTML sink VULNERABLE; textContent sink NOT_VULNERABLE; loopback/kill-switch/marker tamper refusals |
| `auth05_session_lifecycle` | controlled stateful loopback | 6 | 1.887 | PASS | fixation/logout VULNERABLE; rotated/revoked secure NOT_VULNERABLE; no raw cookie in Evidence |
| `business_logic_and_race` | controlled stateful/concurrent loopback | 12 | 3.100 | PASS | BL-01/02/03/04/05 confirmed; serialized/economic-safe/missing-approval/replay/different-op/non-loopback controls rejected |
| `xxe_oast_body` | controlled OAST loopback | 5 | 3.122 | PASS | approved XML entity callback VULNERABLE; safe endpoint NOT_VULNERABLE; approval/replay/non-loopback refusals |
| `ssrf_oast_read_only` | controlled OAST loopback | 5 | 5.767 | PASS | callback-correlated SSRF VULNERABLE; safe/no-OAST/mismatch controls refused |

Totals: **6 scenarios, 39 tests, 52.856 reported seconds, all passed.** This is a curated controlled-fixture benchmark, **not** a population precision estimate and **not** a real-target yield benchmark.

### Resource/performance observations

- Release gate soak (previous verified phase / rechecked in this phase): one-cycle local soak `11.702s`, ~9.8 MB state, findings 10, status OK. Full two-cycle release soak in prior release: ~9.2s and ~8.6s, RSS ~64.7–66.0 MB, findings 10 each, status OK.
- Practical benchmark tests are small in wall time except the full live precision matrix (~33s), demonstrating bounded local resource use.

### Benchmark limitations / unresolved evidence

- No equivalent end-to-end benchmark could be executed against the four competitors on the same loopback application corpus in this environment:
  - Xalgorix CLI exists (`v4.6.236`) and `--help` works, but it is an LLM-driven autonomous scan engine with no configured provider/model/key in this environment; no external target scan or LLM run was attempted.
  - Vigolium built binary `v0.6.1` works (`-M -j` shows 337 modules: 218 active/119 passive; `scan --help` works), but no equivalent local benchmark scan with required configuration/plugins was executed; broad Go test compilation previously timed out / had missing embedded asset prerequisites.
  - RedAmon requires unavailable host dependencies (Docker/Neo4j/Postgres/LangGraph/pytest/Node app dependencies) for its full stack; previous controlled unit checks (broker policy 57/57, MCP auth 20/20, auth profile 16/16, cache scan 168 OK) are carried as historical controlled evidence, not a fresh end-to-end benchmark.
  - AgntX-Hunter is stdlib Python/OpenCode agent framework; `VERIFY_PUBLIC_RELEASE.py` checked 335 release files with no missing/changed/invalid entries but strict mode reported expected repository metadata/docs as unexpected extras; it ships no test suite and requires an OpenCode/LLM agent runtime for actual testing, so no equivalent end-to-end benchmark was executed.
- Accordingly, competitive conclusions distinguish source-level evidence, prior controlled checks, and fresh smoke/command checks; no fabricated competitor benchmark result is claimed.

---

## O. Four-Repository Competitive Analysis

### Xalgorix — commit `44b00ad`, Apache-2.0

- **Architecture:** Go autonomous LLM pentest loop (`cmd/xalgorix`, `internal/agent`, `internal/tools`, `internal/llm`, `internal/web`), embedded dashboard, per-scan ledger/state/checkpoint, tool orchestration/external command management.
- **Real operational capabilities:** autonomous agent tool loop, artifact surface ingestion (OpenAPI/HAR/Postman/Burp/APK), browser route/confirmation patterns, deterministic verifiers (`verify_sqli`, `verify_ssti`, `verify_xxe`, `verify_path_traversal`, `verify_timing`, `verify_authbypass`, `verify_oob`, `authz_matrix`), OOB callback infrastructure, bounded multi-agent delegation, evidence-gated reporting.
- **Vulnerability coverage / verification:** broad tool/module-driven coverage with deterministic confirmers and OOB patterns; actual real-world coverage depends on LLM orchestration/external tools.
- **Recon / execution:** external tool orchestration/auto-install, browser tools, artifact ingestion; shell/tool execution is host-capable with best-effort denylist, not operation-bound approval.
- **Evidence / safety / reliability:** scan ledger/checkpoints and OOB; safety relies heavily on prompt compliance plus local/metadata guards; no general engagement allowlist or per-request approval authority comparable to Zetsu.
- **Strengths:** autonomous AI loop, broad external tool leverage, browser/artifact surface workflows.
- **Weaknesses:** prompt-heavy safety, host execution risk, provider/API dependency, less deterministic governance/evidence than Zetsu.
- **Adopted/independently implemented concepts in Zetsu:** OOB/callback verification correlation (previously and this phase) and deterministic verifier patterns, implemented natively; no code copied.
- **Where Xalgorix remains stronger:** autonomous LLM planning/tool execution breadth, external scanner integration and real-world breadth.

### Vigolium — commit `ef97262`, MIT

- **Architecture:** large Go scanner/workbench (`cmd/vigolium`, `internal/`, `pkg/`, `platform/`), 337 built-in modules (218 active / 119 passive), sandbox/workbench/platform layers, module registry, scan state/persistence.
- **Real operational capabilities:** DNS/TLS/port recon, browser crawl, JS AST intelligence, soft-404/Fibonacci discovery, SPA/Next.js/source-map extraction, OpenAPI/Postman/WSDL/HAR ingestion, GraphQL/MCP/gRPC scans, broad vulnerability modules, browser DOM confirmation, SSRF/XXE/OAST, differential access control/race, proof recipes/reverification, SARIF/HTML/PDF/JUnit reports, agent/autopilot/extension patterns.
- **Vulnerability coverage / verification:** broadest module coverage of the four; includes proof-recipe and re-verification patterns; module semantics vary and embedded wordlists/asset provenance need review.
- **Recon / execution:** very broad; centralized scope/send guard, safe GET/HEAD mode, cross-host header stripping, offline mode; agent mode/extensions weaker safety; portsweep bypass caveats.
- **Evidence / safety / reliability:** strong centralized safety engine and machine-readable scan plans/events; less operation-bound approval/Evidence-chain/critic-review architecture than Zetsu.
- **Strengths:** scanner breadth, recon/content discovery, JS/API/GraphQL/gRPC module depth, proof recipes.
- **Weaknesses:** enormous surface/complexity, unresolved bundled wordlist provenance, agent/extension safety risks, no equivalent reviewer/evidence governance.
- **Adopted/independently implemented concepts in Zetsu:** browser confirmation workflow patterns, differential/race verifier patterns, proof-recipe re-verification concepts (native implementations; no code/wordlists copied).
- **Where Vigolium remains stronger:** module breadth, JS AST/bundles, protocol/API/GraphQL/gRPC coverage, built-in recon/discovery tools.

### RedAmon — commit `29bce24`, v8.0.6, MIT

- **Architecture:** large Python/Next.js/Neo4j/Postgres platform; Python recon pipeline, LangGraph/ReAct agent with phase/approval gates, Fireteam/multi-agent/LATS/background jobs, 5 system MCP servers + user MCP, per-user Kali sandboxes, Dockerized scanners/capture proxy, Next.js/Prisma/Postgres control plane with RBAC, Neo4j attack-surface graph, report generator.
- **Real operational capabilities:** ~30 recon tool integrations (subdomain/DNS/port/HTTP/tech/content/JS/API/GraphQL/cache/takeover/vhost/origin/supply-chain/cloud/AI surface), credential-free capture proxy/redacted corpus/host-pinned replay, proof-based candidate-vs-demonstrated promotion, circuit breakers/coverage degradation, admission scheduling, sandbox leases/fencing.
- **Verification / evidence:** capture/redaction/proof promotion and graph provenance; lacks Zetsu's deterministic class-verifier + critic/panel approval gates and operation-bound per-request approval chain.
- **Safety / reliability:** strong resolved-IP pinning/egress guard, filtered Docker broker, per-user sandbox contracts; known fail-open defaults, raw shell/code/sandbox bypass risks, external tools with separate AGPL/GPL obligations.
- **Strengths:** broadest recon/capture/platform orchestration, multi-agent/sandbox infrastructure, production control plane.
- **Weaknesses:** heavy stack/dependencies, complex deployment, prompt/agent safety gaps, no dedicated deterministic class verifier breadth comparable to Zetsu.
- **Adopted concepts:** session/profile capture custody, redaction/evidence patterns and stateful orchestration concepts used natively; no code copied.
- **Where RedAmon remains stronger:** recon breadth, traffic capture/corpus, multi-agent/sandbox isolation platform, cloud/API surface inventory.

### AgntX-Hunter — commit `78ff100`, MIT framework

- **Architecture:** Python stdlib coordination/evidence framework around 17 OpenCode agents, 25 skills, 140 playbooks, legacy reference corpus; runtime ZIP is source snapshot; no shipped tests.
- **Real operational capabilities:** scope canonicalization, pinned-IP HTTP/HTTPS probing, SQLite rate limit/429 suppression, lease/fence tokens, authorization generations, gateway receipts, differential replay/owned-canary validation, PoC queue, scheduler/dispatch pump, bounded process trees, durable report jobs, loopback tokenless dashboard, redaction, nmap XML ingestion, lexical knowledge index.
- **Verification / coverage:** validation is deliberately narrow (GET status/body hash replay); browser/injection/auth/stateful/OAST/session engines rely on LLM prompts/skills/playbooks.
- **Safety:** strong fail-closed scope/pacing/fencing/evidence design; agents have shell and can read scope/lease secrets; tokenless dashboard lacks auth boundary.
- **Strengths:** OpenCode agent/skill orchestration framework, playbook corpus, durable lease/fencing/receipt/report patterns.
- **Weaknesses:** no real vulnerability engines/test suite; relies on external agents; weaker operational verification.
- **Adopted concepts:** durable receipt/fencing/report patterns and playbook methodology; no code copied.
- **Where AgntX remains stronger:** agent/skill framework organization and OpenCode-centric workflow; potentially flexible LLM-driven orchestration.

---

## P. Head-to-Head Competitive Results

| Dimension | Zetsu | Xalgorix | Vigolium | RedAmon | AgntX-Hunter | Evidence level / conclusion |
|---|---|---|---|---|---|---|
| Autonomous research lifecycle | Lifecycle + orchestrator + hybrid hunting; new stateful/browser paths not all auto-selected | LLM autonomous agent/tool loop | Broad scanner/workbench + agent patterns | Graph agent/Fireteam + recon pipeline | OpenCode agent/skill framework | Source-level; Xalgorix/RedAmon broader autonomy; Zetsu more structured/evidence-gated. |
| Vulnerability breadth | 53 canonical (30 operational with restrictions, 18 partial, 2 discovery, 3 unrepresentable) + 17 candidates | Broad tool/module-driven verifiers | 337 modules (218 active/119 passive) | Broad recon + scanner wrappers | Large playbook/skill corpus, little native engine | Source + practical Zetsu tests; Vigolium clearly broadest modules; RedAmon broadest recon. |
| Real verification | Deterministic class verifiers, controls, critic/panel, exact Evidence | Deterministic confirmers + prompt/tool loops | Broad modules + proof recipes/reverification | Capture/proof promotion, LLM agents | Narrow replay receipts | Zetsu strongest deterministic governance; Vigolium/Xalgorix stronger breadth. |
| Stateful/concurrency | Loopback scenario runner; BL-01–06 tests; exact approvals | Agent/tool execution (not approval-bound) | Differential/race modules | Replay/prompts/threaded helpers | Prompt/playbook only | Zetsu has genuine governed loopback stateful workflow; competitor breadth unverified end-to-end. |
| Browser/DOM | Read-only MCP browser + DOM XSS governed probe; real Playwright tests; no active DAST | Browser route/confirmation/tooling | Browser crawl/DOM confirmation/JS AST | Playwright/capture ecosystem | Skills only | Zetsu real DOM XSS evidence; Vigolium/RedAmon broader browser/capture tooling. |
| OAST | Controlled receiver + SRF-01 + approval-bound XXE body + correlation Evidence | OOB infrastructure + verifier | OAST modules | Uses interactsh via prompt/shell | None | Zetsu governance/correlation strong; competitors broader OOB integration/breadth. |
| Recon | Bounded live recon/wordlist/soft404/import/browser capture | External tools/surfaces | Very broad | Broadest multi-tool platform | Objective helpers/nmap XML | RedAmon/Vigolium clearly stronger breadth; Zetsu safer/bounded. |
| Evidence/governance | Encrypted Evidence, hashes, access audit, critic/review panel, approval/permit/scope/ROE | Ledger/checkpoints, prompt-heavy safety | Scan state/plans, safety guard | Capture/RBAC/broker | Receipts/leases/fencing | Zetsu strongest end-to-end governance/evidence architecture. |
| Practical benchmark | 39/39 controlled loopback benchmark tests; release suite | No equivalent end-to-end run (no provider config) | No equivalent end-to-end run | Full stack blocked by host deps | No shipped suite; release manifest check partial | Zetsu only one with fresh controlled end-to-end results; not equivalent competitor execution. |

**Comparison conclusions:**
- **Zetsu vs Xalgorix:** Zetsu stronger in governance/evidence/verification discipline and controlled deterministic testing; weaker in autonomous breadth/tool orchestration. **Zetsu not stronger overall.**
- **Zetsu vs Vigolium:** Zetsu stronger in authority/evidence/verification/review governance; Vigolium much stronger in scanner/recon/JS/API/protocol breadth. **Zetsu not stronger overall.**
- **Zetsu vs RedAmon:** Zetsu stronger in deterministic verification/evidence/governance; RedAmon much stronger in recon/capture/sandbox/platform breadth. **Zetsu not stronger overall.**
- **Zetsu vs AgntX:** Zetsu materially stronger in implemented vulnerability testing/verification engines and encrypted Evidence; AgntX stronger in OpenCode agent/skill orchestration patterns. **Zetsu stronger in operational testing capability, not benchmarked real-world yield.**
- **Zetsu vs all four combined:** **not stronger.** Combined competitor capabilities span far broader reconnaissance, scanning modules, browser/JS/API/protocol automation, traffic capture and agent orchestration. Zetsu remains stronger in governance/evidence/deterministic verification; combined comparison is analytical, not an observed benchmark.

---

## Q. Final Competitive Verdict

1. **Strongest overall under tested conditions:** No four-way equivalent end-to-end benchmark was possible. **Vigolium** has the strongest broad scanner/module/recon implementation among the competitors; **RedAmon** has the broadest recon/capture/platform stack; **Xalgorix** has the strongest autonomous LAN/tool-agent loop; **Zetsu** has the strongest evidence/governance/deterministic verification architecture and the only fresh controlled end-to-end benchmark evidence in this phase.
2. **Strongest for important tasks:** Xalgorix — autonomous tool orchestration; Vigolium — module/recon/JS/API/GraphQL/proof-recipe breadth; RedAmon — recon/capture/sandbox/control-plane breadth; AgntX-Hunter — OpenCode agent/skill framework/playbook orchestration; Zetsu — scope/ROE/approval/permit/Evidence integrity, deterministic verification, critic/review gates, governance, controlled stateful/browser/OAST workflows.
3. **Is Zetsu stronger than all four in actual practical use?** **No proven basis, and analytical assessment says no overall.** It is stronger in specific trust/verification dimensions; it is not shown to outperform their combined breadth/autonomy on real authorized targets.
4. **Proven vs inferred vs unknown:** Proven — Zetsu's controlled loopback behavior, precision matrix, real browser DOM detection/negative control, AUTH-05 approval/evidence behavior, scenario/race verifier behavior, XXE/SSRF OAST correlation, full suite/release gate/soak, safety-enforcement tests. Inferred — competitor breadth from source code/module counts/architecture and limited CLI smoke checks. Unknown — comparative real-world finding yield, time-to-valid-finding, false-positive rates on representative applications, and competitor behavior under equivalent authorized conditions.
5. **What prevents Zetsu from being strongest:** limited live class breadth, loopback-only new workflows not auto-orchestrated, missing browser DAST/framing/JS dataflow/GraphQL/WebSocket/TLS/CMS/cloud engines, external providers/MCP disabled, and no comparative real-target benchmark.

---

## R. Remaining Gaps and Restrictions

### Engineering gaps (prioritized)

| Priority | Gap | Impact / prerequisite / next action |
|---|---|---|
| P0 | 18 canonical PARTIAL classes lack governed live execution; 3 unrepresentable (`INJ-10`, `BRW-03`, `BRW-05`); 2 discovery-only | Complete governed class workflows and missing browser/parser/source-to-sink primitives; keep exact approvals/safety review. |
| P0 | New DOM/AUTH-05/XXE/scenario services not automatically selected by orchestrator/hypothesis engine; AUTH-05/XXE lack CLI/dashboard | Wire into research brain with contextual strategy selection and durable workflow state; add CLI/dashboard controls. |
| P0 | New stateful/browser/XXE workflows loopback-only | Safety review + pinned-resolver-aware browser mediation before non-loopback release. |
| P0 | No fair end-to-end competitor benchmark on equivalent authorized target corpus | Build local multi-architecture benchmark apps with equivalent provider/tool configuration and run all systems; record observed detection/FP/evidence yield. |
| P1 | Recon/JS/API/GraphQL/WebSocket/protocol breadth below competitors | Build native JS AST/route/parameter discovery, GraphQL/WebSocket transports, broader content discovery; do not simply wrap scanners without governance. |
| P1 | 17 universe candidates unsupported/partial/disabled | DDR-02 decisions + deterministic verifiers where warranted; do not inflate canonical taxonomy. |
| P1 | Browser DAST/interaction/form/frame/source-sink limited; no active frame probe | Add controlled form/interaction and framing tests behind safety review; extend DOM model. |
| P1 | AUTH-05 MFA/SSO/expiry/multi-identity live automation absent; session state in memory | Extend governed auth fixture/service; durable non-secret state; browser session custody. |
| P1 | Race lacks deterministic start barrier/HTTP2 single-packet/timing classification; cancellation/resume absent | Add controlled barrier/coordination and recovery semantics in loopback lab. |
| P2 | Adapter registry defaults mock/disabled; legacy static mock dashboard remains | Preserve approved-live vs mock separation; make live/real adapter composition clearer in docs/CLI; do not enable prohibited external integrations. |
| P2 | Registry still 334 PARTIAL requirement entries; many architecture requirements broader than security testing | Continue honest incremental updates; avoid relabeling without implementation/evidence. |
| Out of scope | 3D Case Board | Deferred; untouched. |

### Approved restrictions (not engineering gaps)

- External MCP execution/provider integrations/research adapters/mailbox/submission adapters remain disabled by design until explicit safety review/registration.
- Active browser DAST, shell/scanner automation, autonomous exploit chains, public OAST without explicit receiver, destructive automation remain outside approved boundary.
- Loopback-only restrictions on new workflows and local OAST default bind are intentional safety boundaries.

---

## S. Verification and Reproduction

### Exact commands / evidence locations

- Controlled practical benchmark:
  - `PYTHONPATH=src python3 scripts/run_practical_benchmark.py`
  - Artifact: `reports/practical-benchmark-results.json`
  - Result: 6 scenarios, 39 tests, 52.856 reported seconds, all PASS.
- Coverage matrix:
  - `PYTHONPATH=src python3 scripts/generate_vulnerability_coverage.py`
  - `PYTHONPATH=src python3 scripts/generate_vulnerability_coverage.py --check` → 53 canonical, 70 total entries, 30 operational.
  - Artifacts: `reports/vulnerability-coverage-matrix.json/.md`.
- Engine verification: `PYTHONPATH=src python3 scripts/verify_engines.py` → **13/13 checks passed**.
- Registry validation: `PYTHONPATH=src python3 scripts/architecture_registry.py --check` → **Registry OK: 355 entries**; implementation 20 complete / 334 partial / 1 missing; runtime 219 local real / 124 synthetic-mock / 11 disabled / 1 blocked; governance 353 approved / 2 deferred.
- Targeted tests this phase:
  - `tests.test_scenario_runner` → 12 tests OK in ~3.0s (new BL scenarios + CLI roundtrip).
  - `tests.test_vulnerability_coverage` → 8 tests OK.
- Controlled local soak: `PYTHONPATH=src python3 scripts/soak.py --cycles 1 --data-dir /tmp/opencode/soak-benchmark` → 1 cycle 11.702s, status OK.
- Final release gate (`./scripts/release_check.sh --with-soak`): **EXIT 0 / release check: OK**.
  - Full suite: **Ran 2,571 tests in 541.946s (294 jobs, 4 workers) — OK (skipped=1)**.
  - Registry: **Registry OK: 355 entries**; implementation 20 complete / 334 partial / 1 missing; runtime 219 local real / 124 synthetic-mock / 11 disabled / 1 blocked; governance 353 approved / 2 deferred.
  - Live transport gate: enabled with activation-token refusal check passed.
  - Soak: cycle 1 `9.289s, 9831532 bytes, 3504766 allocated, RSS 64856 KB, findings 10`; cycle 2 `8.602s, 9892876 bytes, 3522754 allocated, RSS 66080 KB, findings 10`; **status: OK, growth checks: evaluated**.
- Competitor controlled/smoke checks this phase:
  - `/home/ryder/.local/bin/xalgorix --version` → `xalgorix v4.6.236`; `--help` works; no provider configured/no autonomous scan run.
  - `/tmp/opencode/vigolium-bin -M -j` → 337 modules (218 active / 119 passive); `scan --help` works; no scan run.
  - AgntX `VERIFY_PUBLIC_RELEASE.py` → checked 335 files, no missing/changed/invalid; strict mode reported expected repository metadata/docs extras as unexpected; no shipped test suite.
  - RedAmon full stack not runnable (host lacks Docker/Neo4j/Postgres/LangGraph/pytest/Node deps); prior report's controlled unit checks remain historical evidence.

### Reproducibility notes

- Loopback labs use ephemeral ports and temporary SQLite/encrypted Evidence directories.
- No external target contacted; no credentials/PII added to fixtures.
- Browser tests skip honestly if host-discovered MCP browser server is absent; this environment had Playwright MCP available.

---

## T. Git and Repository State

- **Starting commit:** `246d2e9` (`Record final verification results and commit reference in capability completion report`).
- **Branch:** `main`; starting clean, 5 commits ahead of `origin/main`.
- **Implementation changes this phase:** expanded universe candidates, scenario CLI, additional distinct business-logic scenario tests, practical benchmark runner/artifact, README update.
- **Final implementation commit:** `e93331b` (expanded vulnerability universe, scenario CLI and competitive benchmark report; report-finalization commit follows on `main`).
- **Report-finalization commit:** follows on `main`.
- **Remote:** not pushed.
- **Working tree:** clean after final commit.
- **Generated artifacts:** `reports/vulnerability-coverage-matrix.json/.md`, `reports/practical-benchmark-results.json`, final report updated; no stale claims intentionally left unacknowledged.
- **3D Case Board:** untouched.

---

## U. Final Readiness Certification

**Certification: PARTIALLY COMPLETE.**

Justification:
- Zetsu's controlled local-lab research workflow is operational and practically verified for the 23 read-only live classes, governed browser DOM XSS, AUTH-05 cookie lifecycle, bounded stateful/concurrency scenario subset, and approval-bound OAST XXE body workflow, with strong scope/ROE/approval/permit/Evidence/verifier/review controls.
- Zetsu is **not fully operationally complete** because 0/53 canonical classes are unrestricted `FULLY_OPERATIONAL`; 18 are partial, 2 discovery-only, 3 unrepresentable; 17 universe candidates are unsupported/partial/disabled/discovery-only; the new stateful/browser/XXE paths are loopback-only and not automatically orchestrated; and no fair end-to-end competitor benchmark on representative authorized targets was executed.
- Therefore Zetsu **cannot currently be claimed stronger than all four competitors** or operationally complete; it is a materially stronger governed, evidence-first research core with concrete controlled-test results and clearly documented remaining engineering and safety boundaries.
