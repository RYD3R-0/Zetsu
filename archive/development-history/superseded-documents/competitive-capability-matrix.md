# Competitive capability matrix (four repositories)

**Current reassessment snapshot (2026-12-19):** inspected checkouts (isolated
research copies, not imported into Zetsu) are
`/tmp/opencode/competitors/{xalgorix,vigolium,redamon,agntx-hunter}` at commits
`a1c8c087`, `ef97262b`, `c0dc5f83`, `78ff100d`. The authoritative current
comparison, practical benchmark outcomes, verdicts and roadmap are in
`docs/architecture/competitive-reassessment-final-2026-12-19.md` and the
“Final post-completion reassessment” section at the end of this file. Earlier
sections below are preserved as historical comparison records from prior
snapshots (previously `44b00ad`, `ef97262`, `29bce24`, `78ff100`); where an
older summary conflicts with the final section, the final section supersedes
it.

## Licenses and reuse boundary

| Repository | License | Reuse decision |
|---|---|---|
| Xalgorix | Apache-2.0 (embedded skill corpus provenance unclear) | Ideas/patterns only; no code copied |
| Vigolium | MIT | Ideas/patterns only; no code copied |
| RedAmon | MIT | Ideas/patterns only; no code copied |
| AgntX-Hunter | MIT | Ideas/patterns only; no code copied |

No competitor source, dependency, binary, or skill corpus was copied or imported.
Every change below is a native Zetsu implementation preserving Zetsu's policy
gateway, permit issuer, effect authoriser, approval, and Evidence contracts.

## Comparison matrix

| Capability | Source repository / location | Evidence of operation | Zetsu equivalent | Zetsu status | Gap / proposed improvement | Compatibility / verification |
|---|---|---|---|---|---|---|
| Independent deterministic class verifier with baseline + control | Xalgorix `internal/agent/verify_*.go` (e.g. `verify_sqli.go`, `verify_ssti.go`, `verify_path_traversal.go`, `verify_csrf.go`) | Go verifiers + tests; called from agent verification flow | `class_verifiers.py`, `access_verifiers.py`, `injection_verification.py`, `sql_verification.py` | Already superior: Zetsu verdicts are fail-closed and Evidence-bound, with precision matrix | Adopt the stricter baseline/control discipline for new classes | Compatible; independently followed in new verifiers/plans |
| Class-specific state-changing verification with baseline/control | Xalgorix verifier set; Vigolium proof recipes (`pkg/modules/active/sqli_time_blind/scanner.go` `timingProofRecipe`) | Code + tests | `live_class_attempt.py`, approval-bound state-changing probe path | Implemented in this session (was partial for 12 classes) | Shared primitive: STATE_CHANGING scope, deterministic probe plans, recovery plans, per-step fingerprint approvals, BLOCKED_BY_POLICY retry | Native Zetsu; verified by `test_live_orchestration.py` and precision matrix |
| Multi-step / chained verification (identity change -> login, write -> read-back) | Xalgorix `authz_matrix.go`; Zetsu ledger | Code + tests | New companion-path support in `claim_integrity.live_class_claim_scope` / `map_attempt_evidence`, validated against discovered feature paths | Implemented this session for AUTH-02 and INJ-02 | Companion exchanges only from recon-discovered same-engagement paths; never invented | Compatible; tests cover positive/safe/false-positive path |
| Attack-surface import / API inventory (OpenAPI, HAR, Postman, Burp) | Xalgorix `internal/attacksurface/attacksurface.go`; Vigolium `pkg/input/*`; RedAmon recon modules | Source + tests | Zetsu live recon, sitemap/crawl/JS bundle discovery, surface import (`surface_import.py`) | Equivalent / partially different scope | No new implementation required this batch; candidate for later if an authorized import gap is demonstrated | Architecture-compatible; not changed |
| Browser/JS application analysis | Vigolium browser crawl/JS AST modules; RedAmon capture/replay | Source + tests; external browser dependency | `browser_dom_attempt.py`, `browser.py`, `live_recon.py` bundle discovery | Governed loopback browser DOM probe exists; active browser DAST deliberately disabled | Do not add active browser DAST (architecture/safety boundary) | Incompatible as active feature; keep opt-in read-only |
| OAST / SSRF callback correlation | Xalgorix `internal/oob/*`; Vigolium OAST modules | Source + tests | `oast.py`, `oast_body_probe.py`, SRF-01/SRF-02 live classes | Already implemented with redaction + correlation + precision tests | No adoption needed | Compatible; existing |
| Scope / egress policy gate at send time | Vigolium unified send gate; AgntX `pentest/framework/scope.py`, `probe.py`; Xalgorix `internal/scopeguard/*` | Code + tests | `policy.py`, `live_transport.py`, `effect_authorisation.py`, `program_policy.py`, `origin_policy.py` | Already strong; fail-closed and tested | No new bypass; companion paths validated against engagement endpoints and still pass policy gateway/permit/effect boundary | Preserved; enforcement tests unchanged |
| Bounded recon / crawl budgets | Zetsu ledger; all competitors have bounded scan presets | Source | `live_recon.py` depth budgets | Improved this session: DEEP crawl page/path ceilings and sitemap budget raised to cover real discovered surfaces (previously truncated a 51-link lab); still bounded | Verified by precision matrix full-link coverage and recon tests | Native; budget remains explicit |
| Evidence integrity / winner artifacts | RedAmon graph persistence; AgntX receipts; Xalgorix checkpoints | Source + tests | Encrypted Evidence, hash chain, projection, ownership/freshness | Already superior for Zetsu's threat model; new classes store bounded/scrubbed facts only (AUTH-03 disclosure marker; MIS-01/03 booleans) | No change to Evidence contracts | Compatible; all acceptance tests inspect Evidence |
| Approval / human gate for state changes | AgntX leases/scope; Xalgorix local guards; RedAmon sandboxes | Source + tests | `store` approvals, `effect_authorisation`, `live_request`, `live_class_attempt` | Existing approval boundary; extended to class probes without weakening | Each state-changing step needs exact fingerprint approval; missing approval = BLOCKED_BY_POLICY, retryable | Enforcement tests include generated approvals and refusal path |
| Autonomous LLM/agent tool loop | Xalgorix agent loop; RedAmon multi-agent; AgntX OpenCode agents | Source + tests | Zetsu research agents/orchestrator are policy-gated, no shell runner | Different architecture; intentionally not adopted | Rejected: would violate Zetsu's no-unrequested agent-tool-loop boundary | Incompatible |
| Broad external scanner orchestration (nuclei/ffuf/etc.) | Xalgorix terminal tool installs | Source | Not adopted; Zetsu uses governed read-only probes | Rejected | Would add scanner/exploitation surface outside approved architecture | Incompatible |
| Sandboxed per-user execution platform | RedAmon `agentic/sandbox_*`, `recon_orchestrator/*` | Source + heavy tests | Zetsu local-first single-user model | Not needed | No business requirement; would add Docker/platform dependencies | Not adopted |
| Deterministic report/queue integrity | AgntX report/report_jobs; RedAmon reports | Source | Zetsu reporting/review panel/report lifecycle | Equivalent | No change | Existing tests |

## What was adopted as reusable patterns (not code)

1. **Baseline/control pair discipline for each class verifier** (Xalgorix
   verifier family): new live plans always pair a baseline/control exchange with
   the attack exchange, and safe controls are asserted in tests.
2. **Exact-operation approval + recovery plan for every state-changing step**
   (Zetsu DDR-07 + competitor approval discipline): implemented generically so
   one primitive covers AUTH/AZ/INJ/SRF/BRW state-changing classes.
3. **Companion endpoint discovery only from observed surface** (Vigolium /
   RedAmon recon inventory idea): AUTH-02 login and AZ-07 alternate interface
   are selected only from paths already discovered for the same Engagement.
4. **Bounded recon expansion when real surfaces exceed fixed ceilings**: raised
   Zetsu's DEEP crawl/sitemap ceilings after the precision lab demonstrated
   silent truncation, while keeping explicit budgets.

## Rejected as incompatible or redundant

- Competitor autonomous shell/LLM tool loops, external scanner installation and
  Kali sandbox execution (violates Zetsu's approved architecture and AGENTS
  boundaries).
- Active browser DAST (Zetsu browser probing remains governed read-only).
- Replacing Zetsu's deterministic verifiers with LLM judgement or competitor
  proof recipes.
- Copying any competitor source or embedded skill corpus (license/provenance).
- Request-smuggling (BRW-05), client-side data-flow (INJ-10) and AUTH-04 MFA
  bypass were closed after the initial four-repository comparison with native
  Zetsu primitives (loopback native parser-pair probe; governed loopback browser
  sink instrumentation; researcher-context-aware MFA-gate probe). No competitor
  source was copied. See `remaining-work-analysis.md` Batch 6 for the exact
  implementations and restrictions.

## Verification

- `docs/architecture/remaining-work-analysis.md` holds the implementation
  ledger for the batches.
- `tests/test_live_orchestration.py`,
  `tests/test_access_verifiers.py`, `tests/test_precision_matrix.py`
  exercise positive, negative, false-positive, approval, refusal, Evidence, and
  end-to-end paths.
- Precision matrix: 55 seeds / 54 controls across 42 live classes (30 read-only,
  12 approval-bound) plus dedicated browser client-flow and parser-pair
  scenarios, 0 false positives, multi-pass exact-approval operator loop.
- Full suite, `scripts/verify_engines.py`, and practical benchmark results are
  recorded in the ledger.

## Final closure comparison (post-closure checkpoint)

Inspected checkouts remain at `xalgorix 44b00ad` (Apache-2.0), `vigolium ef97262`
(MIT), `redamon 29bce24` (MIT), `agntx-hunter 78ff100` (MIT). No competitor
source was copied; all Zetsu changes are native implementations.

| Dimension | Xalgorix | Vigolium | RedAmon | AgntX-Hunter | Zetsu |
|---|---|---|---|---|---|
| Architecture | Go agent loop + external tool orchestration + verifier package; host-dependent Kali tools | Large native Go scanner platform: 215 active/119 passive module dirs, browser/JS/API/GraphQL, queues/server | Python multi-service platform: recon, 12 scanner groups, graph DB, MCP, agents, sandboxes | Small stdlib Python coordination layer around OpenCode agents | Single control plane Orchestrator + Execution Authority + policy gateway + encrypted Evidence; deterministic mock and governed live stacks |
| Autonomous intelligence | Strong LLM agent loop, planner, budget/checkpoints, sub-agents; depends on model/provider keys and prompt discipline | Broad scanner orchestration and agent/extension ecosystem; not a deterministic multi-step business-logic planner | Strong multi-agent + LangGraph + graph context + fireteams; LLM-dependent confirmation | Prompt/skill driven; framework coordinates agents rather than deciding vulnerability logic | Evidence-driven hypothesis prioritization, adaptive reassessment, specialist advisory assignments, capability router; deterministic verifier authority; no unrestricted shell/LLM loop |
| Research workflow | Discovery -> tool planning -> specialist waves -> verification/reporting, LLM-driven | Scan/plan -> module execution -> proof/reverify -> exports/server; workflow largely scanner-plan driven | Recon/capture -> graph -> agents/scanners -> report; platform orchestration heavy | Lease/queue/task handoff around OpenCode agents | Discovery -> understanding -> competing hypotheses -> prioritization -> specialists -> plans -> execution authority -> deterministic verification -> critic/panel -> learning -> rediscovery; demonstrated end-to-end |
| Reconnaissance | External ProjectDiscovery/Kali tool orchestration | Native content discovery, browser crawl, JS AST, API/GraphQL modules, passive harvest | Broadest recon service suite, traffic capture/replay, authenticated sessions | None native (delegates to host tools) | Bounded live recon (crawl/sitemap/bundles/wordlist/browser seeds), surface import; narrower than RedAmon/Vigolium |
| Vulnerability coverage | Large external-tool/LLM pipeline with class-specific verifiers for several families | Very broad native module catalog (200+ active, 100+ passive); heuristic FP residual risk outside opt-in | Broad scanner integrations + agentic attack surface; less deterministic class verifier ownership | Prompt/playbook references only | 53/53 canonical classes have governed execution/verifier paths with honest restrictions; lower total module count than Vigolium |
| Browser/JS | Go-rod CDP browser + extension bridge, page agent; broad browser interaction | Native browser crawl + JS AST/jstangle modules, scoped browser profiles | Capture proxy/replay + agent browser tooling | OpenCode agent tools only | Governed loopback read-only DOM XSS and client-flow instrumentation (async sink hooks), explicit opt-in; no active browser DAST |
| API/GraphQL | External tools + attack-surface import; LLM tests | Deep native API/GraphQL/JWT/gRPC/traffic tooling | API/GraphQL scanners + capture proxy + code intel | Prompt-driven | REST/GraphQL claim scopes, governed API/auth classes; narrower module breadth than Vigolium |
| Business logic/stateful | Agent + external tools; limited deterministic state machine | Explicitly weak (no general deterministic business-logic/chain engine) | Agent-driven workflows; heavy LLM dependence | Prompt-driven | BL-01..06 loopback governed scenario runner, race/concurrency, exact per-step approvals; deterministic verifiers |
| Verification | Strong class verifier family with baseline/control; independent verifier pass | Differential reconfirmation, proof recipes, endpoint volatility, deterministic rerun | Mixed scanner + LLM interpretation | Two-tier validation/receipts framework, no native engines | Strongest fail-closed Evidence-only deterministic verifiers for all 53 canonical classes; 55-seed/54-control precision matrix 0 FP |
| Evidence/integrity | Tool archive/checkpoints; mostly file JSON/JSONL, app-level provenance | Output/report artifacts; provenance but no encrypted hash-chained evidence store by default | Graph DB/artifacts + reports; tenant-scoped persistence | Gateway receipts + leases; strong coordination receipts | Encrypted Evidence, hash chain, projection/scrubbing, ownership/freshness, manifest/backup; strongest integrity boundary |
| Integrations/tools | Widest external CLI/tool ecosystem, providers, proxy, MCP-like agent tools | Wide REST server, queues/DB, exports, extensions, browser, OAST; not MCP server | MCP, graph DB, Docker/Kali/sandbox, many scanners, webapp | OpenCode/MCP/skills integration focused; no scanner integrations | Shared ToolCatalog with grants/audit, MCP browser adapter opt-in, OAST, parser-pair, surface import; smaller external tool ecosystem |
| Agents/collaboration | Main agent + sub-agents + specialist waves + planner | Module/agent ecosystem; broad automation | Multi-agent, fireteams, sandbox router, persistent checkpoints | Agent/skill orchestration; no native engines | Advisory specialist roster + work products + review/panel/critic; deterministic conflict/review gates; no autonomous shell agents |
| Safety/governance | Scope guard, request guard, sandbox guidance, Docker/Kali isolation; root/privileged deployment assumptions | Scope/egress policy gate and server auth; project separation explicitly not multi-tenant isolation; no agent sandbox | Permissive defaults, agent egress conditional, high-privilege containers; sandbox platform strong | Strongest standalone scope canonicalization/leases/atomic pacing; safety depends deployment isolation; agent has shell | Mandatory scope/ROE, policy gateway, single-use permits, effect authoriser, exact approvals consumed at effect boundary, activation token, kill switch, encrypted Evidence; strong default fail-closed |
| Reliability/performance | Go fast, checkpoints, budget guards; external tool availability variable | Compiled Go, queue/DB persistence, large test surface; complexity/supply-chain surface | Durable jobs/recovery/sandbox reconcile, resource governor; Docker/Neo4j/Postgres stack heavy | Stdlib lightweight, leases; no dedicated scanner engines | Deterministic local suite 2624 tests, soak/checkpoint/recovery, bounded budgets; live sweep slower due strict governance; mock-only local first |
| Usability/operability | CLI + rich web UI, service install, provider setup | CLI + REST server + browser UI assets; large config surface | Webapp + Docker stack + multi-service operations; heavy setup | OpenCode dashboard wrapper + install scripts | CLI + dashboard + approvals + audit + coverage pages; single-node local-first, simpler deployment; smaller UI/ops surface |
| Reporting | Reports/PDF/checkpoints/CVSS/impact | Broad exports/reports/proof recipes | HTML reports/graph attack chains/CVEs | Framework report/queue integrity | Draft reports only after verification + critic + role-separated panel; researcher approval gate; report library/outcomes; no auto submission |

### Evidence levels

- **Zetsu:** fresh local controlled source/test/benchmark evidence: 2624 tests OK
  (skipped=1), 10-scenario practical benchmark all PASS, 55 seeds/54 controls 0 FP,
  verify_engines 13/13; no real external target performance claim.
- **Competitors:** static full-source inspection at the commits above plus
  previous local smoke/build checks where available; no equivalent end-to-end
  benchmark was executable in this environment (Xalgorix lacks provider keys/LLM
  runtime and external tools; RedAmon requires Docker/Neo4j/Postgres/LangGraph
  stack; AgntX depends on OpenCode agent runtime; Vigolium build requires
  generated helper assets). Therefore superiority claims are limited to
  inspected implementation characteristics and controlled Zetsu evidence.

### Overall winner and category winners

With available evidence, **Vigolium is strongest overall in native vulnerability
testing breadth and scanner engineering depth** (native modules, browser/JS/API
tooling, queues/server, large test suite), while **Zetsu is strongest in
governance, deterministic verification, evidence integrity, and reproducible
canonical-class acceptance** and **RedAmon is strongest in recon/capture/platform
and sandbox breadth**. **Xalgorix is strongest in open-ended LLM/tool agent
autonomy**, and **AgntX-Hunter is strongest in lightweight scope/lease coordination
primitives but weakest as a standalone security engine**. Because no equivalent
practical benchmark across all five systems could be run, Zetsu does not claim
overall superiority; its defensible lead is in the governed verification and
evidence dimensions plus repeatable local proof.

### Zetsu remaining gaps / adoption candidates

1. Recon/tool breadth: native API/GraphQL/gRPC/JS-AST module depth, passive
   inventory, protocol-specific scanners, traffic capture/replay integration.
2. Autonomous agent breadth: deliberate absence of an unrestricted shell/LLM
   loop is an architectural choice; a governed specialist planning layer could
   improve adaptivity without weakening authority.
3. Browser/API interaction depth: active browser DAST and complex JS app
   understanding remain opt-in/loopback-limited; no broad browser profile/session
   automation beyond loopback DOM/client-flow.
4. Operational scale: single-node local model; no distributed workers, multi-user
   tenancy, or large-scale queue/service API like competitors.
5. External tool adapter ecosystem and richer report export formats (PDF/HTML/DOCX)
   beyond current report library/HTML.

## Fresh source inspection and adoption round (post-`43e2756`)

The four checkouts were inspected again at the same commits (`xalgorix 44b00ad`,
`vigolium ef97262`, `redamon 29bce24`, `agntx-hunter 78ff100`). Source-observed
sizes: Xalgorix 244 non-test Go files; Vigolium 334 active/passive module
directories; RedAmon 1,575 Python test files; AgntX-Hunter 29 stdlib framework
modules, 17 agent definitions and 35 skill directories. No competitor source or
embedded corpus was copied. Provenance caveats noted previously remain:
Xalgorix's 333-file embedded skill corpus and Vigolium's content-discovery
wordlists/JWT lists have uncleared third-party provenance.

### Evaluated capability candidates

| Candidate capability | Competitor evidence | Decision in this round | Zetsu implementation / verification |
|---|---|---|---|
| Technology fingerprinting without keeping response secrets | Vigolium per-module tech detection; RedAmon post-http-probe technology provenance (`tests/test_http_probe_technology_provenance_live.py`) | **Adopted natively** | `technology.py`: bounded header/cookie-name/body-marker rules; only short evidence labels and optional versions are stored. Integrated into `LiveReconEngine` application identity; exposed as grant-gated audited `technology_lookup` tool reading verified Evidence. Tested for clean-response non-fabrication and no cookie/body value leakage. |
| Static JavaScript route/operation/endpoint/source-map/secret-indicator extraction | Vigolium `pkg/jsext`, `pkg/deparos/jstangle`, JS AST modules; RedAmon jsluice/TruffleHog JS recon stages and tests | **Adopted natively (bounded, no code execution)** | `js_analysis.py`: static regex extraction of API/modern paths, GraphQL operation names/types, WebSocket endpoints (userinfo/query stripped), source-map declarations, and secret-indicator categories (counts only). LiveRecon bundle Evidence stores facts, never bundle bodies or secret values; creates low-confidence leads without fetching maps or connecting to WebSockets. Exposed as `bundle_surface_lookup` tool. |
| Browser capture ingestion into endpoint templates for differential analysis | RedAmon mitmproxy capture proxy and HTTP corpus; Zetsu browser adapters already captured traffic | **Adopted natively** | `_ingest_browser_traffic` in `live_recon.py`: same-origin browser captures are parsed into `browser_traffic_events`; off-origin targets dropped; credential headers/query/cookies redacted; response bodies omitted (length retained); existing `TrafficAnalysis` builds endpoint templates/parameters/anomalies. Tested end-to-end against a loopback fixture plus fake browser adapter. |
| Native read-only research tools with grants/audit | Vigolium server/tool ecosystem; AgntX receipts; Zetsu ToolCatalog previously six tools | **Adopted natively** | Two real, local, read-only tools registered with explicit contracts, required `research:read`, engagement-scoped Evidence/feature ownership checks, grant binding, audits and provenance. `mcp:external` remains disabled. |
| External scanner/helper orchestration (nmap, nuclei, jsluice, trufflehog, ffuf, subfinder, browser DAST) | Xalgorix auto-installs Kali/ProjectDiscovery tools; RedAmon 11 scanner images/MCP servers; Vigolium browser/JS/scanner modules | **Not adopted (boundary)** | Adding unrequested scanners, shell/tool execution or active browser DAST is explicitly outside Zetsu's reviewed boundaries; no new egress or execution path was added. |
| Autonomous shell/LLM agent loops and multi-agent sandboxes | Xalgorix agent loop; RedAmon LangGraph/ReAct/sandbox; AgntX OpenCode dispatch | **Not adopted (boundary)** | Zetsu retains deterministic verifier authority and advisory specialists; no unrestricted shell or LLM tool loop. |
| Unauthenticated cloud/asset inventory | RedAmon recon suite; Zetsu ledger | **Still absent by design** | Requires explicit provider/credentials design and safety review; unchanged. |
| OAST/OOB correlation | Xalgorix internal/oob; Vigolium interactsh OAST | **Already addressed** | Existing Zetsu controlled OAST receiver and governed SSRF/XXE paths remain unchanged and stronger for local verification. |
| Scope/lease/pacing coordination | AgntX scope/limits/validation store | **Already addressed** | Zetsu policy gateway/permit/effect authoriser/approval/kill switch remain the enforcement boundary; no competitor code imported. |

### Fresh-round verification

- New suites: `tests/test_recon_intelligence.py` (fingerprints, JS analysis,
  live recon integration, audit-granted tools, loopback browser traffic
  ingestion) and updated `tests/test_ra21_tool_catalog.py` catalog expectations.
- Benchmark scenario added: `recon_intelligence_and_native_tools` in
  `scripts/run_practical_benchmark.py`.
- Final regression results: **2635 tests OK (skipped=1)** via
  `./scripts/test.sh`; **11 benchmark scenarios / 73 tests all PASS**
  (535.806s); **13/13** engine verifications; acceptance matrix **53 canonical /
  53 accepted-with-restrictions / 0 not accepted / 17 candidates**. Prior-run
  baseline at `43e2756` was 2629 tests OK (skipped=1), 10 benchmark scenarios /
  67 tests all PASS, 55 seeds/54 controls across 42 live classes with 0 FP, and
  13/13 engine verifications.

### Honest readiness and superiority verdict after this round

Zetsu now closes part of the recon/JS/tool-ecosystem breadth gap with native,
governed read-only analysis and makes browser traffic capture feed the existing
endpoint-template/anomaly pipeline. It does **not** claim overall superiority:
Vigolium retains the broadest native scanner/module catalog; RedAmon retains the
broadest recon/capture/sandbox platform and graph tooling; Xalgorix retains the
most open-ended LLM/tool-agent autonomy; AgntX-Hunter retains the lightest
scope/lease coordination wrapper. Zetsu's demonstrable lead remains fail-closed
governance, deterministic Evidence-bound verification across all 53 canonical
classes (with explicit restrictions), encrypted/audited Evidence, and repeatable
local proof including the new scenarios. Direct five-system practical comparison
remains blocked by missing provider keys/LLM runtimes, Docker/Neo4j/Postgres/
LangGraph stacks, generated assets, and OpenCode runtime; competitor evidence is
therefore static source/test inspection plus prior local probes, not an
equivalent execution benchmark.

## Advanced API, browser, replay and recon expansion (post-`94e87da`)

The four checkouts were re-inspected at the same commits. Specific source
locations reviewed in this round included Vigolium `pkg/apicontract`,
`pkg/replay/{diff,mutate,send}.go`, `pkg/input/formats`, `pkg/graphqlx`,
`pkg/jsext`; RedAmon `scanners/capture_proxy` and its replay/traffic tests plus
the browser capture/session modules; Xalgorix `internal/attacksurface`; and
AgntX-Hunter `pentest/framework/{scope,probe,validation}.py`. No competitor
source, wordlist, or skill corpus was copied.

| Capability area | Competitor technique observed | Zetsu native implementation now | Honest status/restriction |
|---|---|---|---|
| OpenAPI/Swagger intelligence | Vigolium `pkg/apicontract` plus input format modules; RedAmon API/postman ingestion | `api_intelligence.py`: bounded local-ref schema analysis for operations, parameters, request/response fields, security schemes/requirements, versions/environments, risk indicators, resource relationships; scrubbed `API_SCHEMA_SUMMARY` Evidence and enriched Feature observations | Operational; offline/supplied artifacts or observed responses only; local refs bounded, external refs never dereferenced |
| GraphQL schema and introspection understanding | Vigolium `pkg/graphqlx`; Zetsu existing deterministic GraphQL intent validator | SDL + introspection JSON analyzers producing operations/args/return fields/directives/deprecation/sensitive fields/relationships; GraphQL import through `context import`; `context import-evidence` bridges an approved live `RUNTIME_EXCHANGE` introspection response into schema intelligence; Evidence/leads/NEEDS_CONTEXT hypotheses | Operational for supplied schema or stored approved live exchange response; live introspection POST remains an approval-bound request rather than an automatic action |
| Documented-vs-observed API correlation | Unique gap in inspected competitor code; combines Vigolium proof/differential concepts with RedAmon captured corpus | `correlate_observed`: undocumented endpoints/methods/parameters, auth doc mismatch, undocumented status/content-type/response fields, documented-unobserved; `API_BEHAVIOR_CORRELATION` Evidence; traffic-derived `API_OBSERVED_ENDPOINT` Features and Leads linked to Hypotheses | Operational on captured endpoint templates/traffic and imported schemas; differences are leads, never auto-findings |
| Replay and differential analysis | Vigolium `pkg/replay` diff/mutate/send; RedAmon capture proxy + replay tests and browser traffic corpus | `traffic_replay.py`: credential-safe baseline summaries, response/request diffing, governed replay exclusively through `execute_live_request`, approval-bound state-changing flow, `TRAFFIC_REPLAY_DIFF` Evidence, behavior-diff Leads, CLI replay and read-only event lookup tool | Operational and loopback-proven for read-only and state-changing; captured credentials never auto-replayed; redacted URLs require explicit override; approvals/permits remain single-use |
| Browser research depth | RedAmon capture proxy/authenticated browser workflows; Vigolium browser/JS modules | Real Playwright MCP session capture now collects bounded links/form actions/input metadata without values; `browser_research.py` builds forms/inputs/dynamic routes/API templates/workflows/digest; live-recon Evidence/leads/browser hypotheses | Operational passive browser research with real browser test; active form submission and active browser DAST remain approval-bound/not added |
| Recon metadata and input surface | RedAmon post-http-probe technology provenance/recon stages; Vigolium content discovery; Xalgorix attack-surface inventory | `recon_metadata.py`: HTML input/form/link/manifest metadata, robots policy/sensitive disallow observations, manifest route extraction, observed OpenAPI summary; embedded in live-recon Feature Evidence with deduplicated Leads | Operational bounded passive parsing; no automatic fetch of robots-disallowed/manifest paths; declarations are not findings |
| API/browser tooling ecosystem | Vigolium server/proof tools; AgntX gateway receipts; RedAmon MCP servers | Two additional real read-only Tools (`api_surface_lookup`, `traffic_event_lookup`) with contracts, ownership checks, grants, audit and provenance; `mcp:external` disabled | Operational with grants; external scanner installation, shell execution, and untrusted MCP auto-execution deliberately rejected |
| Autonomous research integration | Xalgorix agent autonomy; RedAmon LangGraph agents; Vigolium agent ecosystem; AgntX OpenCode dispatch | API/browser/schema metadata feeds existing Feature investigations; deterministic `HypothesisEngine` creates competing `NEEDS_CONTEXT` hypotheses; matching Leads move through `OBSERVATION -> VERIFIED_LEAD -> HYPOTHESIS`; Orchestrator end-to-end test on an unfamiliar imported schema | Operational without unrestricted LLM/shell loops; `NEEDS_CONTEXT` hypotheses are preserved and not auto-executed; generic plan-scope failures remain visible rather than hidden |

### Verification and remaining limits for this expansion

- New test modules cover 31 tests across schema/GraphQL analysis, correlation,
  real browser metadata capture, governed loopback replay including approval
  consumption, recon metadata parsing, approved Evidence introspection import,
  CLI import/report/replay and tool grants. The expanded practical benchmark
  passed **15 scenarios / 104 tests** (544.284s); the four new scenarios cover
  API intelligence + Orchestrator lifecycle (5.345s), browser research model
  (0.290s), traffic replay differential (1.136s) and recon metadata (0.121s).
  Class acceptance artifact regenerated clean (53 canonical / 53
  accepted-with-restrictions / 17 candidates); `verify_engines.py` passed 13/13;
  full suite `./scripts/test.sh` passed **2667 tests OK (skipped=1)** in
  994.167s. Baseline at `94e87da` was 2635 tests OK (skipped=1), 11 scenarios /
  73 tests passing (535.806s).
- The table above does not claim overall superiority. Direct equivalent
  five-system execution remains blocked by the environment dependencies recorded
  above; Zetsu's defensible lead remains governed verification, Evidence
  integrity, and now deeper native schema-to-observation-to-hypothesis linkage.
- Remaining gaps: convenience CLI wrapper for building the bounded introspection
  request document (the generic approved `live request` path already works), API
  protocol breadth beyond REST/GraphQL (gRPC/WebSocket schema adapters),
  multi-node scale/queue service, richer report export formats, and
  approval-gated active browser workflow execution beyond the existing
  loopback/governed probes.

## Final protocol and re-entry closure (post-`de87e75`)

Fresh source inspection again confirmed Vigolium native `grpc_surface_audit` /
`websocket_security` / `ws_cswsh` / `ws_injection` modules, Xalgorix gRPC and
WebSocket skill/security references, RedAmon capture/recon/session modules, and
AgntX scope/probe/validation primitives. No competitor code or corpus was copied.

| Area | Competitor state | Zetsu final state | Restriction / disposition |
|---|---|---|---|
| gRPC/Protobuf analysis | Vigolium has active gRPC-Web audit module; Xalgorix has skill guidance; RedAmon/AgntX lack comparable native schema analyzer | Native `.proto` parser with services/RPCs/streaming/HTTP transcoding/message fields/relationships/risk indicators; Evidence/Features/Leads/correlation/`NEEDS_CONTEXT` hypotheses; CLI/ToolCatalog integration | Offline/captured schema only; no live gRPC method invocation or reflection scan; binary descriptor sets not parsed (governance/dependency boundary) |
| WebSocket message-flow analysis | Vigolium websocket security modules and tests; Xalgorix skill guidance | Native transcript + persisted stream analysis of directions/types/transitions/field shapes/sensitive fields/state-changing actions/handshake/query risks; Evidence/Leads/hypotheses/TrafficAnalysis/CLI/tool lookup | Passive transcript/stream evidence only; live browser WS frame capture depends on Playwright MCP; no active frame injection/CSWSH probe |
| Automatic research re-entry | Competitor autonomy is LLM agent-loop or planner driven | Deterministic bounded snapshot/detect/apply on new Features/Leads/Evidence; creates investigations/hypotheses for new surfaces; wired into campaign loop with audit and no execution authority | Queue-only re-entry through existing control plane; no autonomous external actions |
| Combined practical lead | Broad scanner/skill/platform breadth across four systems | Strongest fail-closed governance, deterministic Evidence-bound verification across 53 classes with explicit restrictions, encrypted Evidence, native schema/protocol/browser/replay linkage, repeatable local benchmark | Overall-superiority claim withheld: direct five-system equivalent execution remains blocked by provider/LLM, Docker/graph stack, build assets, and OpenCode runtime dependencies |

Final verification for this closure batch: practical benchmark **17 scenarios /
119 tests all PASS** (506.343s); `verify_engines.py` **14/14**; class acceptance
artifact clean (53 canonical / 53 accepted-with-restrictions / 17 candidates).
Full regression suite `./scripts/test.sh` passed **2682 tests OK (skipped=1)**
in 988.587s.

## Operational black-box qualification closure (post-`15c07a5`)

A first controlled end-to-end operational qualification validated Zetsu from a
single origin URL on two previously unseen loopback applications (server-rendered
portal and SPA/API/browser app) without imported schemas or endpoint inventories.
It closed eight concrete workflow defects (redirect path provenance, Feature
deduplication, bundle WebSocket Features, multi-exchange injection verification,
specialized conclusion adequacy, subclass-aware novelty review, live Feature
Review assumptions, and AZ-06 coverage declaration) and produced **11/11
confirmed seeded findings, 0 false positives/false negatives/controls, 11/11
REPORTABLE findings with VERIFIED verification + critic + four-role panel PASS +
READY drafts, 518/518 encrypted Evidence integrity checks, and one real campaign
research re-entry event** with `execution_authorized=false`. Full results and the
53-class coverage matrix are in
`docs/architecture/operational-qualification-report.md`.

This does not change the comparison verdict: it demonstrates governed black-box
operation on controlled unfamiliar apps, not equivalence to Vigolium/Xalgorix/
RedAmon/AgntX breadth or an external-target benchmark. Competitor runs remain
blocked by the same dependency gaps (provider keys/LLM runtimes, Docker/Neo4j/
Postgres/LangGraph stack, generated assets, OpenCode runtime). Zetsu's defensible
lead remains fail-closed governance, deterministic Evidence-bound verification,
encrypted/audited Evidence, and repeatable local/black-box proof; 17 classes were
live-attempted (10 confirmed) and 36 were not exercised black-box in this round.

Delivery reference for this qualification closure: `dc1dd3612066cd8c6bf045b5a9d834a0f3dfaad4` (`dc1dd36`) on top of `15c07a5`; no push performed.

## Full 53-class qualification closure (post-`255f53d`)

The controlled qualification now covers **all 53 canonical classes**: the 42-class
live matrix (55 seeds / 54 controls, 0 confirmed controls) through the real live
stack and exact approval loop, plus 11 specialized governed workflows (AUTH-05,
INJ-03, INJ-10, SRF-02, BRW-05, BL-01..BL-06) through their real services. Combined
results: **66/66 positive controls confirmed, 0 negative controls confirmed,
2,659/2,659 Evidence records integrity-verified, 122 approvals created / 121
consumed, real two-identity browser isolation, and a 2-cycle soak OK**. See
`docs/architecture/full-class-qualification-report.md`.

This strengthens Zetsu's repeatable controlled-loopback verification evidence but
does not change the external-target or five-system comparison verdict: direct
competitor execution still requires dependencies outside this environment
(provider/LLM configuration, Docker/Neo4j/Postgres/LangGraph stack, generated
assets and runtime credentials) and no authorized external target was supplied.
Zetsu's defensible lead remains fail-closed governance, deterministic Evidence-bound
verification across all 53 classes, encrypted/audited Evidence, and repeatable
controlled-loopback proof.

Delivery reference for this closure: `77c38e075a2f663d5f68d3d644fac98923c763c8` (`77c38e0`) on top of `255f53d`; no push performed.

## Final post-completion reassessment (2026-12-19, HEAD `dc5b6e6`)

Full report: `docs/architecture/competitive-reassessment-final-2026-12-19.md`.
Assessment-only documentation; no production code changed, no external target
tested, no competitor code/corpus copied, no push.

### Verified Zetsu baseline

- Repository: `main`, HEAD `dc5b6e6c10051eb33a55e1b035ae05210461f03d` (clean, 0
  behind / 20 ahead of `origin/main`); full-class implementation commit
  `77c38e075a2f663d5f68d3d644fac98923c763c8`. `dc5b6e6` is the documentation
  tip of the `77c38e0` closure, not an older implementation baseline.
- Controlled qualification verified from `reports/full-class-qualification-results.json`:
  **53/53 canonical classes** (42 live matrix + 11 specialized), 55/55 live seeds,
  54/54 live controls with 0 confirmed, 66/66 positive controls, 0 negative
  confirmations, **2,659/2,659** Evidence integrity checks (2,606 live + 51
  specialized + 2 browser identity), **122 approvals created / 121 consumed**
  (live: 96 created/95 consumed/1 approved-unused; specialized: 26 all consumed),
  real two-identity Playwright check, 2-cycle mock soak OK (19.186s), duration
  195.864s, child max RSS 197,624 KB. Full suite: **2692 tests OK (skipped=1)**
  in 752.633s.
- Reconciliation: reported “95 state-changing operations” is the **live-matrix**
  count only. The full JSON also contains 58 specialized operation records
  (10 read-only / 48 state-changing; of the 48, 24 completed approved steps and
  24 prepare-stage `AWAITING_APPROVAL` records), plus 2 BRW-05 native parser-pair
  probes consuming approvals outside the HTTP map. The maps sum to 143
  state-changing operation records; this is not 143 unique executed HTTP writes.
- Unfamiliar-app black-box qualification remains narrower than the 53-class
  controlled layer: 2 unseen loopback apps, 11/11 seeds across **10 confirmed
  subclasses**, 11/11 REPORTABLE drafts, 518/518 Evidence, 523 read-only
  operations (44 denied before send), 1 real research re-entry event, 27.488s.
  17 classes were live-attempted (10 confirmed, 7 attempted only); **36 classes
  were not exercised black-box** (30 not exercised + 6 live path not enabled).
- Two specialized negative controls (BL-02, BL-06) returned `INCONCLUSIVE`
  rather than `NOT_VULNERABLE`; aggregate records 0 negative controls confirmed.
  Keep this visible when quoting zero false positives.

### Exact refreshed competitor snapshots

| System | Prior | Current snapshot | Branch / release | License | Changes since prior comparison |
|---|---|---|---|---|---|
| Xalgorix | `44b00ad` | `a1c8c087030cd3fef16d344cefaa35738bf0c4f6` (`a1c8c087`) | `main` / `v4.6.237` (local binary; TUI banner showed `v0.1.0`) | Apache-2.0 (333-file embedded skill corpus provenance caveat) | 3 non-core commits: reporting acronym spec gate, README env doc, web UI copy/notification fixes; no agent/methodology change |
| Vigolium | `ef97262` | `ef97262bb49d5604f9c96ca36ae1a5e632e49903` (`ef97262b`) | `main` / `v0.6.1` (npm binary build `e5532c8`) | MIT (content wordlists/JWT-list provenance caveat) | None |
| RedAmon | `29bce24` (8.0.6) | `c0dc5f833dc84e791175e0072c5b0001efd95eb7` (`c0dc5f83`) | `master` / 8.0.7 | MIT (third-party AGPL/GPL/WPScan tools separate) | 23 commits: per-chat model selection, Insights/GVM/partial-recon/vhost/Neo4j/CVE-Intel/Bedrock/IPv6/update fixes, release 8.0.7; no recon/agent rewrite |
| AgntX-Hunter | `78ff100` | `78ff100dc9ac41eb9eb030f207efd2a0ee5ab5a7` (`78ff100d`) | `main` / `4.6.4-merged.6-runtime-patch4-lean+local-tokenless-review.7` | MIT (reference/playbook redistribution caveat) | None |

Source-verified scale: Xalgorix 244 non-test / 364 test Go files (~183.5k Go
lines), 333 skill files, React UI; Vigolium 5,015 Go files / 2,326 test files,
**337 registered modules (218 active, 119 passive)** verified from
`vigolium module list`; RedAmon 2,564 Python files / 1,582 `test_*.py` files and
34 compose service keys; AgntX-Hunter 29 framework Python modules, 17 agents,
25 skills, 140 playbooks, **no shipped tests**.

### Practical benchmark outcomes (local loopback only)

| System | Outcome | Requests / time / resources | Blocker / limitation |
|---|---|---|---|
| Zetsu | Controlled qualification artifacts verified: 2 unseen apps 11/11 seeds/10 subclasses; 53/53 controlled classes; 66/66 positive; 0 negative confirmations; 2,659 Evidence verified | Unfamiliar apps 280+205 requests, 27.488s, RSS 198,732 KB; full class 2,680 live ops (2,518 completed / 162 denied before send), 195.864s, RSS 197,624 KB; 2-cycle soak 19.186s | Loopback only; 10/53 black-box-confirmed subclasses; 36 classes unexercised black-box; all 53 accepted-with-restrictions; no external-target claim |
| Vigolium | npm 0.6.1 binary started; quick native scan completed exit 0; **1 info finding** (`software-version-header`), 0 seeded Borealis findings; `status=curtailed`, `stop_reason=request_budget`, completeness partial | **292** target requests; wall **29.387s** (internal 25.616s) | Curtailed at `--max-requests 300`; discovery/forms/CDP off under safe/quick; risky payload withheld; OAST default enabled via public `oast.pro`; balanced higher-budget attempt did not finish in harness window; source build needs jstangle helper/stub |
| Xalgorix | CLI launched and iterated; **0 target requests**, no data files; exit 0 at 90.278s with "No vulnerabilities found." — provider failure, not a scan result | Target requests 0; first run timed out 125.01s after auto-update/restart; second run 90.278s | Both local LLM shims quota-blocked: 8787 HTTP 402 `quota_exhausted`, 9101 HTTP 429 OpenCode Go monthly limit; Go tests/external Kali tools not run; banner `v0.1.0` vs `--version` `v4.6.237` |
| RedAmon | **NOT EXECUTED** full stack; static checks pass (114 pins, 17 Python + 2 npm locks hashed); status reports v8.0.7, GVM disabled, TORCH unbuilt, KB empty, plugins blocked | No target requests; no stack resource/time measured | `docker compose` plugin absent; required service images absent; provider/LLM config; GVM/plugin feature flags; stack is heavy (~70 GB image note, 34 compose services) |
| AgntX-Hunter | **NOT EXECUTED** live discovery/verification; `doctor` ok:true (OpenCode 2.4.4, most optional tools except `gf`, `active_exploit_engine_complete:false`); `START.py --check` fails DB missing; demo scope `pending_authorization`; no shipped tests | No target requests in this benchmark | Framework DB uninitialized, pending demo authorization, no live OpenCode/provider dispatch, no native engine/test suite; agent shell has no OS sandbox |

### Updated capability verdicts

| Dimension | Verdict (evidence-backed, no forced overall winner) |
|---|---|
| Vulnerability coverage | **Vigolium** leads native module breadth (337 registered) and **RedAmon** leads integrated scanner/service breadth; **Xalgorix** has broad tool-driven agent coverage; **Zetsu** leads rigorous controlled canonical **53-class qualification and deterministic verifier coverage**, but live/breadth remains narrower and restriction-heavy; **AgntX-Hunter** has no native engines |
| Reconnaissance | **RedAmon** leads recon/capture/graph/authenticated-session breadth; **Vigolium** leads native content discovery/param mining/browser crawler/JS AST/API/protocol scanning; **Xalgorix** has broad external tools/import; **Zetsu** has strong bounded governed same-origin/API/schema/browser/replay intelligence but narrower discovery surface; **AgntX-Hunter** minimal/optional helpers only |
| Autonomous research | **Xalgorix** and **RedAmon** (agents/Fireteam/LATS/sandboxes) and **Vigolium** (swarm/autopilot/agents) exceed Zetsu in open-ended LLM autonomy; **Zetsu** leads deterministic auditable research lifecycle, Evidence-driven prioritization/adaptive reassessment/learning/capability routing/bounded re-entry/human gates without unrestricted shell authority; **AgntX-Hunter** orchestration wrapper only |
| Verification quality | **Zetsu** strongest fail-closed deterministic 53-class qualification, Evidence integrity (2,659/2,659), 0 FP controlled runs and Critic/4-role panel; **Vigolium** next in differential reconfirmation/proof recipes; **Xalgorix** meaningful deterministic verifiers + independent verifier/reporting gates; **RedAmon** deterministic checks + LLM confirmation; **AgntX-Hunter** narrow receipt/canary/replay framework, no tests shipped |
| Browser and protocol intelligence | **RedAmon/Vigolium** lead active browser/authenticated session/capture/API/GraphQL/gRPC/MCP/WebSocket breadth; **Xalgorix** has interactive browser/tools; **Zetsu** has governed passive browser research, loopback read-only DOM/client-flow probes, offline OpenAPI/GraphQL/gRPC/WebSocket analyzers/correlation and governed replay, but **no active browser DAST and no live protocol invocation**; **AgntX-Hunter** none |
| Execution governance | **Zetsu** clearly strongest (single Execution Authority, exact prints/approval at effect boundary, recovery plans, uncertain-write poisoning, encryption, kill switch); **Vigolium** strong send-time scope/egress/`--safe` though agent bypass exists; **AgntX-Hunter** strong scope/lease/gateway receipt primitives but agent shell outside gateway; **RedAmon** strong RBAC/sandboxes but permissive scope defaults and raw socket/shell egress bypass; **Xalgorix** weakest (prompt/local guard, host shell/privileged root, no write approvals) |
| Operational readiness | **Zetsu** strongest for controlled local loopback proof/governance and simplest secure deployment, not yet validated on real programs/multi-hour runs; **Vigolium** quick native scan worked but deeper modes/generated assets unverified; **Xalgorix** runtime blocked by provider quota here; **RedAmon** and **AgntX-Hunter** full live execution NOT EXECUTED due stack/DB/config blockers |
| Platform completeness | **RedAmon** (multi-service graph/RBAC/sandbox/capture), **Vigolium** (server/queue/DB/export/module/agent ecosystem) and **Xalgorix** (packaged UI/service/scheduler/skills/external tools) exceed Zetsu; **Zetsu** is intentionally local-first single-node with CLI + loopback dashboard, no distributed/multi-tenant service; **AgntX-Hunter** lightweight local coordination + OpenCode wrapper |
| Overall competitive position | **No forced winner.** Zetsu is genuinely competitive and defensible in governance, deterministic verification, encrypted Evidence integrity, and controlled all-class qualification; it is not overall leader in scanner/recon breadth, active browser/protocol/authenticated-session depth, open-ended autonomy, or platform completeness. Vigolium leads scanner breadth, RedAmon recon/capture/platform, Xalgorix autonomy/whitebox, AgntX lightweight scope/lease ideas. |

### Current Zetsu gaps and next priorities

1. **Expand unfamiliar-app black-box qualification** beyond 10 confirmed
   subclasses / 36 unexercised classes using authored loopback apps and
   positive/negative controls (read-only first, then approval-bound/specialized).
2. **Add multi-hour/campaign stress + soak** and failure-injection evidence;
   investigate the one live-matrix approval left `APPROVED` unused and clarify
   BL-02/BL-06 `INCONCLUSIVE` negative verdicts.
3. **Governed protocol research** under explicit safety design: approved GraphQL
   introspection convenience, gRPC/Protobuf descriptor/reflection design,
   WebSocket transcript/stream and future active-probe design — loopback first,
   never unapproved active injection.
4. **Governed browser/session depth**: owner-only host-bound session profiles,
   approved live session/reauth, origin-scoped browser profile import under
   explicit review; active browser DAST remains rejected pending separate design.
5. **Bounded recon/verification/export polish**: read-only JS route/param
   static extraction, bounded parameter mining/soft-404 calibration, response
   differential/dynamic-endpoint robustness, scanner-origin OAST calibration,
   redacted SARIF/PDF/Markdown report exports.
6. **Keep by design (not engineering gaps):** no unrestricted shell/LLM agent
   loops, no external scanner auto-install/Kali, no active browser DAST, no
   unapproved active gRPC/WebSocket injection, no external MCP auto-execution, no
   auto report submission, no cloud inventory without an authorized adapter, no
   multi-tenant platform unless separately architected. Keep local-first
   single-node model; run a small controlled real-program pilot after priorities
   1–3.

## Capability convergence implementation update (2026-12-19, post-`c95233a`)

Implementation commits `26b801b`, `77f63f7`, `87f7b0b` (documentation/qualification
commits follow). Full inventory/dispositions:
`docs/architecture/competitor-capability-convergence-ledger.md`; progress state:
`docs/architecture/competitor-capability-convergence-progress.md`; practical
qualification: `reports/convergence-qualification-results.json` and
`docs/architecture/capability-convergence-qualification-report.md`.

### Newly converged capabilities

| Capability | Competitor reference(s) | Native Zetsu implementation/integration | Final disposition / evidence |
|---|---|---|---|
| Report export formats PDF/SARIF/CSV/JUnit | Vigolium output formats/SARIF; Xalgorix PDF; RedAmon HTML; AgntX report queue | `report_formats.py`; CLI `reports export`; dashboard `/report?download=`; dependency-free ASCII PDF; redaction; no auto-submission | **PRACTICALLY_VERIFIED** — `tests/test_report_formats.py` (7), existing export tests; qualification `report_formats` PASS |
| Offline recon inventory import (subdomains, DNS, httpx, Nmap XML) | RedAmon recon/DNS/HTTP/ports; AgntX `recon.py`/`nmap_inventory.py`; Xalgorix tools; Vigolium discovery | `recon_inventory.py` auto-detected in `context import`; scope/policy filtering; encrypted Evidence + Assets/Apps/Features/Leads/relationships; bounded research re-entry; TXT/query/header/body values withheld | **PRACTICALLY_VERIFIED** — `tests/test_recon_inventory.py` (7); qualification `recon_inventory` PASS |
| Binary Protobuf FileDescriptorSet decoding | Xalgorix/Vigolium gRPC ecosystem | `protobuf_descriptor.py` bounded wire decoder -> existing proto analyzer; `.pb/.desc/.protoset/.pbset` auto-import; Features/Leads/NEEDS_CONTEXT hypotheses | **PRACTICALLY_VERIFIED** — `tests/test_protobuf_descriptor.py` (3); qualification `protobuf_descriptor` PASS |
| Governed GraphQL introspection workflow | Vigolium/RedAmon introspection patterns | `graphql_introspection.py`; `live graphql-introspect` prepare-only/approval/POST-once/import/re-entry/replay-refusal; `graphql_protocol.py` exact introspection-body recognition without weakening mutation policy | **PRACTICALLY_VERIFIED** — `tests/test_graphql_introspection.py` (4), existing GraphQL policy tests; qualification `graphql_introspection` PASS |
| Introduced-content token multiset + endpoint volatility robustness | Vigolium `modkit/reconfirm.go`/`volatility.go`/`reflection.go` | `response_differential.py` hash-only token multiset + stability sampling; integrated into governed replay diff Evidence | **PRACTICALLY_VERIFIED** — `tests/test_response_differential.py` (9), `tests/test_traffic_replay.py`; qualification `traffic_replay_and_volatility` PASS |
| Origin-scoped browser cookie export import | Vigolium `browsercookie/profileclone.go`; RedAmon operator session extraction | `session_import.py`; `live session-import` JSON/Netscape parse, dot-boundary host filter, 0600 header output, injection/symlink/overwrite/out-of-scope refusal, no secret echo | **PRACTICALLY_VERIFIED** — `tests/test_session_import.py` (7); qualification `session_cookie_import` PASS |
| Platform dependency doctor / health guidance | AgntX `doctor.py`; RedAmon status; Xalgorix resource/startup; Vigolium doctor | `environment doctor` via `platform_health.py`: core/optional/external checks, install/configuration guidance, no network/secrets | **PRACTICALLY_VERIFIED** — `tests/test_platform_health.py` (3); qualification `platform_health` PASS |

### Updated evidence and remaining boundaries

- `scripts/verify_engines.py`: **18/18 checks pass** (4 new convergence checks).
- `scripts/run_convergence_qualification.py`: **9/9 qualifiers PASS**, 0 failures,
  controlled loopback only, ~40s wall, ~198 MB child max RSS; includes fresh
  two-app unfamiliar black-box qualification (11/11 seeds, 0 FP/FN/controls, 11
  reportable, 518/518 Evidence) and committed 53-class reference verification.
- Targeted new/related test suite: **140 tests OK** in 58.5s; final full
  regression/release gate result is recorded in the convergence report/progress and
  final session report.
- **Remaining dependency/governance-gated capabilities (not claimed):** live gRPC
  reflection/unary and WebSocket active injection/CSWSH; real-time browser WS
  frame capture depending on host MCP; external HTTP model-provider adapter +
  credentials; external OSINT/cloud inventory adapters; non-canonical emerging
  candidates (JWT validation, TLS posture, subdomain takeover, supply chain, CRLF/
  email header, rate-limit, HPP, full prototype-pollution verification) requiring
  DDR-02 taxonomy decisions/dedicated verifier designs.
- **Rejected/restricted by design:** unrestricted shell/LLM agent loops, external
  scanner/Kali orchestration, active browser DAST/form submission, unapproved
  active gRPC/WS probing, external MCP auto-execution, auto report submission,
  permissive scope/ROE defaults, LLM-only finding promotion, competitor corpus
  copying, cloud credential inventory without approved adapter, incidental
  multi-tenant/distributed platform.
- **Comparison verdict after convergence:** the added capabilities narrow concrete
  gaps in report/CI export, recon artifact ingestion, binary protocol analysis,
  introspection workflow, differential robustness, session/credential handling
  and operational diagnostics. They do not change the overall competitive ranking:
  Vigolium still leads native scanner/recon module breadth; RedAmon leads
  recon/capture/platform/RBAC/sandbox breadth; Xalgorix leads open-ended agent
  autonomy/whitebox/external tooling; AgntX offers lightweight scope/lease ideas.
  Zetsu remains strongest in fail-closed governance, deterministic Evidence-bound
  verification, encrypted Evidence integrity, repeated controlled qualification and
  now operational convergence/qualification completeness — without claiming
  overall superiority or unresolved live-protocol/external-provider parity.
