# Zetsu — Competitor Capability Acquisition, Engineering Integration & Full-System Advancement

**Phase:** Competitor capability acquisition and engineering integration  
**Report date:** 2026-12-18  
**Scope:** Xalgorix, Vigolium, RedAmon, AgntX-Hunter and Zetsu  
**Explicit exclusion:** The 3D Case Board was not modified, redesigned, benchmarked, or used as a distraction in this phase.

---

## A. Executive Summary

### What was investigated

Four operational reference projects were cloned, inspected at exact commits, compared against Zetsu's actual runtime, and exercised in controlled/local conditions wherever the host toolchain permitted:

| Project | Location inspected | Commit | License |
|---|---|---|---|
| Xalgorix | `/tmp/opencode/competitors/xalgorix` plus installed `/home/ryder/.local/bin/xalgorix` | `44b00ad794dc8b75d0c84758918d645bb2fe3c6f` | Apache-2.0 (embedded skill corpus provenance unclear) |
| Vigolium | `/tmp/opencode/competitors/vigolium` | `ef97262bb49d5604f9c96ca36ae1a5e632e49903` | MIT (some bundled wordlists have unresolved provenance) |
| RedAmon | `/tmp/opencode/competitors/redamon` | `29bce24f474244bea5dab0208ac6082fb9249302` | MIT (separate AGPL/GPL/non-MIT external tools) |
| AgntX-Hunter | `/tmp/opencode/competitors/agntx-hunter` plus read-only local workspace comparison | `78ff100dc9ac41eb9eb030f207efd2a0ee5ab5a7` | MIT (imported reference/playbook corpus provenance unresolved) |

All inspection happened in controlled local environments. No external target was scanned or contacted programmatically. Competitor code was not copied into Zetsu; adopted work is original Zetsu implementation informed by observed patterns.

### What was implemented

Two material capability increments were implemented and integrated into Zetsu's real execution lifecycle:

1. **End-to-end governed OAST-backed live SSRF (`SRF-01`)**
   - New read-only live class `SRF-01` in the methodology/live-class pipeline.
   - Explicit OAST opt-in via `zetsu live hunt --oast-base-url ... --oast-timeout ...`; no receiver/base URL means the probe fails closed and sends nothing.
   - Per-attempt callback token issuance, callback URL delivery through the read-only `GET` probe, bounded wait, encrypted `OAST_CALLBACK` Evidence, token-to-request correlation, deterministic SSRF verifier consumption, and precision-lab coverage.
   - Verifier correlation support was also added for XXE (`SRF-02`) when correlated callback Evidence is supplied, while automatic live XML/body probes remain gated.

2. **Soft-404 / catch-all calibration for bounded wordlist content discovery**
   - One bounded random missing-path calibration request fingerprints a catch-all response after normalising the echoed path.
   - Wordlist paths whose status/media-type/body signature matches that baseline are discarded instead of becoming false features.
   - Distinct paths remain normal observations; no findings are created automatically.

### What materially improved

- **Live app:** 22 → **23** read-only live classes; phase 7 (SSRF) now contains a live-enabled class; 9 → **10** live-containing assessment phases.
- **Blind vulnerability verification:** OAST moved from a standalone receiver (`oast.py`, CLI only) to a connected probe → receiver → Evidence → mapper → verifier → finding path.
- **Precision lab:** 33 seeds / 33 controls → **34 seeds / 34 controls**; live matrix test passes **34/34 with 0 false positives** in the controlled loopback fixture.
- **Content discovery quality:** catch-all 200/401/403 confusion is now calibrated rather than treated as surface discovery.
- **Registry truthfulness:** stale ADP-01/ADP-03/ADP-12/CLS-SSRF/CLS-XXE claims and runtime counts were corrected; generated ledger/inventory and consolidated architecture were synchronized.
- **Test integrity:** new loopback enforcement tests cover no-OAST fail-closed behavior, callback correlation mismatch refusal, encrypted callback Evidence, positive/negative SSRF controls, soft-404 calibration and XXE callback-verifier correlation.

### How much of the intended gap closed

- Closed the previously identified **disconnected OAST → SSRF/XXE verification gap** for the governed read-only SSRF path.
- Closed **soft-404 content-discovery noise** for bounded wordlist probing.
- Left major competitor-scale gaps explicitly open: active browser/DOM DAST, live body-based XXE/deserialization probes, race/business-logic automation, full authenticated session lifecycle automation, external MCP execution, external adapters, and broad exploit-chain automation.

### Final engineering assessment

Zetsu remains an evidence-first, policy-governed platform with stronger authority, provenance, approval and verification discipline than any reference project observed. This phase materially improved live capability rather than merely changing labels. It is **not** feature-complete parity with the four reference platforms; it is a stronger controlled live research platform with explicitly documented limits.

---

## B. Repository and Environment Baseline

### Initial state (revalidated at phase start)

- **Initial HEAD:** `fd10aa17bb513462f973d76a8487c3d6b5a1d2ed` on `main`, tracking `origin/main`.
- **Tracked modifications (8):** `AGENTS.md`, `README.md`, `docs/ZETSU_v1.0_ARCHITECTURE.md`, `docs/architecture/live-capability-design-and-review.md`, `scripts/verify_engines.py`, `src/research_core/cli.py`, `src/research_core/live_recon.py`, `src/research_core/research_schema.py`.
- **Untracked files (3):** `src/research_core/oast.py`, `tests/test_live_content_discovery.py`, `tests/test_oast.py`.
- **Purpose of uncommitted work:** the previously audited bounded read-only wordlist discovery plus controlled OAST receiver/callback Evidence and their tests/schema/CLI/docs.
- **Baseline full suite:** `./scripts/test.sh` ran **2,524 tests**, with **1 failure** (`test_phase7_integration.Phase7IntegrationTests.test_cross_process_cancellation`), **1 skipped**, exit 1. The failure was a timing-related `NOT_FOUND` race under parallel load; running that test alone passed (`Ran 1 test ... OK`). Targeted baseline wordlist + OAST tests passed 11/11.
- **Preservation action:** committed the uncommitted baseline work as `2087f33` (`Preserve bounded wordlist discovery and controlled OAST receiver`) before editing.

### Environment observations

- Python 3.12.3 on the host.
- Go was absent from default `PATH`; the Go toolchain was available for Vigolium at `/home/ryder/.local/share/go-toolchain/go/bin/go` (go1.27.4).
- Node v22.23.1, npm; `webapp/node_modules` absent for RedAmon.
- Host lacked pytest, fastapi, docker SDK, neo4j, psycopg, langchain, langgraph, and playwright for RedAmon's canonical test gate.

### Commits created during this phase

| Commit | Purpose |
|---|---|
| `2087f33` | Preserve baseline uncommitted bounded wordlist + controlled OAST receiver work |
| `3554c85` | OAST-backed live SSRF, soft-404 calibration, registry/docs/test synchronization and this report |
| report-finalization commit (follows `3554c85`) | Record final commit reference and verification facts in this report |

### Final state

- Final implementation HEAD: `3554c85` (report-finalization commit follows it on `main`).
- Working tree clean after the report-finalization commit.
- No files under `/tmp/opencode/competitors/*` were modified; all competitor clone worktrees remained clean.
- Final Zetsu changes are listed in Section F and committed on `main`.
- Unpushed status should be checked against `origin/main`; this phase intentionally did not push unless requested by the repository owner.

---

## C. Four-Project Technical Assessment

### C.1 Xalgorix (Apache-2.0, Go, commit `44b00ad`)

**Actual architecture and capabilities verified in code**

- Go autonomous LLM-driven pentest loop under `cmd/xalgorix` and `internal/agent`, `internal/tools`, `internal/llm`, `internal/web`, with embedded React dashboard and per-scan state.
- Strongest real pieces: external-tool orchestration (auto-install/command rewriting/rate caps), artifact surface ingestion (OpenAPI/HAR/Postman/Burp/APK), browser-based client-route extraction and XSS confirmation, deterministic verifiers (`verify_sqli`, `verify_ssti`, `verify_xxe`, `verify_path_traversal`, `verify_timing`, `verify_authbypass`, `verify_oob`, `authz_matrix`), OAST callback infrastructure with scanner-origin calibration, source→sink/route seeding, bounded multi-agent delegation, and an extensive evidence-gated reporting pipeline.
- Prompt/skill-only or absent in Go code: built-in Go subdomain/DNS/port scanner, generic crawler, GraphQL client, JWT/MFA tester, race harness, MCP client/server, and general business-logic engine. `exploit_search` is effectively a stub.
- Durable state: `internal/scanctx/ledger.go` (dedup by class/endpoint/parameter/role, append-only bounded evidence, source tagging, claim/lease semantics), atomic file persistence, event journal with torn-tail handling, queue/resume/checkpoint and tool-output archive.
- Safety: runtime does **not** enforce a general engagement allowlist; it targets local-machine/listener and metadata/link-local protection, single-host target heuristics, guarded proxy/dial redirections, but relies heavily on prompt compliance. Shell terminal is host execution with best-effort denylist; no per-request approval gate for state-changing HTTP.

**Practical execution (controlled/local)**

- `/home/ryder/.local/bin/xalgorix --version` → `xalgorix v4.6.236`; `--help` worked.
- Source tests/build not run: `go: command not found`; `make test` failed with `make: No such file or directory` for Go. No external scan or LLM run was started.
- Static inventory: 364 `_test.go` files; web UI build not run because `webui/node_modules` absent.
- Installed binary version differs from Makefile `VERSION=4.6.133`; do not assume installed binary matches cloned commit without rebuild.

**License/reuse constraints**

- Root Apache-2.0 permits reuse with license/notice preservation, modification notices, and trademark restrictions.
- Embedded skill corpus (`internal/tools/skills/data/**`) has no per-file license metadata and references `usestrix/strix`; treat provenance as unresolved and do not copy wholesale.
- No Xalgorix code was copied into Zetsu; only patterns were adopted/adapted.

### C.2 Vigolium (MIT, Go, commit `ef97262`)

**Actual architecture and capabilities verified in code**

- Large Go scanner/workbench (`cmd/vigolium`, `internal/`, `pkg/`, `platform/`) with 337 built-in modules in built binary (218 active, 119 passive).
- Real end-to-end capabilities: DNS/TLS/port recon (`deparos`), browser crawler (`spitolas`), JS AST intelligence (`platform/jstangle`), Fibonacci/soft-404 content discovery, SPA/Next.js/source-map extraction, OpenAPI/Postman/WSDL/HAR ingestion, GraphQL/MCP/gRPC scans, broad vulnerability modules, browser DOM confirmation, SSRF/XXE/OAST, differential access-control/race modules, proof recipes, finding re-verification, SARIF/HTML/PDF/JUnit export, agent autopilot/swarm/audit, extension VM, persistence/resume/circuit breakers.
- Safety: centralized `ScopeMatcher`/send-time `sendGuard`, private/metadata blocking, `--safe` GET/HEAD policy, write-template gates, `--offline`, cross-host header stripping, per-scan module isolation. Weaknesses: agent mode has no sandbox; bash denylist is regex-only; guardrail classifies only user prompt; extensions can execute shell; server uses static bearer access codes without tenant isolation; OAST sessions persist secrets in DB; portsweep TCP pre-filter bypasses proxies.
- Deterministic machine contracts (`pkg/scanplan`, `pkg/scanevents`, schema-backed JSON envelopes, dry-run plan) and proof-recipe/differential reconfirmation are strong reusable patterns.
- Root license MIT; `platform/jstangle`, `platform/vigolium-audit`, workbench/static reports also MIT. Embedded wordlists and some pattern/fixture datasets have unresolved provenance per `THIRD_PARTY_NOTICES.md`; do not copy blindly.

**Practical execution (controlled/local)**

- Focused Go tests passed for `dnsresolve`, `safety`, `parammine`, `pathglob`, `reconsig`, `authsig`, `secretscan`, `anomaly`, `sqli_error_based`, `ssrf_detection` using go1.27.4.
- `pkg/verify` setup failed only because the embedded `jstangle` blob was not staged (`pattern jstangle/jstangle-linux-amd64.pin: no matching files`), not a test-assertion failure.
- Built with documented stub tag: `go build -tags jstangle_stub -o /tmp/opencode/vigolium-bin ./cmd/vigolium` succeeded (~289 MB). Default build without staging helper blobs failed.
- Built binary: `Version: v0.6.1`; `-M` reported `337 modules (218 active, 119 passive)`; `-M -j` returned JSON envelope; `scan --help` and `kit --help` worked (13 kit primitives). No scan/network command was run.

### C.3 RedAmon (MIT, Python/Next.js/Neo4j/Postgres, commit `29bce24`, v8.0.6)

**Actual architecture and capabilities verified in code**

- Very large production-shaped platform: Python 3.11 recon pipeline, LangGraph/ReAct agent with phase/approval gates, Fireteam multi-agent/LATS/background jobs, 5 system MCP servers + user MCP, per-user Kali sandboxes, Dockerized scanners/capture proxy, Next.js/Prisma/PostgreSQL control plane with RBAC, Neo4j chain/attack-surface graph, credential-free mitmproxy capture → redacted corpus → host-pinned replay/fuzz/browser SDK, report generator.
- Recon genuinely wraps ~30 tools across subdomain/DNS/port/HTTP/technology/content/JS/API/GraphQL/cache/takeover/vhost/origin/supply-chain/cloud/AI-surface modules, with tests across recon/orchestrator/capture/broker.
- Strengths: resolved-IP pinning/egress guard, filtering Docker socket broker, per-user sandbox contracts/leases, signed `X-Redamon-Ctx` tags + short-lived run credentials, credential-free capture/redaction/operator-login extraction, proof-based promotion (Candidate vs Demonstrated), circuit breakers/coverage degradation, admission-ledger scheduler.
- Gaps/weaknesses: no built-in structured OAST receiver (uses `interactsh-client` via prompt/shell), no dedicated XXE/SSRF/race/business-logic engines, fail-open project defaults, raw `kali_shell`/`execute_code` can bypass capture proxy egress guard; scan containers run root/host networking/NET_RAW/default caps and receive Neo4j/scanner credentials; AI scanner per-payload hard-block hook is a stub. Third-party tools include AGPL-3.0 nuclei/naabu, GPL-2.0 subzy, non-MIT WPScan; external binaries retain separate obligations.

**Practical execution (controlled/local)**

- AST parsed **2,554 Python files with 0 syntax errors** (one SyntaxWarning).
- Docker broker policy tests: `PASS=57 FAIL=0`.
- MCP auth middleware tests: `20 passed, 0 failed`.
- `auth_profile` tests: 16/16 OK with `PYTHONPATH=.`.
- Cache scan tests: 168 tests OK (1 skipped).
- Serialized scan tests: 47/48 standalone; one failure due missing pytest autouse circuit-breaker reset fixture, passed in isolation.
- Schema generation tests: 6/6; hard guardrail and IP denylist smoke checks passed.
- Full suite not run: canonical tests require Docker images and unavailable host packages (pytest/fastapi/docker/neo4j/langchain/langgraph/playwright); `webapp/node_modules` absent.

### C.4 AgntX-Hunter (MIT framework, Python stdlib + OpenCode agents, commit `78ff100`, release 4.6.4)

**Actual architecture and capabilities verified in code**

- Stdlib Python 3.10+ coordination/evidence framework around 17 OpenCode agents, 25 skills, 140 playbooks, 58 legacy references. `AGNTX_AGENT_RUNTIME.zip` is a 336-file source snapshot identical to repo minus five root docs, not an executable runtime.
- Operational Python: scope canonicalization, pinned-IP HTTP/HTTPS probing, SQLite rate limit/429 suppression, lease/fence tokens, authorization generations, gateway-captured receipts, differential replay and owned-canary validation, PoC queue, scheduler/dispatch pump, bounded process trees, durable report jobs, loopback tokenless dashboard, redaction, nmap XML ingestion, lexical knowledge index.
- Not implemented in Python: injection/business-logic/auth/browser/OAST/session/MCP/embedding engines; those rely on LLM prompts/skills. No tests are shipped (`RELEASE.json` `development_tests_included: false`).
- Safety: strong fail-closed scope/pacing/fencing/evidence design; no OS sandbox, agents have shell and can read scope/lease secrets; tokenless dashboard is not an auth boundary; replay validation is deliberately narrow (GET status/body hash only); upstream `scope.py` has minor parsing gaps patched in local workspace.

**Practical execution (controlled/local)**

- Compile/AST parse passed; ZIP SHA matched and matched repo contents.
- `VERIFY_PUBLIC_RELEASE.py` checked 335 files with no missing/changed/invalid manifest entries (repo-only extras expected).
- CLI help listed 29 subcommands; doctor passed; scope unit spot checks passed.
- Synthetic loopback end-to-end reached `specialist_validated`, queued one PoC job, enforced lease/fence; live OpenCode dispatch/dashboard approval not run (no provider/live model run).
- No upstream test suite exists to execute.

### C.5 Cross-project observations

- The reference projects are genuinely operational in different slices, not README-only.
- None combines Zetsu's separate scope/eligibility/policy/execution/evidence/investigation dimensions with deterministic verifier + critic + review-panel gates as completely.
- Conversely, each has practical features Zetsu still lacks in breadth: Xalgorix/Vigolium active scanner/module breadth and proof recipes; RedAmon recon/traffic-capture/egress/sandbox infrastructure; AgntX durable fencing/receipt/reporting patterns.
- The OAST receiver gap was particularly notable: RedAmon used prompt-driven external `interactsh`; Xalgorix and Vigolium had OAST infrastructure; Zetsu had a standalone receiver but had not connected it to a live probe/verifier — exactly the gap this phase closed.

---

## D. Complete Capability Matrix

Status legend: `NATIVE_COMPLETE` = working end-to-end through Zetsu's governed workflow and tested; `NATIVE_PARTIAL` = real implementation with documented limits; `IMPLEMENTED_BUT_DISCONNECTED` = component exists but does not reach the workflow; `MOCK_OR_SYNTHETIC_ONLY` = deterministic fixture only; `MISSING` = not implemented; `BLOCKED_BY_APPROVED_DESIGN` = deliberately gated/disabled; `NOT_RELEVANT` = not a Zetsu target.

| Capability | Reference project(s) | Reference implementation | Practical evidence | Zetsu before | Zetsu after | Remaining limitation |
|---|---|---|---|---|---|---|
| Scope/ROE/allowlist enforcement | All four (Vigolium strongest centralized sendGuard; AgntX focused) | Xalgorix `scopeguard` (partial), Vigolium `pkg/safety`, RedAmon guardrails, AgntX `scope.py` | Source inspected; Vigolium safety tests passed; AgntX scope spot checks passed | **NATIVE_COMPLETE** | **NATIVE_COMPLETE** | Zetsu's live transport requires activation token/allowlist/reviewed policy; no change needed |
| Pinned DNS / SSRF-hardened outbound client | Vigolium, RedAmon, AgntX | Vigolium `sendGuard`; RedAmon `ip_denylist`/capture proxy; AgntX `probe.py` | Source inspected; RedAmon IP checks; AgntX loopback probe; Zetsu loopback tests | **NATIVE_COMPLETE** | **NATIVE_COMPLETE** | Zetsu uses StrictResolver + SocketSender + single-use permits |
| Program policy ingestion/enforcement | Zetsu; AgntX scope; RedAmon alternate | Zetsu `program_policy.py`/`policy_enforcement.py` | Zetsu tests passed | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | External platform ingestion remains absent; local file ingest/review works |
| Bounded content/path discovery | Vigolium (soft-404/Fibonacci), RedAmon FFuf/Katana, Xalgorix external tools, AgntX recon helpers | Vigolium `pkg/deparos`; Zetsu `live_recon.py` | Vigolium focused tests; Zetsu 7 wordlist tests passed | **NATIVE_PARTIAL** (noisy 200 catch-alls) | **NATIVE_PARTIAL** (soft-404 calibrated) | Only researcher wordlist + fixed paths; no broad native scanner/wordlist provenance corpus |
| Crawling / JS-SPA endpoint extraction | Vigolium jstangle/katana; RedAmon Katana/ZAP/Playwright; Xalgorix browser route discovery; AgntX helper tools | Source inspected; Vigolium jstangle stub build; Zetsu `live_recon._discover_bundles` | Static/source only for competitor; Zetsu unit tests | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | No full JS AST/data-flow/SPA route graph; Zetsu extracts bounded API path leads |
| API/OpenAPI/GraphQL discovery | RedAmon, Vigolium, Zetsu | RedAmon OpenAPI/GraphQL; Vigolium ingestion; Zetsu `surface_import.py` | Source inspected; Zetsu tests | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | Offline import is strong; live GraphQL introspection/scanning not native |
| Authentication/session lifecycle | Xalgorix, Vigolium, RedAmon (capture/session), Zetsu session files | Source inspected | Competitor source; Zetsu session custody tests | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | AUTH-05 lifecycle/login automation remains open; researcher-supplied headers only |
| Injection detection/verification | Xalgorix deterministic confirmers; Vigolium modules; Zetsu verifiers | Source inspected; Vigolium focused module tests | Competitor source/tests; Zetsu precision matrix | **NATIVE_PARTIAL** (read-only subset) | **NATIVE_PARTIAL** | 23 live read-only classes; body/state-changing classes and several mock-only families remain |
| Blind SSRF / OOB verification | Xalgorix OAST; Vigolium OAST; RedAmon prompt interactsh; AgntX none | Xalgorix `internal/oob`; Vigolium `interactsh`; Zetsu `oast.py` + live class | Xalgorix/Vigolium source; Zetsu 5 live-OAST tests + 34/34 precision | **IMPLEMENTED_BUT_DISCONNECTED** | **NATIVE_PARTIAL** (governed read-only GET SSRF) | Requires explicit receiver/base URL; only path-matched GET probes; no autonomous public OAST |
| XXE verification | Xalgorix verify_xxe; Vigolium OAST/XXE; Zetsu verifier | Xalgorix `verify_xxe`; Zetsu `class_verifiers.py`/`oast.py` | Zetsu verifier tests including new callback test | **IMPLEMENTED_BUT_DISCONNECTED** | **NATIVE_PARTIAL** (callback/file verifier) | No automatic live XML/body POST probe; approved request-body workflow still needed |
| Browser/DOM testing | Vigolium rod/spitolas; Xalgorix browser tools; RedAmon Playwright; AgntX skills only | Source inspected; Zetsu `McpBrowserAdapter`/`dom_xss_verification.py` | Source inspected; Zetsu MCP browser tests (host-dependent) | **IMPLEMENTED_BUT_DISCONNECTED** | **NATIVE_PARTIAL** (opt-in read-only capture) | Active browser DAST still **BLOCKED_BY_APPROVED_DESIGN**; no full browser engine |
| Stateful/business logic/race | RedAmon prompts/threaded curl; Vigolium modules; AgntX LLM prompts; Zetsu stateful mock + approved single request | Source inspected; Zetsu `stateful_mock.py`/`effect_execution.py` | Competitor source; Zetsu lab tests | **MOCK_OR_SYNTHETIC_ONLY** (live automation) | **MOCK_OR_SYNTHETIC_ONLY** (live automation) | Live business-logic/race scenario runner not implemented; explicit `live request` only |
| Multi-step chains | Xalgorix ledger/planner; Vigolium skills; RedAmon graph/Fireteam; AgntX orchestration | Source inspected | Competitor source; Zetsu chain aggregation tests | **MOCK_OR_SYNTHETIC_ONLY** | **MOCK_OR_SYNTHETIC_ONLY** | No autonomous live exploit-chain runner; Zetsu evidence/verification gates remain safer |
| Response anomaly/differential analysis | Vigolium anomaly engine; RedAmon cache/finding diffs; Xalgorix verifiers; Zetsu traffic/anomaly | Vigolium `pkg/anomaly` tests passed; Zetsu tests | Actual tests | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | Not a general ML/statistical anomaly engine; deterministic verifiers are class-specific |
| Verification/reproduction gates | Xalgorix two-layer verifier; RedAmon proof promotion; AgntX receipts; Zetsu deterministic verifier/critic/panel | Source inspected; Zetsu tests | Competitor source/tests; Zetsu suite | **NATIVE_COMPLETE** (core) | **NATIVE_COMPLETE** (core) | Zetsu still needs broader live class coverage to feed the gates |
| Evidence provenance/integrity | Xalgorix file checkpoints; RedAmon capture/redaction; AgntX sealed evidence; Zetsu encrypted Evidence | Source inspected; Zetsu evidence tests | Competitor source; Zetsu tests | **NATIVE_COMPLETE** | **NATIVE_COMPLETE** | OAST Evidence now explicitly correlated; raw data outside Git |
| Reporting/export | Xalgorix PDF/JSON; Vigolium SARIF/HTML/PDF/JUnit; RedAmon reports; AgntX deterministic report queue; Zetsu Markdown/JSON/HTML | Source inspected; Zetsu report tests | Competitor source; Zetsu report tests | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | No platform submission adapter (blocked/deferred); drafts researcher-gated |
| Parallel agents/orchestration | All four (varying LLM-driven vs deterministic); Zetsu specialist/task orchestrator | Source inspected; Zetsu campaign/task tests | Competitor source; Zetsu tests | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | No active LLM agent tool loop/external MCP execution; specialist roles are local/governed |
| MCP/tool execution | RedAmon strong server/client; Vigolium MCP scans; AgntX no MCP; Xalgorix no MCP | Source inspected; Zetsu `tool_catalog.py` | Zetsu tool catalog tests | **NATIVE_PARTIAL** (local tools) / **BLOCKED_BY_APPROVED_DESIGN** (external) | **NATIVE_PARTIAL** (local) / **BLOCKED_BY_APPROVED_DESIGN** (external) | `EXTERNAL_MCP_EXECUTION_ENABLED = False`; read-only browser adapter opt-in only |
| Persistence/scheduling/retry/recovery | Xalgorix strong JSON/checkpoints; Vigolium SQLite/queues; RedAmon graph/scheduler; AgntX leases/receipts; Zetsu SQLite/store/recovery | Source inspected; competitor tests noted | Competitor source/tests; Zetsu suite | **NATIVE_PARTIAL** | **NATIVE_PARTIAL** | Zetsu has durable events/checkpoints/recovery; no admission ledger/multi-process queue parity |
| Safety/approval controls | Zetsu strongest; AgntX good scope/fencing; others prompt-heavy | Source inspected | Zetsu live approval tests; competitor source | **NATIVE_COMPLETE** | **NATIVE_COMPLETE** | OAST explicit receiver and SSRF no-OAST fail-closed added; no bypass introduced |

---

## E. Adopted Engineering Contributions

### E.1 Governed OAST correlation → live SSRF verification

- **Inspired by:** Xalgorix's deterministic `verify_oob`/SSRF provenance checks; RedAmon's structured callback expectations (though its actual implementation is prompt-driven `interactsh`); Vigolium's OAST integration; AgntX's gateway-captured receipt discipline.
- **Reused code:** none; all code is original Zetsu implementation.
- **Why this strategy:** Zetsu already had a redacted loopback OAST receiver and deterministic SSRF/XXE verifiers. The right fix was to connect them through existing claim/Evidence/verification contracts rather than adding an external OAST service or a parallel scanner engine.
- **What changed:**
  - `OastService` now validates callback base URLs and exposes token lookup for correlation.
  - `LiveClassAttemptService` adds `SRF-01`, requires explicit OAST configuration, issues a per-attempt token with bounded TTL, supplies a callback URL in the read-only GET probe's common URL parameters, waits for a callback within a bounded timeout, and appends callback Evidence to the attempt.
  - `map_attempt_evidence` accepts encrypted `OAST_CALLBACK` Evidence only when its Engagement, payload and token match a valid probe request URL; otherwise it marks the callback invalid.
  - `verify_ssrf`/`verify_xxe` consume correlated `oast_callbacks` mapping records; existing response-header marker support remains for fixture compatibility.
  - CLI `zetsu live hunt` gains explicit `--oast-base-url` and bounded `--oast-timeout`; orchestrator carries the explicit service; precision lab and security test lab include OAST-backed seed/control behavior.
- **Affected architecture components:** `oast.py`, `live_class_attempt.py`, `claim_integrity.py`, `class_verifiers.py`, `hunting.py`, `orchestrator.py`, `cli.py`, `assessment_phases` live-phase behavior, `lab/precision_lab.py`.
- **License/attribution:** no competitor source or data copied; attribution not required in source. The pattern inspiration is documented here.

### E.2 Soft-404 / catch-all calibration for wordlist discovery

- **Inspired by:** Vigolium's content discovery/soft-404 fingerprinting and general differential discovery practice; also observed in RedAmon's resource enumeration filters.
- **Reused code:** none; implemented natively in `live_recon.py`.
- **Why this strategy:** Zetsu's bounded wordlist was already safe and policy-gated; adding calibration fixes a practical precision problem (catch-all 200/401/403 pages creating false features) without adding an external scanner.
- **What changed:** one random missing-path calibration probe per run; normalized status/content-type/body-hash comparison; matching wordlist responses are discarded; a limitation notes discarded soft-404 noise; distinct paths still become features/Evidence.
- **Affected components:** `src/research_core/live_recon.py`, `tests/test_live_content_discovery.py`, safety review/README/architecture docs.
- **License/attribution:** original implementation; no copied wordlists or competitor code.

### E.3 Registry and documentation truthfulness

- Corrected stale registry statements for ADP-01 (live path enabled), ADP-03 (read-only MCP browser adapter exists and is opt-in; active browser DAST remains disabled), ADP-12 (local policy ingestion/review CLI exists; external platform ingestion absent), CLS-SSRF (live local path with explicit OAST), CLS-XXE (verifier connected; live body probe gated).
- Corrected `remaining-work-analysis.md` and removed stale placeholder commentary; synchronized consolidated architecture Part V/VI; regenerated ledger/CSV/component inventory.
- **No fabricated capability inflation:** counts remained 353 registry entries, 20 complete / 332 partial / 1 missing; runtime split moved by reclassifying two entries (209→211 local real, 131→130 synthetic/mock, 12→11 disabled, 1 blocked).

---

## F. Implementation Inventory

### New files

| Path | Purpose |
|---|---|
| `tests/test_live_oast.py` | Loopback end-to-end live SSRF OAST tests: base URL validation, no-OAST fail-closed, positive callback confirmation, safe control, token/request mismatch rejection |
| `reports/competitor-capability-acquisition-final-report.md` | This report |

### Modified source files

| Path | Purpose |
|---|---|
| `src/research_core/oast.py` | Callback base URL validation, `token_for_id` correlation accessor |
| `src/research_core/live_class_attempt.py` | `SRF-01` live class, explicit OAST config, per-attempt callback URL probing, bounded wait and callback Evidence attachment |
| `src/research_core/claim_integrity.py` | `SRF-01` live source registry; OAST callback Evidence mapping with Engagement/token/request correlation |
| `src/research_core/class_verifiers.py` | Correlated OAST callback consumption in SSRF/XXE verifiers |
| `src/research_core/hunting.py` | Selective SSRF path rule/hypothesis generation; comment alignment |
| `src/research_core/orchestrator.py` | Live OAST service config propagation, `SRF-01` impact/priority, default max-per-feature 23 |
| `src/research_core/cli.py` | `--oast-base-url`, `--oast-timeout`, validated service wiring, default max-per-feature 23 |
| `src/research_core/live_recon.py` | Soft-404 calibration helper, calibration probe/suppression accounting, limitation text |
| `src/research_core/architecture_registry.py` | Corrected ADP-01/ADP-03/ADP-12/CLS-SSRF/CLS-XXE entries, tests and availability metadata |
| `lab/precision_lab.py` | OAST-backed SSRF seed/control endpoints; 34/34 matrix fixture support |
| `scripts/verify_engines.py` | Verifies OAST/SSRF integration and callback verifier path |
| `scripts/phase10_audit.py` | LF-stable CSV output (fixed trailing-CR whitespace) |

### Modified tests

| Path | Purpose |
|---|---|
| `tests/test_class_verifiers.py` | OAST callback mapping confirmation tests for SSRF and XXE; entity requirement check |
| `tests/test_live_content_discovery.py` | Catch-all/soft-404 calibration test and handler |
| `tests/test_precision_matrix.py` | Starts an in-process OAST receiver and updates matrix to 34 seeded/control cases |
| `tests/test_live_engine.py` | Exercises phase 9 as the no-live-class skip case after phase 7 becomes live |
| `tests/test_assessment_phases.py` | Updates live-containing phase count to 10 |

### Documentation / generated artifacts updated

- `README.md` — 23 live classes, SRF-01, OAST end-to-end behavior, soft-404 calibration, CLI example, corrected OOB wording, updated numbers.
- `docs/architecture/live-capability-design-and-review.md` — OAST-backed SSRF controls, explicit receiver requirement, soft-404 calibration, new checklist items.
- `docs/ZETSU_v1.0_ARCHITECTURE.md` — implemented architecture, safety review Part V and Part VI reference sections synchronized with current sources.
- `docs/architecture/remaining-work-analysis.md` — stale 335/placeholder and “all synthetic” claims corrected.
- `docs/architecture/architecture-requirement-registry.json` — regenerated.
- `docs/architecture/phase10-requirement-ledger.md`, `.csv`, `phase10-component-inventory.md` — regenerated.
- `AGENTS.md` — boundary now explicitly names OAST-backed SSRF and soft-404 calibration as reviewed opt-in controls.

### No 3D Case Board changes

No files under `src/research_core/investigation_board.py`, `case_board.py`, `investigation_graph.py`, or related 3D Case Board tests were modified.

---

## G. Before-and-After Capability Assessment

### Counting rules

- **Live read-only classes:** entries in `LIVE_CLASS_SOURCES` that are enabled in `LiveClassAttemptService.DEFAULT_ENABLED_SUBCLASSES` and covered by registry/live tests. `SRF-01` is counted as enabled even though it fails closed without explicit OAST configuration; that is a runtime prerequisite, not a mock substitute.
- **Precision seeds/controls:** explicit pairs in `lab/precision_lab.py` `SEED_CASES` / `CONTROL_CASES`, executed through real live stack against loopback.
- **Registry counts:** generated from `docs/architecture/architecture-requirement-registry.json`; labels are not treated as proof of live capability.
- **Production capability claims:** only where code path is connected through the real workflow and exercised by tests/controlled runs.

### Exact improvements

| Measure | Before this phase (baseline working tree) | After this phase | Delta |
|---|---|---|---|
| Live read-only classes | 22 | **23** | +1 (`SRF-01`) |
| Live-containing assessment phases | 9 | **10** | +1 (phase 7 SSRF) |
| Precision matrix seeds / controls | 33 / 33 | **34 / 34** | +1 pair |
| Precision recall / false positives on loopback matrix | 33/33, 0 FP (baseline claim) | **34/34, 0 FP (executed)** | improved coverage, no FP regression |
| Live OAST end-to-end tests | 0 (receiver unit tests only: 5) | **5 live OAST tests + existing 5 receiver tests** | connected probe→verifier path |
| Soft-404 calibration tests | 0 | **1 new catch-all test (7 total wordlist tests)** | new calibration behavior |
| Registry implementation split | 20 complete / 332 partial / 1 missing | unchanged **20 / 332 / 1** | truthfulness update, not inflation |
| Registry runtime split | 209 local real / 131 synthetic-mock / 12 disabled / 1 blocked | **211 / 130 / 11 / 1** | reclassified real local paths |
| Registry availability split | 329 active / 4 deferred / 3 inactive / 17 not operational | **330 / 4 / 3 / 16** | CLS-SSRF operationalized |
| Test count (suite) | 2,524 baseline (1 flaky parallel failure, 1 skipped) | **2,532 verified** (8 net new tests; see Section I) | +8 |
| OAST receiver → verifier connection | Disconnected (`hunting.py` listed no OOB listener; no verifier consumer) | **Connected for read-only GET SSRF and verifier callback correlation** | gap closed for scoped path |

### Still not complete (do not inflate)

- 130 registry entries remain synthetic/mock runtime; many vulnerability classes remain mock-only or partial.
- 16 registry entries remain not operational; 4 deferred by researcher decision.
- Live XXE body/XML probes, deserialization live probes, active browser DAST, stateful/race/business-logic live automation, external adapters and external MCP remain gated or incomplete.
- Zetsu is not at full feature parity with Xalgorix/Vigolium/RedAmon/AgntX; it is stronger in governance/evidence/verification and now has a connected OAST/SSRF path.

---

## H. Practical Benchmark Results

No single uniform head-to-head target benchmark was run because the reference projects require materially different stacks (LLM providers, Go build helpers, Docker/Kali/Neo4j/Postgres, OpenCode provider calls). Results below are controlled local observations, not copied marketing metrics.

### H.1 Zetsu (this phase)

| Scenario | Environment / setup | Command | Results | Reproducibility / limitations |
|---|---|---|---|---|
| Live OAST SSRF end-to-end | Loopback target + in-process OAST receiver, temp SQLite/Evidence | `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest tests.test_live_oast` | **5 tests OK**; seed reports `VULNERABLE` with `callback_id`, 3+ Evidence IDs, `coverage_complete=True`, `invalid_count=0`; safe control no callback; no-OAST sends zero requests; mismatched callback rejected | Deterministic local lab; callback source is loopback test server; does not prove remote attribution beyond probe correlation |
| Precision matrix | Loopback precision lab + OAST receiver | `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest tests.test_precision_matrix` | **3 tests OK**; **34/34 seeds confirmed, 0 false positives**, every control attempted, every lab path hypothesised | Curated deterministic fixture, not population estimate |
| Wordlist + soft-404 calibration | Loopback handler with catch-all 200 responses | `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest tests.test_live_content_discovery` | **7 tests OK**; catch-all paths discarded, distinct path recorded, no findings | One calibration request per run; random missing path |
| Legacy OAST receiver tests | Loopback receiver | `... tests.test_oast tests.test_live_content_discovery` | **11/11 OK** before soft-404 addition; see final suite for full | Loopback-only |
| Engine verification | Local temp data | `PYTHONPATH=src python3 scripts/verify_engines.py` | **12/12 checks passed** including `wordlist_and_oast` and `live_gate` | Smoke verification, not full suite |
| Full suite | Local host, 4 workers | `./scripts/test.sh` | See Section I final result | Long-running; one pre-existing parallel timing flake observed in baseline |

### H.2 Xalgorix (controlled/local)

- `xalgorix --version` → `v4.6.236`; `--help` worked. `xalgorix` binary startup diagnostics showed Go binary config.
- `go version` failed (`go: command not found`), so `make test` could not run; no scan/LLM/OOB target flow was executed.
- Static inventory: 364 `_test.go` files. Failure/blocker is host toolchain absence, not a proven test pass.
- Lesson: installed binary version may differ from source commit; always rebuild for meaningful comparison.

### H.3 Vigolium (controlled/local)

- Focused Go tests passed for 10 packages (`dnsresolve`, `safety`, `parammine`, `pathglob`, `reconsig`, `authsig`, `secretscan`, `anomaly`, `sqli_error_based`, `ssrf_detection`); `pkg/verify` setup blocked by missing staged jstangle embed asset.
- `go build -tags jstangle_stub` succeeded; binary `v0.6.1` reported 337 modules (218 active/119 passive); `-M -j` JSON envelope; `scan --help` and `kit --help` worked. Broader `go test` timed out at 240s during dependency compilation (exit 124), not an assertion failure.
- No network scan run.

### H.4 RedAmon (controlled/local)

- 2,554 Python files AST-parsed with 0 syntax errors.
- Docker broker tests: 57/57; MCP auth tests: 20/20; auth profile: 16/16; cache scan: 168 OK (1 skipped); schema generation: 6/6; serialized scan: 47/48 standalone (one fixture reset dependency; passes isolated); guardrail/IP/helper smoke checks passed.
- Full canonical suite and live Docker stack not run: missing host pytest/fastapi/docker/neo4j/langchain/langgraph/playwright and `webapp/node_modules`; no external target touched.

### H.5 AgntX-Hunter (controlled/local)

- Compile/AST passed; manifest/ZIP integrity passed (335 checked, no missing/changed/invalid); CLI 29 subcommands; doctor passed; scope checks passed.
- Synthetic loopback engagement reached `specialist_validated`, auto-enqueued one PoC job, enforced lease/fence, dry-run dispatch found 1 eligible job.
- No shipped tests; no live OpenCode provider run or external scan.

---

## I. Test and Release Results

### Baseline (before edits)

- `./scripts/test.sh` → **2,524 tests**, **1 failure** (`test_phase7_integration...test_cross_process_cancellation`: expected `REQUESTED`, observed `NOT_FOUND` under parallel load), **1 skipped**, exit 1.
- Isolated rerun of failing test: `Ran 1 test in 1.578s — OK`.
- Targeted baseline new work: `tests.test_live_content_discovery tests.test_oast` → **11 tests OK** in 8.436s.

### Targeted verification after implementation

- `tests.test_live_oast` → **5 tests OK** (11.134s).
- `tests.test_class_verifiers` → **51 tests OK**.
- `tests.test_assessment_phases tests.test_live_engine` → **26 tests OK**.
- `tests.test_precision_matrix` → **3 tests OK** (64.259s), 34/34 recall/0 FP.
- `tests.test_oast tests.test_live_content_discovery` → **11 tests OK**; after calibration addition `tests.test_live_content_discovery` → **7 tests OK**.
- `tests.test_live_recon` → **81 tests OK**.
- `tests.test_live_orchestration tests.test_live_class_runtime` → **70 tests OK** (294.676s).
- `tests.test_phase5_registry tests.test_remaining_work_documentation tests.test_documentation tests.test_registry_claim_honesty tests.test_phase10_audit` → **58 tests OK (1 skipped)**.
- `tests.test_documentation tests.test_remaining_work_documentation tests.test_phase5_registry tests.test_precision_matrix` → **27 tests OK (1 skipped)**.
- `PYTHONPATH=src python3 scripts/verify_engines.py` → **12/12 checks passed**.
- `PYTHONPATH=src python3 scripts/architecture_registry.py --check` → **Registry OK: 353 entries** (20 complete / 332 partial / 1 missing; runtime 211 local real / 130 synthetic / 11 disabled / 1 blocked).
- `PYTHONPATH=src python3 scripts/phase10_audit.py` → ledger regenerated: 353 entries; `FULLY_IMPLEMENTED=6`, `IMPLEMENTED_BUT_UNTESTED=14`, `PARTIALLY_IMPLEMENTED=319`, `MISSING=1`, `BLOCKED_OR_DEFERRED=13`.
- `git diff --check` → clean.

### Final full suite

- `./scripts/test.sh` → **Ran 2,532 tests in 634.718s (290 jobs, 4 workers) — OK (skipped=1), exit 0.** This includes the previously flaky `test_cross_process_cancellation`, which passed in the parallel run.
- Failure handling: no tests were deleted or weakened to obtain the green result; the baseline parallel timing flake disappeared on rerun and remains documented as a harness fragility risk below.
- Release gate: `./scripts/release_check.sh --with-soak` → **release check: OK**, exit 0.
  - Full suite inside gate: **Ran 2,532 tests in 547.047s (290 jobs, 4 workers) — OK (skipped=1)**.
  - Registry: **353 entries; 20 complete / 332 partial / 1 missing; runtime 211 local real / 130 synthetic-mock / 11 disabled / 1 blocked; governance 351 approved / 2 deferred**.
  - Live transport gate: enabled with activation token still required.
  - Mock soak: cycle 1 `8.985s, 9806956 bytes, 3493808 allocated, RSS 64776 KB, findings 10`; cycle 2 `9.605s, 9794476 bytes, 3519654 allocated, RSS 65860 KB, findings 10`; `status: OK`, `growth checks: evaluated`.

### Known test limitations / flakes

- Baseline `test_cross_process_cancellation` uses a 2-second cooperative mock runtime and a spawned child process; under parallel load the child can miss the window. It passed isolated, and its final result is recorded in the final suite run. This is a test-harness timing fragility, not a product-path failure; if it recurs, widen the cooperative runtime duration rather than weakening its assertions.
- Environment-dependent tests (OpenCode service, host browser MCP, IMAP etc.) skip with reasons as designed; skipped/blocked tests are not reported as passes.
- The full suite is large (~2,500 tests, several minutes to ~20 minutes depending on host load) and is run via `./scripts/test.sh`; release gate adds registry/token/soak checks.

---

## J. Remaining Gaps and Risks

| Gap / risk | Why unfinished | Blocker type | Current impact | Recommended next action | Priority |
|---|---|---|---|---|---|
| Live XXE/deserialization body probes | Read-only class sweep intentionally cannot send XML/body POST; doing so needs explicit approval/effect model | Architectural/authorization | XXE verifier exists and consumes correlated callback Evidence, but no automatic live XML probe | Add an approval-bound OAST-assisted request-body workflow with fingerprint/approval/recovery semantics and tests | High |
| Active browser/DOM DAST | Read-only MCP browser adapter is opt-in; active script/form execution is deliberately disabled | Authorization/design | INJ-03/DOM verification can consume browser Evidence but active sweeping is not enabled | Design reviewed read-only browser probe class with host MCP dependency, then safety review update | High |
| Business-logic/race/stateful live automation | Only deterministic mock fixtures and explicit single `live request`; no multi-step scenario runner | Architectural/engineering | No autonomous live business-logic/race sweeps | Build approval-bound scenario/race session contracts on existing permit/effect model | High |
| Auth/session lifecycle (AUTH-05) | Current session custody is researcher-supplied header files; no login/MFA/cookie jar lifecycle | Engineering | Session-bound classes limited to supplied credentials | Add host-bound session profile lifecycle with re-auth handling and tests | High |
| External MCP execution | `EXTERNAL_MCP_EXECUTION_ENABLED = False`; no governed executor | Approved design gate | Local read-only tool catalog only; no external MCP tools | Keep disabled until explicit named registration/executor/untrusted-output safety review; then integrate local MCP test server | Medium |
| External adapters (IMAP/provider/research/submission) | Safety/approval gates and missing external integrations | Authorization/engineering | Adapters remain disabled/contract-only | Continue controlled review per adapter; do not enable merely for parity | Medium |
| Live discovery breadth (crawl/JS AST/GraphQL/API) | Bounded native recon only; no full JS parser/route graph | Engineering | Endpoint coverage limited to fixed paths, wordlist, sitemap, links, bounded bundles | Add native JS parser/route extraction and GraphQL/OpenAPI live discovery with budgets/tests | Medium |
| Proof recipes/reconfirmation | Zetsu has verifiers/Evidence but no portable standard `{attack, control, oracle}` recipe artifact | Engineering | Findings are reproducible through Evidence but export lacks compact recipe format | Add proof-recipe schema linked to findings/attempts and deterministic re-check tests | Medium |
| Rate-limit 429 suppression/admission control | Existing rate limits are enforced pre-dispatch; no cross-process 429 host suppression/admission ledger | Engineering | Repeated requests may hit throttling under real targets | Adopt atomic host budget + 429 suppression pattern with tests | Medium |
| Browser/agent sandbox parity | Zetsu avoids active shell/agent loops; competitors use sandboxes/prompts | Architectural choice | Safer but less autonomous breadth | Keep bounded adapters; do not add shell tool loop without explicit design | Low/Medium |
| Test-suite timing fragility | Cross-process cancellation window 2s under load | Test harness | Occasional baseline flake | Widen fixture runtime/step window without weakening assertions; track flakes | Low |
| 3D Case Board | Explicitly out of scope this phase | Scope decision | Unchanged, preserved as-is | Continue only in a separately prioritized phase if requested | Out of scope |

---

## K. Architecture Preservation Assessment

Confirmed preserved and enforced:

- **Research lifecycle:** Discovery → Understanding → Hypothesis → Investigation → Verification → Learning → Discovery remains intact; `SRF-01` plugs into hypothesis generation, live class attempt, Evidence, deterministic verifier, critic/review gates and reporting path.
- **Execution Authority / policy gateway:** All probes still go through `ExecutionEngine` → policy gateway → scope validation → reviewed program policy → permit issuer → live transport. No new direct network path was introduced. OAST callback receiver is an explicit local listener; target probe remains governed GET.
- **Scope and ROE enforcement:** OAST callback URL is delivered only inside a scope-validated read-only probe; the live transport allowlist still governs the target destination; callback receiver binds loopback by default and validates base URL.
- **Approval model:** No change to state-changing approval semantics. SSRF probe is GET/read-only; body-based XXE remains gated rather than silently approved. OAST token has bounded TTL and per-engagement scope.
- **Evidence integrity/provenance:** OAST callbacks are redacted, bounded, encrypted as `OAST_CALLBACK` Evidence, and correlated by Engagement/token/request before confirmation. Existing Evidence chain untouched.
- **Critic and Review Panel:** No bypasses added; new findings use existing verification/critic/panel pipeline. XXE/SSRF verifiers can withhold confirmation unless correlated callback/file Evidence exists.
- **Researcher control and recovery:** `--oast-base-url`/`--oast-timeout` are explicit researcher choices; kill switch/activation/engagement state checks remain. Unknown/mismatched callbacks are rejected.
- **Learning and memory governance:** unchanged; new findings feed existing learning hooks.
- **Engagement isolation:** OAST tokens and callback Evidence are scoped to one Engagement; cross-engagement callback token is rejected by mapper.
- **Separate state dimensions:** scope/eligibility, policy, execution, evidence, investigation and lifecycle remain separate; no fields merged.
- **3D Case Board:** untouched; explicit scope exclusion honored.

---

## L. Final Readiness Verdict

**Verdict: PARTIALLY READY.**

Meaning:

- **Ready for authorized controlled engagements** using the reviewed loopback/live policy-gated read-only path, with the documented prerequisites: ACTIVE engagement, reviewed policy, explicit allowlist, activation token, single-use permits, and explicit OAST receiver/base URL for SSRF.
- **Not fully ready** for broad autonomous parity with the four reference projects: many classes remain mock-only/partial, active browser/DOM DAST is disabled, body-based XXE/deserialization live probes are not automated, business-logic/race live workflows are absent, external MCP/adapters remain gated, and real-target coverage is still narrower than several reference tools.
- The 34/34 loopback precision result is a curated deterministic lab result, not a population precision claim or proof against arbitrary authorized targets.

---

## M. Recommended Next Engineering Phase

Prioritized without making the 3D Case Board a priority:

1. **Approval-bound OAST-assisted request-body workflow** for XXE/deserialization/SSRF POST cases: reuse `execute_live_request`, exact fingerprint approval, recovery plan, effect boundary, receiver correlation; add loopback end-to-end tests and precision seeds.
2. **Read-only authenticated browser/DOM verification class** through existing opt-in `McpBrowserAdapter`: capture rendered DOM, console/network evidence, deterministic DOM XSS/clickjacking checks, strict no-form-submission/read-only mode; keep host dependency explicit and skipped tests honest.
3. **Auth/session lifecycle (AUTH-05)**: host-bound cookie/session state machine, safe re-auth, rotation/logout/MFA boundary checks; integrate with two-identity boundary classes and session profiles.
4. **Approval-gated business-logic/race scenario runner**: multi-step scenario contracts, idempotency/race controls, bounded recovery, deterministic Evidence; no uncontrolled state-changing sweeps.
5. **Native JS/SPA/API discovery improvements**: extract parameters/route/GraphQL/OpenAPI leads with bounded budgets and tests, building on existing bundle/surface import; avoid copying unresolved-provenance wordlists or competitor skill corpora.
6. **Proof recipes + differential reconfirmation + atomic 429/admission controls**: standard `{attack, control, oracle}` finding recipe, token-set/volatility checks, per-host atomic budgets/429 suppression; benchmark against local lab scenarios.
7. **Verification and operational hardening**: investigate and harden the observed parallel test timing flake, run release gate/soak after every increment, keep registry/docs synchronized, and consider governed external MCP execution only after an explicit safety-review update.
