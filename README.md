# Zetsu v1.0

**Zetsu v1.0 — Local-first, evidence-driven web & API security research platform.**

Zetsu is a self-hosted security research system for authorized bug-bounty,
penetration-testing and security-research work. It turns an authorized scope
into a traceable investigation: discover the surface, build an application map,
generate testable hypotheses, execute only policy-permitted probes, preserve
encrypted Evidence, verify findings deterministically, and draft reports behind
a human review gate.

It is built around three rules: **nothing is reported without evidence**,
**every external action is policy-gated** (read-only probes run autonomously
under scope; state-changing requests require an exact researcher approval), and
**the system never invents findings or pretends a check ran**.

---

## Why Zetsu

| Principle | What it means in practice |
|---|---|
| **Evidence first** | Each finding is backed by encrypted, hash-chained Evidence and a class-specific verifier. A `200` is never treated as proof. |
| **Policy-gated execution** | Scope, Rules of Engagement, approvals, per-request permits, host-bound sessions, rate limits and a global kill switch gate what may run. |
| **Policy-gated live path** | Live transport is enabled in source (`LIVE_TRANSPORT_ENABLED = True`) after the reviewed safety design. **30 read-only live classes** run `GET`/`HEAD` probes under scope, reviewed program policy and single-use permits, alongside 12 approval-bound state-changing live classes. Additional governed capabilities are explicit opt-in and loopback-lab only in this release: a read-only browser DOM XSS probe (`INJ-03`), the AUTH-05 cookie session lifecycle, an approval-bound OAST XXE XML-body workflow, and a per-step-approved stateful/concurrent scenario runner. `POST`/`PUT`/`PATCH`/`DELETE` run through `zetsu live request` or the dashboard **Live** page only with a stated recovery plan and explicit researcher approval bound to the exact request fingerprint (body digest included), consumed at the effect boundary. |
| **Honest states** | `INCONCLUSIVE`, `UNSUPPORTED`, `NOT_VULNERABLE` and `BLOCKED` are first-class outcomes; a missing check is never dressed as a pass. |
| **Human gate** | Findings move from deterministic verification through critic review and a role-separated panel; reports are drafts until a researcher approves. |
| **Reproducible lab** | Deterministic loopback labs and a 55-seed / 54-control precision matrix across 42 live classes makes class correctness testable offline. |
| **Local & private** | State is SQLite + encrypted local Evidence. No telemetry, no external service calls, no provider keys required. |
| **Extensible** | A 53-class taxonomy with governed execution/verifier paths accepted-with-restrictions for all 53 classes, playbook library, live engine, and adapter contracts with explicit modes. |

---

## How it works

```mermaid
flowchart LR
    A["Authorized program<br/>scope + ROE"] --> B["Engagement<br/>(draft → active)"]
    B --> C["Recon & discovery<br/>crawl · sitemap · bundles · DNS"]
    C --> D["Application map<br/>assets · applications · features · endpoints"]
    D --> E["Hypotheses & test plans<br/>claim scopes · playbooks · evidence links"]
    E --> F{"Policy gateway<br/>scope · ROE · approval · rate limit"}
    F -->|deny| X["Refused + audited"]
    F -->|allow| G["Execution engine<br/>single-use permit → runtime"]
    G --> H["Encrypted Evidence<br/>hash · encryption · access audit"]
    H --> I["Deterministic verifier<br/>class-specific verdict"]
    I --> J["Critic + review panel<br/>reproduce · novelty · criterion · impact"]
    J --> K["Finding (qualified)"]
    K --> L["Draft report<br/>readiness gate"]
    L --> M["Researcher review<br/>approve / edit / reject"]
    G -.-> N["Dashboard · CLI · Event stream"]
    H -.-> N
    K -.-> N
```

### The engines

```mermaid
flowchart TB
    subgraph Interface["Interfaces"]
        CLI["zetsu CLI"]
        UII["Loopback Dashboard<br/>HTML · SSE · state API"]
    end

    subgraph Core["Research core"]
        ORCH["Orchestrator<br/>pipeline & hand-offs"]
        RECON["Recon Engine<br/>mock fixtures · live policy-gated"]
        HUNT["Hunting & Hypothesis engines"]
        PLAN["Investigation planner<br/>test plans & claim scopes"]
        ADAPT["Adaptive research<br/>critic · synthesis · learning"]
    end

    subgraph Authority["Authority & safety"]
        POLICY["Policy engine + scope validator"]
        GATE["Request policy gateway"]
        EFFECT["Effect authoriser (DDR-07)"]
        BROKER["Egress broker + single-use permits"]
        KILL["Global kill switch"]
    end

    subgraph Execution["Execution"]
        ENGINE["Execution engine"]
        MOCK["Mock runtimes<br/>deterministic fixtures"]
        LIVE["Live transport<br/>GET/HEAD · approved writes · pinned · TLS"]
        LIVEENG["Methodology live engine<br/>22-phase assessment overlay"]
    end

    subgraph EvidenceLayer["Evidence & verification"]
        STORE["Encrypted Evidence store<br/>+ local store"]
        VERIFY["Class verifiers (48)"]
        CRITIC["Critic + review panel"]
        REPORT["Reporting & report readiness"]
    end

    CLI --> ORCH
    UII --> ORCH
    ORCH --> RECON --> HUNT --> PLAN
    ORCH --> ENGINE
    ORCH --> ADAPT
    PLAN --> GATE
    GATE --> ENGINE
    GATE --> POLICY
    GATE --> EFFECT
    EFFECT --> BROKER
    ENGINE --> MOCK
    ENGINE --> LIVE
    LIVEENG --> ENGINE
    LIVEENG --> RECON
    ENGINE --> STORE
    STORE --> VERIFY --> CRITIC --> REPORT
    KILL -.-> GATE
    KILL -.-> LIVEENG
    STORE --> UII
    VERIFY --> UII
    REPORT --> UII
```

### Live assessment engine

```mermaid
flowchart LR
    E["MethodologyLiveEngine"] --> P["Planning pass<br/>live recon → hypotheses"]
    P --> PH["Phase loop<br/>1..22 assessment phases"]
    PH --> Q{"Phase has live class<br/>and budget?"}
    Q -->|no| D["Explicit disposition<br/>SKIPPED / DEFERRED"]
    Q -->|yes| S["run_live_class_sweep<br/>phase filter"]
    S --> A["Live class attempt service<br/>probe plan per class"]
    A --> T["Policy gateway → permit →<br/>live transport (read-only sweep)"]
    T --> EV["Evidence → verifier → finding"]
    EV --> R["Optional critic/panel report draft"]
    PH --> K{"Kill switch?"}
    K -->|active| STOP["STOPPED + terminal event"]
```

Every selected phase receives a recorded outcome (`COMPLETED`, `SKIPPED`,
`DEFERRED`, `BLOCKED`, `FAILED`, or `STOPPED`). Telemetry is published as
`LIVE_ENGINE_*` events to the dashboard and audit log.

---

## Live capability

Zetsu enables **twenty-three read-only live classes** (all class-sweep requests
are `GET`/`HEAD` through the policy gateway, scope validation, reviewed program
policy, single-use permit and live transport; `LIVE_TRANSPORT_ENABLED = True`
after the reviewed safety design in
[docs/architecture/live-capability-design-and-review.md](docs/architecture/live-capability-design-and-review.md)). The same transport also supports
explicitly approved `POST`/`PUT`/`PATCH`/`DELETE` through `zetsu live request`:

| Class | Detects |
|---|---|
| `MIS-04` | Missing browser-security headers on HTML documents |
| `MIS-02` | Debug / administrative information exposure |
| `MIS-05` | Backup or sensitive-file exposure |
| `BRW-02` | CORS origin reflection with credentials |
| `BRW-04` | Open redirect via a request parameter |
| `BRW-06` | Host-header injection into redirects/links |
| `BRW-07` | Cache poisoning (loopback-only lab pending shared-cache review) |
| `BRW-08` | Cache deception of authenticated content |
| `INJ-01` | Reflected XSS marker in an executing response context |
| `INJ-04` | SQL injection via boolean-predicate differential |
| `INJ-05` | NoSQL operator injection differential |
| `INJ-06` | Command injection via shell-output signature absent from control |
| `INJ-07` | Server-side template injection |
| `INJ-08` | LDAP/XPath injection via driver-specific parser exception |
| `INJ-09` | HTML injection (markup rendered unescaped) |
| `SRF-01` | SSRF via an explicitly configured controlled OAST callback receiver |
| `SRF-03` | Path traversal returning file content |
| `AZ-01` | Object-level authorization (IDOR/BOLA) with two identities |
| `AZ-02` | Function-level authorization (BFLA) with privileged/lower/anonymous probes |
| `AZ-04` | Tenant isolation with two sessions and researcher-declared tenant labels (`--session-tenant` / `--session-tenant-b`) |
| `AZ-06` | Object/principal boundary comparison with two identities and anonymous control |
| `SRF-05` | Stored-file/file-record ownership boundary comparison with two identities |
| `AUTH-01` | Authentication bypass on a nested protected path |

Live reconnaissance also supports a **bounded read-only path wordlist**
(`zetsu live recon --wordlist-file paths.txt`): local path entries are capped by
depth, filtered for traversal/state-changing names and sent only as `GET` probes
through the same policy/permit path, recording observations as features and
Evidence rather than auto-findings. One random missing-path calibration request
fingerprints a catch-all/soft-404 response; wordlist paths matching that
signature are discarded rather than recorded as features.

The **controlled OAST callback receiver** (`zetsu oast issue|tokens|callbacks|serve`)
provides per-Engagement unguessable callback tokens for blind SSRF/XXE
verification. It binds loopback by default, requires an explicit flag for
non-loopback binding, accepts callbacks only for valid non-expired tokens,
redacts sensitive headers, bounds callback bodies and saves encrypted
`OAST_CALLBACK` Evidence. The read-only `SRF-01` live class uses it end to end
when `zetsu live hunt --oast-base-url http://127.0.0.1:8888` is supplied: the
probe supplies a per-attempt callback URL, waits for a callback, correlates the
callback token/evidence to the exact probe request, and the deterministic
verifier confirms only when that correlated callback Evidence exists. Without an
explicit OAST receiver/base URL the SSRF probe fails closed and sends nothing.
Callback arrival proves a request was received and correlated to the probe; it
does not by itself prove the server-side cause beyond that scope.

Four additional governed paths are explicit opt-in and loopback-lab only in this
release (all retain policy/scope/permit controls and generate encrypted
Evidence; no active browser DAST, shell/scanner, or automatic exploit chain is
enabled):

- **Browser DOM probe (`INJ-03`)**: `BrowserDomAttemptService` requires a trusted
  DOM claim with stored canary/marker, an ACTIVE Engagement, reviewed policy and
  scope, an explicit host MCP browser server and explicit `local_lab=True`. One
  bounded `dom_probe` captures a rendered snapshot and canary read for the inert
  payload and a benign baseline; no form submission or arbitrary caller code is
  allowed. `zetsu live dom-probe <engagement> --hypothesis-id ... --attempt-id
  ... --local-lab` is the CLI entry point.
- **AUTH-05 session lifecycle**: `SessionLifecycleService` sequences pre-auth
  GET, approval-bound login POST, authenticated GET, approval-bound logout POST
  and post-logout GET through `execute_live_request`. Raw cookies stay only in
  process memory; Evidence stores hashed session references and status-only body
  markers.
- **Approval-bound OAST XXE body workflow**: `XxeOastBodyService` prepares one
  fixed XML external-entity POST against an explicitly configured OAST receiver;
  the first call sends nothing and creates a pending approval bound to the body
  digest. After approval one dispatch occurs, the token-correlated encrypted
  callback Evidence is consumed and the SRF-02 verifier decides.
- **Stateful/concurrent scenario runner**: `ScenarioExecutionService` executes
  up to 20 loopback steps or a 2-4 step concurrent group of identical
  state-changing operations; every state-changing step needs its own exact
  approval, uncertain outcomes become `RECOVERY_REQUIRED`, and deterministic
  BL-01/BL-02/BL-03/BL-04/BL-05/BL-06 verifiers read Evidence. The CLI exposes
  `zetsu live scenario prepare <engagement> --steps-file steps.json` and
  `zetsu live scenario execute <engagement> --steps-file steps.json
  --approval STEP_ID=APPROVAL_ID ... --concurrent STEP_ID ... --subclass-id BL-03`.

The comprehensive coverage map (53 canonical classes plus 13 explicitly
non-canonical universe candidates, mapped to CWE/WSTG/ASVS/API Top 10/CAPEC and
competitor references, with support states and acceptance criteria) is in
[`reports/vulnerability-coverage-matrix.md`](reports/vulnerability-coverage-matrix.md)
and its machine-readable companion
[`reports/vulnerability-coverage-matrix.json`](reports/vulnerability-coverage-matrix.json);
`zetsu vulnerability-coverage` prints it. The controlled practical benchmark
corpus is reproducible with `python3 scripts/run_practical_benchmark.py`
(results in `reports/practical-benchmark-results.json`).

`AZ-04` is decided only when both sessions carry different, researcher-declared
tenant labels. The labels are stored as researcher assertions, attached to the
local exchange record rather than sent to the target, and the verifier requires
the anonymous control to be refused before confirming.

Additional classes have verifiers and deterministic mock runtimes; the full
taxonomy contains 53 classes, of which 48 are verifier-backed. Two are
observation-only and three are not representable without additional runtime
capabilities (framing browser, raw HTTP/2 parser pair, DOM data-flow model).

---

## Console / Dashboard

`zetsu web serve` starts a loopback-only research console; `zetsu web demo`
starts a signed-in demo against synthetic data.

| Page | What it shows |
|---|---|
| **Overview** | Hero actions, action queue, risk distribution, workflow funnel, assessment-phase progress, recent activity |
| **Live** | Live transport/method/policy status, approval-bound live request form, pending approvals, recent operations |
| **Search** | Global search across features, hypotheses, findings, leads, knowledge, assets, applications, evidence and reports |
| **Phases** | 22-phase assessment overlay mapped to Zetsu's taxonomy, live/mock classes, per-engagement progress, last live-engine run |
| **Engagements** | Onboard / activate / pause / resume engagements |
| **Case board** | 3D graph of persisted records and their traced relationships, plus a script-free layered view |
| **Investigations / Features** | Application map and per-feature investigation state |
| **Hypotheses** | Testable claims with lifecycle, conclusion and confidence |
| **Findings / Evidence / Reports** | Verified findings with risk bands, filters and optional researcher-assigned CVSS 3.1 triage, Evidence viewer, report body rendering and print-to-PDF |
| **Coverage** | Capability matrix and gaps per vulnerability class |
| **Governance** | Approvals, critic objections, playbooks, review gates |
| **Agents** | Specialist roster, tasks and controls |
| **Operations / Settings / Audit** | Runtime controls, read-only effective configuration, event log |

The console uses a redesigned **very dark, sidebar-driven control-center theme**
(system UI typography with monospaced data, grouped navigation, responsive mobile
tabs, sticky table headers, focus rings and print styles) with graceful
no-script fallbacks. The **Live** page drives the same policy/permit/approval
path as `zetsu live request`: read-only GET/HEAD runs directly, state-changing
requests create a pending approval, and an approved request consumes its approval
at send. The header search box (`/`) searches persisted records via `/search`.
Live updates arrive over `/api/events` (Server-Sent Events) backed by the
persisted event table; page shells use CSP nonces, same-site session cookies,
CSRF tokens and signed single-use login links. Local automation can use
`/api/state`, `/api/graph`, `/api/live` and the engagement-scoped `/api/findings`
JSON endpoint (filterable by risk band and class; an unknown risk band returns
400); reports can be downloaded as raw Markdown via
`/report?report_id=...&download=markdown` (open downloaded Markdown in a renderer
with raw HTML disabled).

---

## Quick start

Requirements: Python 3.10+ (no third-party runtime dependencies for the core;
optional editable install for the `zetsu` entry point).

```bash
# From the repository root
export PYTHONPATH=src
python3 -m research_core.cli --help

# Run the complete deterministic local pipeline
python3 -m research_core.cli full-demo --data-dir /tmp/zetsu-demo

# Open the dashboard against synthetic demonstration data
python3 -m research_core.cli web demo --data-dir /tmp/zetsu-demo

# Run the test suite (unittest discovery, same as CI)
./scripts/test.sh

# Run the release gate (suite + registry + live flag/token gate + soak)
./scripts/release_check.sh --with-soak
```

`pip install -e .` provides the `zetsu` command directly.

### Key CLI commands

```bash
zetsu discover <program-url>                 # onboard a program from its published page
zetsu engagement create --name "ACME" --scope-file scope.txt
zetsu engagement activate <engagement-id>
zetsu program-policy ingest --engagement <id> --file program.md
zetsu context import <engagement-id> capture.har      # offline surface import
zetsu context import <engagement-id> api.json --variables vars.json  # Postman variables
zetsu traffic analyze <engagement-id>                # templates, anomalies, parameter types
zetsu reports export <report-id> --format html --output report.html
zetsu triage set <finding-id> --vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H --assessor researcher
zetsu live recon <engagement-id> --depth DEEP --wordlist-file paths.txt
zetsu live hunt <engagement-id> --resume --phases 1,4,7 \
  --oast-base-url http://127.0.0.1:8888 --oast-timeout 5
zetsu oast issue <engagement-id> --label ssrf-probe --base-url http://127.0.0.1:8888
zetsu oast serve --port 8888 --data-dir /tmp/zetsu-demo
zetsu oast callbacks <engagement-id>
zetsu live request <engagement-id> --method POST --url https://target.example/api/items \
  --purpose "create researcher test item" --rollback-plan "delete the created item"
zetsu coverage / class-coverage / capability
zetsu reports / evidence / panel / approvals
zetsu web serve                              # local dashboard
zetsu health
```

`zetsu context import` maps in-scope endpoints from an operator-supplied HAR,
OpenAPI JSON, Postman collection, Burp XML export, WSDL/SOAP XML, raw HTTP
request, cURL command or URL list into the engagement's application map. It
makes no network request, never executes a shell token, respects active scope
rules and any reviewed program policy, and withholds request credentials, bodies
and query values rather than storing them; secret-shaped path segments are
skipped. Parameter type hints derived from names/schemas/values are stored
without the values themselves; `--variables` resolves bounded Postman
`{{placeholders}}` from a local JSON variables file without storing it.

`zetsu triage set` validates and stores a researcher-supplied CVSS 3.1/3.0 base
vector for a finding. No score is inferred from the class or title; the
validated score, vector and assessor appear on the finding page and in the
report's Severity section. `zetsu reports export` writes a report as Markdown,
structured JSON or self-contained safe HTML; the HTML renderer escapes all
report text and includes the stored CVSS triage when present.

`zetsu live hunt` runs read-only class probes, requires explicit `--resume` for
a non-active engagement, and runs the assessment-phase engine. Boundary classes
use `--session-file` / `--session-file-b` plus `--session-host` /
`--session-host-b`; `AZ-04` additionally accepts researcher-declared
`--session-tenant` and `--session-tenant-b` labels. `--session-profile` can
declare one or two identities (label, role, tenant, hosts, owner-only header
file) in one reviewed JSON file while header values remain in the separate 0600
files.

`zetsu live request` sends one exact policy-gated HTTP request. For
`POST`/`PUT`/`PATCH`/`DELETE`, the first run without `--approval-id` creates a
pending approval and exits with `AWAITING_APPROVAL`; after
`zetsu approvals approve <id>`, re-running with the same arguments plus
`--approval-id <id>` sends once and consumes the approval at the transport effect
boundary. Recovery plan (`--rollback-plan`), reviewed program-policy method
allowance, scope/allowlist, effect-tier match, single-use permit, rate accounting
and encrypted Evidence all apply. Request bodies are bounded (256 KiB) and bound
into the fingerprint by SHA-256; an uncertain state-changing outcome becomes
`RECOVERY_REQUIRED` rather than retrying.

---

## Safety and authorization

- **Use only with explicit written authorization.** Zetsu records scope, program
  policy and Rules of Engagement; it refuses out-of-scope actions and does not
  infer authorization.
- **Methods and approvals.** `GET`/`HEAD` operations are read-only and run
  autonomously under scope. `POST`/`PUT`/`PATCH`/`DELETE` require
  `STATE_CHANGING`, a stated recovery plan, reviewed program-policy method
  allowance, and explicit researcher approval bound to the exact operation
  fingerprint; the approval is consumed at the effect boundary and one permit
  cannot be replayed. Policy, scope and eligibility are checked before consent,
  so approval never overrides a prohibition.
- **No external scanners or shell tools.** Zetsu ships no `nmap`, `nuclei`,
  `sqlmap`, autonomous exploit chains, active browser DAST or terminal-execution
  loop. The reviewed controlled OAST callback receiver and bounded local wordlist
  are explicitly opt-in, local-first and scope/policy-gated rather than an
  implicit egress or scanner path; OAST-backed live SSRF is available only with
  an explicitly configured receiver and is documented in the live safety review.
- **Credential hygiene.** Session headers are researcher-supplied, host-bound,
  owner-only files outside Git; credentials are never written to Evidence, state
  or logs.
- **Fail-closed controls.** Global kill switch, single-use egress permits,
  policy gateway, scope validator, loopback-only console, CSRF/SSE session
  controls and review gates.

---

## Quality and verification

- **Deterministic lab + precision matrix.** `lab/precision_lab.py` provides 34
  seeded issues and 34 controls covering all 23 live classes. The matrix test
  runs the real live pipeline against that loopback lab (deep recon → planning →
  live engine → probes → verification) and observes **34/34 seeded issues
  confirmed and 0 false positives across this curated 34-case fixture matrix**
  (precision on a controlled fixture set, not a population estimate; the
  Definition-of-Ready threshold is ≥80% recall with no false positives). The
  matrix runs against the loopback lab only; its tenant labels are declared by
  the test harness, not independently verified against a target.
- **Test suite.** The repository runs the full unittest suite via
  `./scripts/test.sh`, which uses a parallel per-class worker runner
  (`scripts/run_tests.py`, default `min(8, CPU count)`, override with
  `ZETSU_TEST_JOBS`) while keeping shared-setup classes together. The current
  suite has **2,575 tests** (1 skipped) covering policy, transport (read-only
  and approved state-changing),
  verifier, evidence, dashboard, live-engine, fuzz, soak and lab conformance
  suites.
- **Requirement registry.** The generated registry contains 355 entries:
  `20` complete, `334` partial and `1` missing. Most `partial` entries describe
  capabilities implemented and tested for the local/mock scope whose live or
  external portion remains intentionally gated.
- **Additional hardening.** Seeded parser fuzzing for links/sitemap/URLs/headers;
  a mock-only soak harness (`scripts/soak.py`); architecture-registry validation;
  an engine verification smoke (`scripts/verify_engines.py`) covering store,
  policy/scope, mock pipeline + Evidence, surface import, verifier fail-closed
  behavior, CVSS/triage/report export, traffic/parameter intelligence, session
  profiles, dark dashboard/live-page/search rendering, shared tool catalog,
  bounded wordlist discovery with soft-404 calibration, OAST callback receiver
  and correlated live-SSRF verifier path, and the enabled live gate with
  token/allowlist refusals; plus real-loopback
  approval-bound state-changing tests (`tests/test_live_state_changing.py`),
  dashboard live-request tests (`tests/test_dashboard_redesign.py`) and
  revert-style security tests.

### Numbers at a glance

- **53** taxonomy classes total; **48** verifier-backed; **23** enabled for the
  read-only live class sweep (BRW-07 loopback-only; SRF-01 requires an explicit
  OAST receiver), plus an explicit approval-gated `live request` path for other
  live HTTP operations, bounded wordlist content discovery with soft-404
  calibration and a controlled OAST callback receiver; the remainder are
  mock-only, observation-only, or need extra runtime capability.
- **34 seeds + 34 controls** in the precision fixture matrix, covering those
  **23** live classes.
- **355** requirement registry entries: **20 complete / 334 partial / 1 missing**
  (partial includes local/mock scope implemented and tested, with the live or
  external portion gated).
- **2,575** unittest tests in the current full run (`./scripts/test.sh`, 1 skipped).

---

## Architecture and documentation

Start with the single architecture document:

- **[docs/ZETSU_v1.0_ARCHITECTURE.md](docs/ZETSU_v1.0_ARCHITECTURE.md)** — the
  single consolidated **Zetsu v1.0** architecture reference: implemented
  architecture, engines, authority/safety model, live path, data/evidence model,
  dashboard, testing, operations and roadmap, plus the preserved v0.7/v0.8
  specifications, technology decisions and ADRs, researcher decisions,
  live-capability safety review and reference ledgers.

`docs/ARCHITECTURE.md` remains as a stable compatibility pointer to the
consolidated v1.0 document. The original cumulative specification files and
machine-checked registry inputs are preserved because `architecture_registry.py`,
`phase10_audit.py` and the test suite validate their paths and anchors:

- [docs/architecture/architecture-requirement-registry.json](docs/architecture/architecture-requirement-registry.json) — generated requirement status (355 entries)
- [docs/architecture/remaining-work-analysis.md](docs/architecture/remaining-work-analysis.md) — registry-derived remaining-work analysis
- [docs/architecture/v0.7_architecture.md](docs/architecture/v0.7_architecture.md) and [docs/architecture/v0.8_architecture_addendum.md](docs/architecture/v0.8_architecture_addendum.md) — original cumulative architecture specifications (preserved)
- [docs/architecture/feature-implementation-matrix.md](docs/architecture/feature-implementation-matrix.md) — requirement matrix
- [docs/architecture/adr/](docs/architecture/adr/) — implementation ADRs
- [docs/development/technology-decisions.md](docs/development/technology-decisions.md) — technology decisions
- [docs/architecture/live-capability-design-and-review.md](docs/architecture/live-capability-design-and-review.md) — reviewed live-capability design and controls
- [docs/architecture/decisions/phase0-ddr-review.md](docs/architecture/decisions/phase0-ddr-review.md) — researcher decision review
- [docs/README.md](docs/README.md) — documentation map
- [reports/competitor-capability-acquisition-final-report.md](reports/competitor-capability-acquisition-final-report.md) — latest four-project capability audit, implementation and verification report

### Methodology preservation

Zetsu's original methodology — the WSTG-sourced playbook library
(`playbooks.py`, `sourced_playbooks.py`, `playbook_steps.py`) and the
methodology research service (`methodology_research.py`) — is preserved and
remains authoritative for how each class is tested. The 22-phase assessment
layer (`assessment_phases.py`, `/phases`) is additive, schedules and counts
phases over Zetsu's taxonomy, and does not replace the original methodology.
The original `v0.7_architecture.md` and `v0.8_architecture_addendum.md`
specifications are also preserved verbatim.

### Project layout

```text
src/research_core/     Research core: policy, engines, evidence, verifiers,
                       live stack, dashboard, CLI, reporting
tests/                 Unit, integration, live-lab, fuzz, soak, precision matrix
lab/                   Deterministic loopback labs (security lab, precision lab)
scripts/               test.sh, run_tests.py, release_check.sh, soak.py, verify_engines.py, registry tools
docs/                  Architecture and machine-checked reference artifacts
```

---

## Status and limitations

**Working and tested:** engagement/scope/policy lifecycle; deterministic and
live policy-gated recon; offline HAR/OpenAPI/Postman surface import; application
map and investigations; hypothesis/planning with claim scopes; live read-only
class execution plus approval-gated state-changing `live request`; encrypted
Evidence; deterministic verification, critic and review panel; report drafting
and readiness; 23 live read-only classes; assessment-phase live engine; risk
bands and researcher-assigned CVSS 3.1 triage; browser-traffic baseline anomaly
and parameter-type analysis; multi-identity session profiles; dashboard and CLI;
precision/fuzz/soak/release tooling.

**Explicitly gated or open:**

- Automatic state-changing class sweeps, business-logic class probes, exploit
  chains, autonomous OOB callback infrastructure and active browser DAST are not
  enabled. The controlled OAST callback receiver is explicitly started and
  configured by the researcher; without it the live SSRF probe fails closed and
  sends nothing. State-changing testing is explicit per operation through
  `zetsu live request` with researcher approval, recovery plan and Evidence.
- `AUTH-05` has a governed loopback cookie-session workflow with approval-bound
  login/logout, but MFA/SSO/browser session capture and non-loopback release are
  not automated; AZ-04 runs with two labelled researcher sessions, but the tenant
  labels remain researcher assertions rather than target-verified tenant
  identity. The browser DOM probe, AUTH-05 workflow, XXE body workflow and
  stateful/concurrent scenario runner are loopback-lab only in this release and
  require explicit opt-in; active browser DAST, stored-XSS live execution,
  clickjacking/request-smuggling primitives, GraphQL/WebSocket live execution
  and cloud provider inventory remain open gaps (see the coverage matrix).
- Adapter integrations that need external services or credentials remain
  contracts/disabled by design.
- Higher-impact validation against a real authorized target requires fresh
  researcher sessions and an API-observable surface; the pipeline remains
  evidence-gated rather than fabricating findings.
- The consolidated
  [ZETSU_v1.0_ARCHITECTURE.md](docs/ZETSU_v1.0_ARCHITECTURE.md) describes the
  implemented Zetsu v1.0 system together with the preserved v0.7/v0.8 lineage
  and decision records. `v0.7_architecture.md` and
  `v0.8_architecture_addendum.md` remain preserved cumulative sources.

---

## License

No license has been granted. Unless the repository owner adds a `LICENSE` file,
the code is proprietary and all rights are reserved; it may not be copied,
modified, or redistributed. See the repository owner before publishing or
distributing it.
