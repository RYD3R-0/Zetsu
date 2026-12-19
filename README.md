# Zetsu v1.0

**Zetsu** is a local-first, evidence-driven, policy-gated web and API security
research platform for **explicitly authorized** bug-bounty, penetration-testing
and security-research work. It turns an authorized scope into a traceable
investigation: it discovers the application surface, maps assets/features and
API/protocol intelligence, proposes testable hypotheses, executes only
policy-permitted operations through a single execution authority, preserves
encrypted Evidence, verifies findings deterministically, submits them to a
critic and role-separated review panel, and produces draft reports that a
researcher reviews before any manual submission.

Zetsu is **not** a generic vulnerability scanner or an autonomous exploit tool.
It refuses to invent findings, treats a `200` response as proof of nothing, fails
closed when authorization or configuration is missing, and keeps unsafe or
unsupported capabilities explicitly marked rather than pretending a check ran.

> **Authorization requirement:** use Zetsu only against assets, applications and
> accounts you are explicitly authorized to test. Zetsu records scope, Rules of
> Engagement and reviewed program policy; it does not infer permission.
>
> **No license has been granted.** No `LICENSE` file is present in this
> repository; the code is proprietary and all rights are reserved unless the
> repository owner adds a license. See [License](#license).

---

## Product overview

### What Zetsu solves

Security research on a real bug-bounty program is an evidence problem. A
scanner can send requests, but it cannot reliably explain which observation
supports which claim, whether a boundary was actually crossed, whether a
finding duplicates an existing issue, or whether an action was authorized.
Zetsu is structured around that lifecycle:

```text
Discovery → Understanding → Hypothesis → Investigation → Verification → Learning → Research Re-entry
```

Every stage is durable in local SQLite state, every external operation is
governed, and every confirmed claim is linked to encrypted Evidence that can be
re-read and verified.

### Core capabilities

- **Reconnaissance and attack-surface inventory** — policy-gated live recon
  (crawl, same-origin routes, sitemap/robots metadata, bounded read-only
  wordlist discovery with soft-404 calibration, JavaScript bundle extraction,
  passive browser research) plus offline import of HAR, OpenAPI/Swagger,
  GraphQL SDL/introspection, Postman, Burp XML, raw HTTP/cURL, WSDL, URL lists,
  subdomain/DNS/httpx/Nmap inventories, WebSocket transcripts and Protobuf
  `.proto`/`FileDescriptorSet` artifacts.
- **Application and feature understanding** — assets, applications, features,
  endpoints, parameters, relationships, investigations and a graph/case board.
- **API and protocol intelligence** — documented-versus-observed API
  correlation, REST/GraphQL/WebSocket/protobuf modeling and governed traffic
  replay with introduced-content differential analysis.
- **Hypothesis-driven research** — claim scopes, playbooks, test plans, durable
  hypotheses, adaptive split/merge/reprioritization proposals and research
  re-entry driven by newly discovered surface (without execution authority).
- **Specialist agents and shared knowledge** — role-bounded specialist tasks,
  durable agent controls, knowledge lifecycle, learning feedback and structured
  reasoning contracts for advisory analysis. HE04 Feature Review persists a
  contract-validated structured advisory reviewer without letting it override the
  deterministic checkpoint outcome, and cross-agent correlation runs
  event-driven during adaptive reassessment with fingerprint dedupe/replay
  protection. Security decisions remain deterministic and evidence-gated.
- **Governed execution** — the Orchestrator is the control plane and the
  Execution Engine is the sole execution authority. Scope/ROE validation,
  reviewed program policy, destination allowlists, pinned DNS resolution,
  single-use permits, effect-tier authorisation, operation-bound researcher
  approvals, rate accounting, the global kill switch and fail-closed refusals
  apply to real operations.
- **Vulnerability verification** — deterministic, class-specific verifiers issue
  `VULNERABLE`, `NOT_VULNERABLE`, `INCONCLUSIVE`, `UNSUPPORTED` or `BLOCKED`
  outcomes from recorded Evidence. Confirmation requires Evidence and a
  qualifying claim; ambiguous results are withheld rather than promoted.
- **Evidence management** — encrypted AES-256-GCM Evidence with integrity
  digests, key rotation, access auditing, redacted viewing/export, encrypted
  backup/restore, provenance, freshness/lifecycle state and engagement
  isolation.
- **Critic and Review Panel** — independent critic objections plus
  REPRODUCE/NOVELTY/CRITERION/IMPACT review roles gate finding qualification and
  draft report readiness.
- **Reporting and exports** — researcher-reviewed draft reports; Markdown, JSON,
  HTML, dependency-free PDF, SARIF 2.1.0, CSV and JUnit exports with
  secret-pattern redaction; CVSS 3.1/3.0 triage accepts only researcher-supplied
  validated vectors. Optional governed public report-writing reference research
  (RWA03) retrieves sanitized generic public references with source/trust/quality
  metadata and cites them as untrusted advisory presentation provenance only —
  never as Evidence or facts for the current finding. Reports are never
  auto-submitted.
- **OpenCode integration** — a native OpenCode 2.x server plugin, plus OpenCode
  session binding for the local dashboard. The plugin exposes governed commands
  and tools for status, engagement binding, summaries, approvals, live requests,
  model assignment, evidence inspection and report review/export. See
  [OpenCode integration](#opencode-integration).
- **Local dashboard and CLI** — a loopback-only web control center with signed
  single-use login links, SSE event streaming, CSP nonces, CSRF/session
  controls, case board, engagement/live/governance pages and a full JSON CLI.

### What is deliberately not enabled

Zetsu does not ship an autonomous exploit chain, external scanner/Kali
orchestration, active browser DAST or form submission, unrestricted shell/LLM
agent loop, automatic report submission, arbitrary public OAST receiver or
external MCP auto-execution. External model-provider execution inside Zetsu,
external OSINT/cloud inventory and engagement-specific external research remain
disabled or dependency-gated. The reviewed generic public-web research provider
is available to the OpenCode Primary Agent and RA18/RA19 agents under DDR-03
sanitisation (public HTTPS only, advisory provenance, never Evidence); see
[Limitations](#limitations).

---

## Architecture

The lifecycle, authority path and interfaces are shown below. The Orchestrator
coordinates work but cannot bypass the Execution Engine; the Execution Engine
cannot mint its own authorization.

```mermaid
flowchart TB
    subgraph Interfaces["Researcher interfaces"]
        CLI["zetsu CLI"]
        DASH["Loopback Dashboard<br/>HTML · SSE · state API"]
        PLUGIN["OpenCode plugin<br/>commands · tools · session binding"]
        HOSTMODEL["OpenCode providers/models<br/>catalogue assignment only"]
    end

    subgraph Control["Control plane"]
        ORCH["Orchestrator / lifecycle"]
        RECON["Recon, surface & API/protocol<br/>intelligence"]
        MAP["Application map<br/>features · endpoints · leads"]
        HYP["Hypotheses · playbooks<br/>test plans · claim scopes"]
        REENTRY["Research re-entry & learning"]
    end

    subgraph Authority["Authority and safety (fail-closed)"]
        SCOPE["Scope & ROE validation"]
        POLICY["Policy engine + reviewed<br/>program policy gateway"]
        EFFECT["Effect authoriser<br/>(read-only / write / destructive)"]
        PERMIT["Single-use permit issuer"]
        APPROVAL["Operation-bound researcher<br/>approval queue"]
        KILL["Global kill switch"]
    end

    subgraph Execution["Execution"]
        ENGINE["Execution Engine<br/>sole execution authority"]
        MOCK["Deterministic mock runtimes"]
        LIVE["Composed live stack<br/>StrictResolver → SocketSender<br/>→ LiveTransport → LiveHttpRuntime"]
        BROWSER["Opt-in governed browser /<br/>OAST / scenario services"]
    end

    subgraph EvidenceLayer["Evidence, verification and reporting"]
        EVID["Encrypted Evidence store<br/>digest · keys · access audit · backup"]
        VERIFY["Deterministic class verifiers"]
        CRITIC["Critic + Review Panel<br/>REPRODUCE · NOVELTY · CRITERION · IMPACT"]
        FIND["Finding qualification<br/>+ draft reports"]
        EXPORT["Researcher review gate<br/>Markdown/JSON/HTML/PDF/SARIF/CSV/JUnit"]
    end

    CLI --> ORCH
    DASH --> ORCH
    PLUGIN -->|fixed argv CLI calls| CLI
    HOSTMODEL -.->|assign validated<br/>model per specialist| ORCH
    ORCH --> RECON --> MAP --> HYP
    ORCH --> REENTRY --> HYP
    HYP --> ENGINE
    ENGINE --> SCOPE --> POLICY --> EFFECT --> PERMIT
    PERMIT --> APPROVAL
    APPROVAL --> ENGINE
    KILL -.-> ENGINE
    KILL -.-> LIVE
    ENGINE --> MOCK
    ENGINE --> LIVE
    ENGINE --> BROWSER
    LIVE --> EVID
    MOCK --> EVID
    BROWSER --> EVID
    EVID --> VERIFY --> CRITIC --> FIND --> EXPORT
    EXPORT -->|researcher approves manually| Researcher["Researcher / program submission"]
    REENTRY -.-> DASH
    EVID --> DASH
    FIND --> DASH
    EXPORT --> DASH
```

### Authority and safety model

- **Scope and ROE override consent.** An approval can never make an
  out-of-scope or program-prohibited operation run.
- **Live activation is two-sided.** `LIVE_TRANSPORT_ENABLED = True` is not
  enough: `LiveTransport` requires the explicit non-configurable activation
  acknowledgement, an active Engagement with approved policy, a reviewed program
  policy, an explicit destination allowlist, scope validation, pinned DNS
  resolution and an injected sender. Missing or wrong activation refuses
  closed before any request.
- **Read-only operations** (`GET`/`HEAD`) require `READ_ONLY`, no body, scope and
  reviewed program policy, rate limits and a single-use permit.
- **State-changing operations** (`POST`/`PUT`/`PATCH`/`DELETE`) require
  `STATE_CHANGING`, a stated recovery plan, a reviewed policy method allowance,
  effect-tier matching and an explicit researcher approval bound to the exact
  operation fingerprint (including method, URL, purpose, headers, recovery plan
  and request-body SHA-256/size). The approval is consumed at the transport's
  effect boundary. Replay, body substitution, expiry and reuse are refused.
- **Destructive operations** receive an escalated effect classification and
  explicit researcher approval. A recovery plan is a planning requirement, not a
  guarantee that a remote target can be rolled back.
- **Uncertain outcomes** (`RECOVERY_REQUIRED`) poison the transport rather than
  silently retrying.
- **Redirects are not followed** automatically; a 3xx must be reviewed and
  authorized as a new hop.
- **Kill switch** stops new execution immediately and is re-checked at the
  effect boundary.
- **Credentials** are researcher-supplied, host-bound, owner-only (`0600`) files
  outside Git; raw cookie/header values are redacted and never stored in
  Evidence or exports.
- **Evidence** is encrypted at rest, hash-chained/digest-verified, access-audited
  and isolated per Engagement.

Approved architecture and decision sources remain authoritative:

- [docs/ZETSU_v1.0_ARCHITECTURE.md](docs/ZETSU_v1.0_ARCHITECTURE.md) — the single
  consolidated v1.0 architecture reference (implemented architecture, preserved
  v0.7/v0.8 specifications, ADRs/technology decisions, DDRs, live safety review
  and reference ledgers).
- [docs/architecture/live-capability-design-and-review.md](docs/architecture/live-capability-design-and-review.md) —
  reviewed live-capability design and controls.
- [docs/architecture/adr/](docs/architecture/adr/) and
  [docs/development/technology-decisions.md](docs/development/technology-decisions.md) —
  implementation decision records and technology decisions.
- [docs/architecture/decisions/phase0-ddr-review.md](docs/architecture/decisions/phase0-ddr-review.md) —
  researcher decision register.

---

## Installation

### Requirements

- **Python 3.12+** (declared in `pyproject.toml` and checked by the platform
  doctor).
- **`cryptography>=42`** (installed automatically by pip; required for encrypted
  Evidence and keys).
- Optional: a configured OpenCode **2.4.x** installation for the native plugin;
  a host Playwright/browser MCP server for browser research/probes; a local OAST
  receiver command (included in Zetsu) only when SSRF/XXE callback testing is
  explicitly configured.
- No npm dependencies are required by the OpenCode plugin; it is a self-contained
  ESM server plugin using Node built-ins.

### Clean installation

From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
zetsu --help
```

If the host Python lacks `ensurepip`/venv support, install the platform
`python3.12-venv` package, or install into a prefix/target directory
(`python -m pip install --prefix /path .`) and expose its `bin/` and
`lib/python3.12/.../site-packages` on `PATH`/`PYTHONPATH`. The editable install
provides the `zetsu` console entry point (`research_core.cli:main`);
`python -m pip install .` produces the same entry point for a non-editable
install.

Development/source-tree usage without installing the package:

```bash
PYTHONPATH=src python3 -m research_core.cli --help
# or the repository wrapper:
./scripts/zetsu --help
```

### Configuration initialization and runtime checks

Zetsu stores local state in `~/.local/share/zetsu` by default; override it with
`--data-dir <path>` or `ZETSU_DATA_DIR`. The directory must be owner-only (the
store refuses permissive existing paths). The first command creates the SQLite
state, encrypted Evidence directory and owner-only key material.

```bash
export ZETSU_DATA_DIR="$HOME/.local/share/zetsu"
mkdir -p "$ZETSU_DATA_DIR" && chmod 700 "$ZETSU_DATA_DIR"

zetsu health --data-dir "$ZETSU_DATA_DIR"
zetsu environment doctor --data-dir "$ZETSU_DATA_DIR"
zetsu live status --data-dir "$ZETSU_DATA_DIR"
zetsu control status --data-dir "$ZETSU_DATA_DIR"
```

`.env.example` contains placeholder-only examples; real credentials must never be
committed or placed in the repository.

### OpenCode integration installation

Add the plugin directory to the global OpenCode configuration
(`~/.config/opencode/opencode.jsonc`) — this is the configuration exercised by
the clean-profile qualification:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "/absolute/path/to/Zetsu/opencode-plugin",
      "options": {
        "zetsuBinary": "/absolute/path/to/Zetsu/scripts/zetsu",
        "dataDir": "~/.local/share/zetsu"
      }
    }
  ]
}
```

`zetsuBinary` and `dataDir` are optional when `zetsu` is on `PATH` and the
default data directory is used. For a published Git package, OpenCode supports
package specifiers such as
`github:RYD3R-0/Zetsu#main::path:opencode-plugin`; local directory configuration
above is the tested path in this release. Restart the OpenCode background
service after changing plugin entries and confirm discovery:

```bash
opencode plugin list
opencode service restart
opencode api get /api/info
opencode api get /api/plugin
opencode api get /api/command
```

The plugin's own installation and command reference is in
[opencode-plugin/README.md](opencode-plugin/README.md).

### Upgrade, backup and recovery

- **Upgrade:** pull the repository/update the installed package
  (`python -m pip install -e .`), then restart OpenCode (`opencode service
  restart`) and run the health/doctor commands above. State migrations are
  applied by the Store when the database is opened; back up the data directory
  first.
- **Local backup:** copy the owner-only data directory while no command is
  running (SQLite database, `evidence/` and `keys/`). For encrypted,
  portable Evidence backup/restore, use the Evidence backup service/tests
  (`EvidenceBackup`); backups are passphrase-encrypted and restoration verifies
  every SHA-256 before accepting a record.
- **Recovery:** interrupted operations are recovered without blind replay;
  `RECOVERY_REQUIRED` outcomes require researcher review; checkpoints and
  recovery epochs preserve continuity. The full qualification exercises crash/
  restart, recovery and encrypted backup/restore behavior (see
  [Testing and qualification](#testing-and-qualification)).

---

## OpenCode integration

### What the integration is

The integration has two complementary, supported parts:

1. **Native OpenCode 2.x server plugin** (`opencode-plugin/`) — a package with
   `package.json` + `src/index.js` exporting the server plugin API
   (`id: "zetsu"`, `setup(ctx)`). It registers OpenCode commands and the `zetsu`
   tool namespace through `ctx.command.transform` and `ctx.tool.transform`. The
   plugin does not contain an HTTP client, shell runner or scanner: every action
   invokes the installed Zetsu CLI with a fixed argv (no shell), and all
   engagement-scoped actions require the current OpenCode session to be bound to
   the requested engagement in Zetsu's durable binding table.
2. **Native Zetsu Primary Agent + typed workflow bridge** (`opencode_workflow.py`,
   `opencode_expanded.py`, `external_research.py`) — the default OpenCode agent
   `zetsu` autonomously coordinates program-page discovery/onboarding through
   the real browser MCP (`program_manage`), all engagement/policy/campaign/live/
   verification/approval/Evidence/report/Dashboard workflows, governed generic
   public-web research (`intelligence_manage public_research`, RA18 methodology,
   RA19 blind-spot, RA20 synthesis), RA17 specialist coordination, research
   governance/learning/Playbooks, runtime controls, and researcher-authenticated
   interventions through 27 native commands and 30 plugin tools.
   `report_manage draft` accepts optional `reference_research` for governed RWA03
   public report references, and `program_manage extract` returns stated scope,
   rate/safe-harbour, permitted methods, required headers and prohibitions with
   provenance. Plugin tools enforce session-to-engagement binding, use fixed
   argv with no shell, and return structured JSON; approvals, activation,
   APPROVER promotions and state-changing operations remain researcher-controlled.
3. **Dashboard session binding** (`src/research_core/opencode_bridge.py`) — the
   loopback dashboard reads only documented OpenCode HTTP API session metadata
   (`/api/info`, `/api/session`) to show which confirmed session is bound to an
   engagement. It never reads conversation content or infers a target from a
   prompt.

Compatibility: qualified against **OpenCode 2.4.4** (v2 server plugin API) and
Zetsu's Python 3.12 runtime. No hardcoded developer-machine paths are used; the
plugin discovers `zetsu` from plugin option `zetsuBinary`, `ZETSU_BIN`, `PATH`,
or a sibling `scripts/zetsu` in a source checkout, and reports an actionable
error if missing.

### Configuration

Plugin options:

| Option | Purpose | Default |
|---|---|---|
| `zetsuBinary` | Executable path to the Zetsu CLI | `ZETSU_BIN`, `zetsu` on `PATH`, or sibling `scripts/zetsu` |
| `dataDir` | Zetsu local state/Evidence directory | `ZETSU_DATA_DIR` or Zetsu default `~/.local/share/zetsu` |

Model/provider configuration is read from the normal OpenCode configuration
(`~/.config/opencode/opencode.jsonc`). Zetsu reports provider credential
**environment-variable names and presence** only and never reads or returns key
values. Agent model assignment validates that the model exists in the catalogue
and its credential is present; unsupported or unavailable models are refused
rather than silently selected. Inside Zetsu, external model-provider execution
remains disabled by policy (`external_model_execution: DISABLED_BY_POLICY`):
model assignments select configured reasoning metadata for a specialist and
never grant execution authority or enable external retrieval. The OpenCode host
can still invoke its own configured models through OpenCode normally; the
qualification demonstrates a real model tool call via the free
`opencode/big-pickle` provider when network access to the provider is available.

### Practical walkthrough

1. **Install and discover** the plugin as above (`opencode plugin list`,
   `/api/plugin` shows `zetsu` active; `/api/command` lists the `/zetsu-*`
   commands).
2. **Check runtime readiness** in an OpenCode session:

   ```text
   /zetsu-status
   ```

   This invokes `zetsu opencode status` and reports the Zetsu runtime health,
   live gate state, engagements and host service version. If the Zetsu binary
   or data directory is misconfigured, the command returns an actionable error
   instead of pretending readiness.
3. **Bind the session to an engagement**:

   ```text
   /zetsu-bind <engagement-id>
   ```

   Zetsu confirms the session id with the running OpenCode service before
   recording the binding. An unknown session/engagement is refused. A bound
   session cannot operate on a different engagement; unbound sessions are
   refused for engagement-scoped actions.
4. **Inspect research state**:

   ```text
   /zetsu-summary <engagement-id>
   /zetsu-approvals <engagement-id>
   ```

   These return persisted findings, reports, Evidence metadata, pending
   approvals and bindings for the bound engagement.
5. **Run one governed live request** (scope, reviewed policy and allowlist still
   apply; use `--local-lab` only for controlled loopback labs, never as a way to
   test public targets):

   ```text
   /zetsu-live-request {"engagement_id":"<id>","method":"GET","url":"https://authorized.example/","purpose":"verify authorized endpoint"}
   ```

   For `POST`/`PUT`/`PATCH`/`DELETE`, include `"rollback_plan"` and a purpose;
   the first call creates a pending approval and sends nothing.
6. **Handle approval requests** as the researcher:

   ```text
   /zetsu-approvals <engagement-id>
   /zetsu-decide-approval {"engagement_id":"<id>","approval_id":"<approval-id>","decision":"approve"}
   ```

   Re-run the exact live request with `"approval_id":"<approval-id>"`. The
   approval is consumed at the effect boundary; replay or a materially changed
   body is refused. Decisions can also be inspected/decided with the CLI
   (`zetsu approvals list/approve/reject`).
7. **Inspect and export a draft report**:

   ```text
   /zetsu-report-show {"engagement_id":"<id>","report_id":"<report-id>"}
   /zetsu-report-export {"engagement_id":"<id>","report_id":"<report-id>","format":"pdf","output":"/tmp/report.pdf"}
   ```

   Exports support `markdown`, `json`, `html`, `pdf`, `sarif`, `csv` and
   `junit`; all redact known secret patterns. Reports remain drafts until a
   researcher reviews and submits them manually.
8. **Models and specialists**:

   ```text
   /zetsu-models
   /zetsu-assign-model {"specialist_id":"CRITIC","model_id":"provider/model","rationale":"review model choice"}
   ```

   The `zetsu` tool namespace (`zetsu_status`, `zetsu_list_engagements`,
   `zetsu_bind_session`, `zetsu_current_binding`, `zetsu_engagement_summary`,
   `zetsu_list_approvals`, `zetsu_decide_approval`, `zetsu_live_request`,
   `zetsu_models`, `zetsu_assign_model`, `zetsu_clear_model`,
   `zetsu_report_show`, `zetsu_report_export`, `zetsu_evidence_view`) exposes
   the same governed handlers to OpenCode models.
9. **Diagnose common errors:**
   - *"Configured Zetsu binary is not an executable file"* — fix `zetsuBinary`
     or install the package so `zetsu` is on `PATH`.
   - *"this session is not bound"* / *"bound to engagement … not …"* — run
     `/zetsu-bind <engagement-id>` in the current session; do not reuse another
     session's binding.
   - *"model … needs … which is not present"* — export the provider's
     environment variable named in the message before starting OpenCode, then
     refresh the model catalogue; credential values are never displayed.
   - *Session ended or OpenCode restarted* — bind the new session; durable
     Zetsu state (campaigns, Evidence, approvals, reports) persists across
     OpenCode restarts.

### OpenCode qualification

The release was qualified in a clean temporary OpenCode profile without touching
the user's normal configuration: plugin discovery/initialization, 27 native
commands, real model tool invocation, session binding and isolation
(new vs resumed/restarted sessions), governed loopback GET and
approval-bound POST, replay/out-of-scope/kill-switch refusals, model assignment
validation, report export redaction, evidence viewing, clean restart with state
recovery and missing-dependency diagnostics; it also verifies CLI/plugin
authoritative health consistency, untruncated large model-catalogue pages,
cursor pagination, provider filtering, detail lookup and invalid-cursor
refusal. See
[docs/architecture/opencode-plugin-qualification.md](docs/architecture/opencode-plugin-qualification.md)
and `reports/opencode-plugin-qualification-results.json`.

---

## CLI usage

All commands accept `--data-dir <path>` (default `~/.local/share/zetsu`) and emit
JSON (or documented report content) for automation. The most useful verified
commands are:

```bash
# Local synthetic demo and health/diagnostics
zetsu full-demo --data-dir /tmp/zetsu-demo
zetsu health --data-dir /tmp/zetsu-demo
zetsu environment doctor --data-dir /tmp/zetsu-demo
zetsu live status --data-dir /tmp/zetsu-demo

# Engagement and reviewed program policy lifecycle
zetsu engagement create --name "ACME" --scope-origin https://app.example.com \
  --source-reference "authorized program policy"
zetsu engagement activate <engagement-id> --confirm "ACTIVATE <engagement-id>"
zetsu engagement show <engagement-id>
zetsu program-policy ingest <engagement-id> --name "ACME Program" \
  --source "policy file" --file program-policy.md
zetsu program-policy review <policy-id> --reviewer "researcher" \
  --role RESEARCHER --rationale "reviewed scope and rules"

# Offline context import (no network; credentials/values withheld)
zetsu context import <engagement-id> capture.har
zetsu context import <engagement-id> openapi.json --variables vars.json

# Policy-gated live recon/hunt and exact operation requests
zetsu live recon <engagement-id> --depth DEEP --wordlist-file paths.txt
zetsu live hunt <engagement-id> --depth DEEP --resume --draft-reports
zetsu live hunt <engagement-id> --resume --phases 1,4,7 \
  --oast-base-url http://127.0.0.1:8888 --oast-timeout 5
zetsu live request <engagement-id> --method POST \
  --url https://app.example.com/api/items \
  --purpose "create researcher test item" \
  --rollback-plan "delete the created item"
zetsu approvals list <engagement-id>
zetsu approvals approve <approval-id> --approver "researcher"
zetsu live request <engagement-id> --method POST \
  --url https://app.example.com/api/items \
  --purpose "create researcher test item" \
  --rollback-plan "delete the created item" --approval-id <approval-id>

# Evidence, reports, CVSS triage, coverage and controls
zetsu evidence view <engagement-id> <evidence-id> \
  --principal local-researcher --purpose "researcher review"
zetsu reports list <engagement-id>
zetsu reports show <report-id>
zetsu reports export <report-id> --format sarif --output report.sarif
zetsu triage set <finding-id> \
  --vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H --assessor "researcher"
zetsu coverage <engagement-id>
zetsu vulnerability-coverage --format markdown
zetsu control status
zetsu control enable-kill-switch --reason "operator stop"
zetsu control disable-kill-switch --reason "resume after review" \
  --confirm "DISABLE GLOBAL KILL SWITCH"

# OpenCode integration backend commands
zetsu opencode status
zetsu opencode bind <engagement-id> --session-id <opencode-session-id>
zetsu opencode summary <engagement-id>
zetsu opencode models
zetsu opencode assign-model CRITIC --model provider/model \
  --by "researcher" --rationale "review model choice"

# Loopback dashboard (signed-in link; loopback only)
zetsu web serve --engagement <engagement-id>
zetsu web demo --data-dir /tmp/zetsu-demo
```

`zetsu live request` on a loopback lab requires `--local-lab` and a review policy
that permits the method; for a real authorized program omit `--local-lab` and
use owner-only `--header-file` files plus explicit `--allow-host` narrowing as
needed. Browser, DOM/DOM-flow, OAST, session-lifecycle, XXE-body, parser-pair and
scenario workflows are explicit opt-in paths documented in
[docs/architecture/live-capability-design-and-review.md](docs/architecture/live-capability-design-and-review.md).

---

## Authorized engagement onboarding

A safe first engagement follows the same governed flow used by the qualification
runners:

1. **Confirm authorization and scope.** Have the program's written scope and
   Rules of Engagement available; never test outside them. Zetsu records scope,
   policy and researcher assertions; it cannot grant permission.
2. **Create the Engagement** — either from a program page URL (Zetsu reads the
   rendered public page through the host browser MCP, extracts only stated scope,
   and creates a DRAFT Engagement + DRAFT policy; e.g. `program_manage discover`
   through the OpenCode Primary Agent or `zetsu discover <url>`), or explicitly
   with one exact origin per create command (repeat onboarding/merge only within
   the reviewed scope model):

   ```bash
   zetsu engagement create --name "Authorized Program" \
     --scope-origin https://app.example.com \
     --source-reference "program scope URL or authorization reference"
   ```

3. **Ingest and review the program policy** (required before live work). The
   policy text supports in-scope hosts, permitted methods (`GET`, `HEAD`, `POST`,
   etc.), rate limits, destructive-request rules and required headers:

   ```bash
   zetsu program-policy ingest <engagement-id> --name "Authorized Program" \
     --source "program policy" --file program-policy.md
   zetsu program-policy review <policy-id> --reviewer "researcher" \
     --role RESEARCHER --rationale "reviewed against program rules"
   ```

   If the parser reports ambiguity (for example contradictory path exclusions),
   resolve it explicitly with `--resolve`; unresolved ambiguity is refused rather
   than silently guessed.
4. **Configure required headers and researcher-owned identities.** Put only
   your own authorized test-account headers in owner-only files outside the
   repository and bind them to named hosts:

   ```bash
   chmod 600 ~/.zetsu-sessions/account-a.headers
   zetsu live hunt <engagement-id> --resume \
     --session-file ~/.zetsu-sessions/account-a.headers --session-host app.example.com \
     --session-label account-a
   ```

   For two-identity boundary tests use `--session-file-b`, `--session-host-b`,
   `--session-label-b` and researcher-declared tenant labels
   (`--session-tenant`, `--session-tenant-b`) or a reviewed
   `--session-profile` JSON file. Tenant labels are researcher assertions never
   sent to the target. Header files are refused if group/other-readable or if
   they set framing headers.
5. **Configure budgets, pacing and execution limits.** Keep conservative
   `--max-per-feature` / `--max-hypotheses` bounds, use a reviewed program
   policy rate limit, and choose a bounded recon `--depth` (`QUICK`/`STANDARD`/
   `DEEP`). Use `--resume` only when intentionally resuming a non-active
   engagement; every run is bound to its Engagement.
6. **Activate the Engagement** only after scope and policy review:

   ```bash
   zetsu engagement activate <engagement-id> --confirm "ACTIVATE <engagement-id>"
   zetsu engagement show <engagement-id>
   ```

7. **Configure operation-approval requirements.** `GET`/`HEAD` read-only probes
   run under the reviewed policy. `POST`/`PUT`/`PATCH`/`DELETE` are
   state-changing: the program policy must permit the method, a recovery plan is
   required, and each exact operation needs a researcher approval consumed at
   send time. Destructive effects receive escalated review. Never auto-approve.
8. **Bind the OpenCode session and begin research** (when using the plugin):

   ```text
   /zetsu-status
   /zetsu-bind <engagement-id>
   /zetsu-summary <engagement-id>
   ```

   Start with read-only investigation/recon; review Evidence, critic/panel
   decisions and draft reports before any manual submission. Use the kill switch
   immediately if scope, target behavior or authorization changes.

---

## Security model

- **Execution Authority.** The Orchestrator plans and coordinates; the
  Execution Engine is the only component authorized to produce outbound network
  activity or external effects. Agents, plugins, dashboard actions and CLI
  conveniences do not get an alternative execution path.
- **Scope and ROE enforcement.** Scope rules, allowlists and reviewed program
  policy are validated at issuance and re-checked at the effect boundary.
  Policies and scope cannot be overridden by approval.
- **Approval tiers and binding.** Read-only operations are autonomous only under
  policy; state-changing operations require explicit researcher approval; higher
  impact/destructive effects require the escalation tier. Approval is bound to
  the exact operation fingerprint (including body digest) and consumed at send;
  it cannot be replayed or reused for a different operation/context.
- **Researcher control.** Findings and reports move through deterministic
  verification, critic review and the four-role panel; reports are drafts until
  researcher review. Researcher interventions, pause/resume/await/resume/
  complete lifecycle transitions, evidence access and model assignments are
  durable and attributed. A recovery plan is not represented as guaranteed
  reversibility.
- **Evidence integrity.** Evidence is encrypted at rest with owner-only keys,
  digest-verified on read, access-audited, lifecycle-managed, exportable only
  through redacted controls and recoverable through verified backup/restore.
- **Kill switch.** A global kill switch blocks new execution immediately and is
  re-read at the effect boundary; disabling requires an explicit confirmation
  phrase and reason.
- **Credential hygiene.** Secrets never enter fixtures, Git, Evidence, logs,
  model catalogue output or exports; session files must be owner-only and
  host-bound; report exports redact known secret patterns in every format.
- **Deliberate governance restrictions.** No unrestricted shell/LLM loops,
  external scanner orchestration, active browser DAST/form submission,
  automatic report submission, public OAST default, external MCP
  auto-execution, permissive scope defaults or competitor-code copying.
- **Fail-closed behavior.** Missing activation, unreachable host, invalid policy,
  out-of-scope destination, unavailable model credential, missing dependency and
  malformed input produce explicit refusals instead of silent success.

---

## Testing and qualification

All commands below are run from the repository root with Python 3.12 and
`PYTHONPATH=src` where noted. Controlled lab/loopback evidence is **not** a
measurement of external-target performance or real bounty results; no external
target is contacted by these qualification runs (the OpenCode qualification also
performs an explicit configured free-model provider call for tool invocation).

```bash
# Full regression suite (parallel unittest runner)
./scripts/test.sh
# Optional worker override: ZETSU_TEST_JOBS=4 ./scripts/test.sh

# Targeted OpenCode integration tests
PYTHONPATH=src python3 -m unittest tests.test_opencode_integration tests.test_opencode_bridge -v

# Release gate: full suite + architecture registry + live activation-token gate + soak
./scripts/release_check.sh --with-soak

# Full 53-class controlled qualification (42 live matrix + 11 specialized workflows) with soak
PYTHONPATH=src python3 scripts/run_full_class_qualification.py --soak-cycles 2

# Unfamiliar-app black-box operational qualification (two loopback apps)
PYTHONPATH=src python3 scripts/run_operational_qualification.py

# Competitor capability convergence qualification (9 qualifiers, controlled loopback)
PYTHONPATH=src python3 scripts/run_convergence_qualification.py

# Engine verification, architecture registry and class acceptance matrix validation
PYTHONPATH=src python3 scripts/verify_engines.py
PYTHONPATH=src python3 scripts/architecture_registry.py --check
PYTHONPATH=src python3 scripts/generate_class_acceptance_matrix.py --check

# Documentation link/navigation tests
PYTHONPATH=src python3 -m unittest tests.test_documentation tests.test_remaining_work_documentation -v

# Authorized LiveTransport loopback proof (valid activation, approvals, evidence, backup, exports)
PYTHONPATH=src python3 scripts/qualify_release_loopback.py

# Clean-profile OpenCode plugin qualification (requires opencode 2.4.x on PATH)
PYTHONPATH=src python3 scripts/qualify_opencode_plugin.py

# Optional controlled practical benchmark
PYTHONPATH=src python3 scripts/run_practical_benchmark.py
```

Reported controlled qualification outcomes in this release (details and exact
commands/timings in [docs/architecture/final-release-certification.md](docs/architecture/final-release-certification.md)):

- **Full-class qualification:** 53/53 canonical classes exercised in controlled
  loopback labs — 42 classes through the live matrix (55/55 seeds, 54/54
  controls, 0 confirmed controls) and 11 specialized governed workflows
  completed; combined 66/66 positive controls, 0 negative confirmations; 2,312
  Evidence records verified in the final run; 120/120 approvals consumed;
  2-cycle soak OK.
- **Unfamiliar-app black-box operational qualification:** 2 unfamiliar loopback
  applications, 11/11 seeded findings confirmed, 0 false positives / false
  negatives / control confirmations, 11/11 REPORTABLE with panel PASS and READY
  drafts, 518/518 Evidence verified, 1 real campaign research re-entry event.
- **Competitor capability convergence qualification:** 9/9 qualifiers PASS in
  controlled loopback.
- **Engine verification:** 18/18 checks PASS.
- **Architecture registry:** 355 entries — 20 complete, 334 partial, 1 missing;
  registry validation passes. Partial entries describe broad architecture
  requirements, local/mock-scope capabilities, gated live/external portions and
  intentionally restricted behaviors; counts are machine-checked.
- **Canonical class coverage:** 53 canonical classes all
  `ACCEPTED_WITH_RESTRICTIONS` in the class acceptance matrix; **0** classes are
  claimed `FULLY_OPERATIONAL` without restrictions.
- **OpenCode plugin qualification:** clean-profile discovery, initialization,
  native commands, real model tool call, governed loopback GET and
  approval-bound POST, replay/out-of-scope/kill-switch refusals, session
  isolation/recovery, model validation, report/evidence inspection, restart
  recovery and missing-dependency diagnostics pass (see the plugin qualification
  report for exact counts).
- **LiveTransport loopback proof:** **24/24 PASS** — valid authorization passes
  through the real composed stack; invalid/missing activation fails closed;
  state-changing approval/body/replay, scope, kill switch, Evidence
  backup/restore and report redaction all pass.
- **Final release gate:** `./scripts/release_check.sh --with-soak` on the final
  release tree — **2,752 tests OK (skipped=1)** in 906.118s, architecture
  registry OK, live activation-token gate OK, 2-cycle soak OK, `release check:
  OK` (EXIT 0).

The curated loopback labs (`lab/`) and qualification runners are preserved and
must remain reproducible; they are not claims about external-target efficacy.

---

## Limitations

- **Coverage is accepted-with-restrictions, not unrestricted.** All 53 canonical
  classes have governed controlled paths or explicit dispositions, but none is
  claimed fully unrestricted. 42 classes are in the reviewed live sweep (30
  read-only + 12 approval-bound state-changing); the 11 specialized workflows
  (AUTH-05 session lifecycle, INJ-03 DOM probe, INJ-10 client-flow probe, SRF-02
  XXE body, BRW-05 parser pair, BL-01..BL-06 scenarios) are loopback-only /
  opt-in with exact approvals where applicable. The unfamiliar-app black-box run
  confirmed 10 subclasses on two controlled apps; broader external discovery and
  all-class black-box efficacy are not claimed.
- **No external-target proof in this release.** All qualification and lab
  evidence is controlled loopback. External program behavior, latency, WAF/
  anti-automation defenses and real bounty yield require an explicitly
  authorized engagement and are not benchmarked here.
- **Browser workflows are host-dependent.** Passive browser research and
  governed loopback DOM/client-flow probes require a host-configured Playwright/
  browser MCP server; there is no active browser DAST, form submission,
  source-to-sink model or stored-XSS live execution.
- **OAST requires explicit configuration.** The controlled callback receiver
  binds loopback by default; live SSRF (`SRF-01`) and XXE-body (`SRF-02`) fail
  closed without an explicit receiver/base URL. Callback receipt proves a
  request was received and correlated, not the server-side cause beyond that.
- **Protocol breadth is bounded.** GraphQL introspection is an approval-bound
  POST preparation/execution workflow; gRPC is offline `.proto`/descriptor
  analysis only (no active reflection/unary probe); WebSocket modeling is
  passive/transcript-based and real-time browser frame capture depends on host
  MCP support. Non-canonical candidates (JWT validation weakness, TLS posture,
  subdomain takeover, supply chain/SBOM, CRLF/email header, rate-limit/brute
  force, HTTP parameter pollution, full prototype-pollution verification, etc.)
  require DDR-02 taxonomy/verifier/transport governance before canonical claims.
- **External integrations are disabled or configuration-gated.** External
  model-provider execution inside Zetsu is disabled by policy (the
  provider/model catalogue and assignment layer is configuration/validation
  only); external OSINT/cloud inventory, external MCP execution, engagement-
  specific external research and automated report submission remain disabled by
  design or require explicit reviewed adapters/credentials. The reviewed generic
  public-web research provider (`external_research.py`) is enabled for the
  OpenCode Primary Agent/RA18/RA19 with DDR-03 query sanitisation, public-HTTPS
  only destination validation, bounded retrieval and advisory-only provenance
  (never Evidence, authorization or auto-promoted methodology). The OpenCode host
  can invoke its own configured models normally, and model tool-call
  qualification requires a working provider/credential in that host.
- **State-changing operations require approval and are not automatically
  reversible.** POST/PUT/PATCH/DELETE (and destructive classifications) need
  exact operation-bound researcher approval and a recovery plan; recovery is a
  plan, not a guarantee. Uncertain outcomes become `RECOVERY_REQUIRED` and must
  be reconciled by a human.
- **Optional dependencies.** Browser probes require Playwright MCP; OAST
  workflows require the local receiver; report PDF/SARIF/CSV/JUnit exports are
  dependency-free; encrypted Evidence requires `cryptography>=42`. OpenCode
  plugin requires OpenCode 2.4.x; Zetsu itself works standalone via CLI and
  loopback dashboard.
- **Single-node local design.** State is local SQLite + encrypted local
  Evidence; there is no distributed multi-worker queue, multi-user tenancy or
  cloud control plane in this release. The registry's 334 partial entries include
  broad architecture/long-horizon requirements beyond this release's accepted
  scope.

---

## Project structure

```text
src/research_core/       Zetsu Python package: CLI, Orchestrator, recon/API/protocol
                         intelligence, hypothesis/planning, Execution Engine, policy/scope/
                         permits/approvals/effect authority, live stack, encrypted
                         Evidence, verifiers, critic/review panel, reporting, dashboard,
                         OpenCode backend integration and model catalogue
opencode-plugin/         Native OpenCode 2.x server plugin package (package.json, src/index.js,
                         src/runtime.js, README)
tests/                   Unit, integration, governance, live-loopback, browser-MCP,
                         fuzz/soak, precision matrix, reporting, documentation and
                         OpenCode integration tests
lab/                     Deterministic controlled loopback labs and qualification applications
scripts/                 zetsu wrapper, test/release runners, qualification runners
                         (operational, full-class, convergence, OpenCode plugin, release
                         loopback), soak, engine verification, registry/coverage tools
docs/                    Current documentation index, consolidated v1.0 architecture,
                         ADRs/DDRs, source-of-truth specifications, qualification and
                         release certification reports
docs/architecture/       Normative architecture, decisions, gap/registry references and
                         current qualification/release reports
docs/development/        Approved technology decisions (ADR-001..ADR-009)
reports/                 Reproducible qualification JSON/results and coverage matrices
archive/development-history/
                         Indexed historical prompts, plans, phase reports, superseded
                         documents and development notes (non-normative)
```

Current documentation index: [docs/README.md](docs/README.md). Historical material:
[archive/development-history/README.md](archive/development-history/README.md).

---

## Contribution and maintenance

- **Development setup:** use Python 3.12+, create a virtual environment and
  install editable (`python -m pip install -e .`); run `./scripts/test.sh` and
  the targeted tests for the area changed.
- **Test commands:** see [Testing and qualification](#testing-and-qualification).
  Never weaken, delete or skip a failing test to obtain a green result; fix the
  defect or record the honest limitation. Qualification runners must remain
  controlled-loopback and must not contact external targets.
- **Architecture decisions:** read `AGENTS.md` and
  [docs/ZETSU_v1.0_ARCHITECTURE.md](docs/ZETSU_v1.0_ARCHITECTURE.md) before
  changing authority-sensitive behavior. Preserve the Orchestrator control plane,
  Execution Engine sole execution authority, scope/ROE and program-policy
  enforcement, permits/approvals/effect tiers, Evidence controls, researcher
  control, kill switch and fail-closed behavior. Decision changes belong in an
  ADR/DDR with explicit rationale and enforcement tests; taxonomy changes require
  the DDR-02 approval process.
- **Code quality:** keep policy decisions deterministic and enforced in
  application code; keep public APIs typed and JSON outputs credential-safe; add
  regression tests for defects; avoid dead code, broad incidental refactors and
  new external-effect capabilities without explicit design and safety review.
- **Security issue reporting:** do not post credentials, target evidence or
  exploitable details in public issues. Report security issues privately to the
  repository owner with a minimal reproduction and affected commit; rotate any
  exposed credential immediately.
- **Release and upgrade conventions:** run the release gate and qualification
  runners after changes; update generated registry/coverage/qualification
  artifacts with their scripts; commit documentation and evidence with the
  implementation; use normal non-force pushes to `origin/main`; keep archive
  material in `archive/development-history/` and normative material active.
- **License:** no license has been granted; the repository is proprietary and
  all rights are reserved. Do not copy, redistribute or publish without the
  repository owner's permission.

---

## License

**No license has been granted.** No `LICENSE` file is present in this
repository. The source code and documentation are proprietary and all rights are
reserved; they may not be copied, modified, or redistributed except as authorized
by the repository owner. See the repository owner before publishing or
distributing this project.
