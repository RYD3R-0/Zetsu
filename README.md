# Zetsu

Zetsu is a local-first, evidence-driven web bug-bounty research system. It plans
investigations, generates and tests falsifiable hypotheses, verifies findings
through independent gates, and keeps a durable, tamper-evident research record — so
that a researcher can go deep on one program rather than wide across many.

Everything Zetsu records is local. Evidence is encrypted at rest, the database is
SQLite, and the system makes no external request unless a researcher deliberately
activates the live transport.

## What it does

```
Discovery → Understanding → Hypothesis → Investigation → Verification → Learning
     ↑                                                          │
     └──────────────────── recon re-entry ─────────────────────┘
```

The loop is non-linear by design. A new asset can reopen an investigation, a
disconfirmed hypothesis feeds back into planning, and learning is governed rather
than automatic.

- **Reconnaissance** — scope-aware asset and feature discovery, an Application Map,
  and persistent asset intelligence with deduplication.
- **Hybrid hunting** — feature-driven, evidence-driven, and vulnerability-class
  driven investigation, with a Security-Driven Feature Review that reconstructs its
  conclusions from Evidence rather than copying the investigating agent's.
- **Hypotheses** — structured, falsifiable claims with scope, preconditions,
  lineage, split/merge/reopen/supersede, and independence between the operational
  lifecycle and the security conclusion. `CONFIRMED` requires adequate, in-scope,
  fresh, integrity-checked Evidence and an independent verification; otherwise the
  conclusion stays `UNRESOLVED`.
- **Evidence** — content-addressed, AES-256-GCM encrypted, owner-only keys, with
  provenance, freshness, and versioned binding to a verification.
- **Verification and review** — a verification engine plus a four-role review panel
  (`REPRODUCE`, `NOVELTY`, `CRITERION`, `IMPACT`). Reporting cannot bypass it.
- **Playbooks** — approved-source registry, local snapshots, hash integrity,
  researcher/Approver-controlled lifecycle, and translation into ordered test plans.
  Guidance never grants execution authority.
- **Learning** — four-layer memory with governed promotion; unsupported conclusions
  cannot enter trusted knowledge.
- **Reporting** — draft authoring with Report Outcome Intelligence, plus a
  researcher-controlled action list capped by an explicit budget.
- **Dashboard** — 13 pages over the real backend, including an Agent Control Centre.

## Architecture

| Layer | Responsibility |
|---|---|
| Orchestrator | Control plane: decides what to do next, dispatches tasks |
| Execution Engine | Sole execution authority; policy, capability, permits |
| Policy / Gateway | Scope, ROE, method, headers, rate — at the request boundary |
| Adapters | Replaceable transports; mock by default, live ones gated |
| Agents | Propose and analyse; they never hold execution authority |
| Evidence | Content-addressed, encrypted, provenance-preserving |
| Storage | SQLite: engagements, tasks, operations, events, Evidence index |

Three invariants are enforced in code rather than by convention:

- **Evidence before claims** — no conclusion without Evidence a verifier can read.
- **Authorization before execution** — no path reaches a target except through the
  Execution Engine and its policy gateway.
- **Operational state is separate from the security conclusion** — a task being
  `COMPLETED` says nothing about whether a vulnerability exists.

The architecture record is cumulative and is the source of truth:
`docs/architecture/v0.7_architecture.md` and
`docs/architecture/v0.8_architecture_addendum.md`, with decisions in
`docs/architecture/adr/` and `docs/architecture/decisions/`.

## Requirements and install

- Python 3.12+
- Git

The only dependency beyond the standard library is `cryptography`, declared in
`pyproject.toml`.

```bash
git clone <repository> && cd Zetsu
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
```

## Verify

```bash
./scripts/test.sh                     # full suite
PYTHONPATH=src python3 scripts/architecture_registry.py --check   # registry integrity
```

The registry check is not cosmetic: the requirement registry is a generated
artifact, and editing it by hand instead of its generator is detected.

## Run the complete pipeline

```bash
PYTHONPATH=src python -m research_core full-demo --data-dir /tmp/zetsu-demo
```

This creates a synthetic engagement against deterministic local fixtures and runs
the whole loop — recon, investigations, hypotheses, execution through the policy
gateway, Evidence, verification, review, draft reports, learning — ending in
`AWAITING_RESEARCHER`. It makes no external connection.

> The data directory holds SQLite state and encrypted Evidence. Do not point it at a
> Git-tracked path.

## Start the dashboard

```bash
./scripts/zetsu web serve --data-dir /tmp/zetsu-local   # then open the printed URL
```

Loopback-only. You log in with a durable researcher session and an identity token;
there is no password and no remote access. Thirteen pages cover overview,
engagements, investigations, features, hypotheses, findings, evidence, reports,
coverage, governance, agents, operations, and audit.

### Agent Control Centre

`/agents` shows the twelve roster specialists with state derived from the task
table — never stored on the agent, so it cannot disagree with the work. It offers a
3D constellation computed server-side, a plain table carrying the same facts, a
per-agent activity timeline, and controls that invoke real transitions:

| Control | From | To |
|---|---|---|
| pause | `RUNNING` | `BLOCKED` |
| resume | a task a researcher paused | `READY` |
| retry | `FAILED` | `READY` |
| cancel | any non-final state | `CANCELLED` |

`COMPLETED` and `CANCELLED` accept nothing. `BLOCKED` is shared with the
orchestrator, so `resume` additionally requires a recorded human pause; a task the
system blocked for a real reason cannot be released from the dashboard.

The console sends `Content-Security-Policy: default-src 'none'` with no
`script-src`, so **no client script runs**. The page is rendered and its geometry
computed in Python; rotation and auto-refresh are a page reload and a meta refresh
because the policy forbids the alternative. This is deliberate and is why the
dashboard cannot be used to smuggle behaviour past the backend.

## Models and providers

Model selection has **one authority**, consulted by the task manager and both model
gateways, so a per-agent assignment set in the dashboard reaches execution:

```
AGENT_OVERRIDE      a researcher assigned this model to this specialist
OPENCODE_DEFAULT    the host's configured default model
CATALOGUE_FIRST     the first model whose credential is present
UNRESOLVED          nothing usable, reported as such
```

Host discovery is generic: `ModelCatalogue` reads a provider configuration through
an injected loader, so the *shape* is supported rather than any one machine. An
OpenCode `opencode.jsonc` is parsed as one such source (JSONC-aware, with a
string-aware scanner so the `//` in a URL is not mistaken for a comment). OpenCode's
configured model is the default; researcher-registered providers layer on top.

**Credentials are environment-variable names, never values.** Zetsu reports whether
a variable is present and never reads it. A value pasted into the credential field
is refused, and free-text rationale is redacted at both the write and the render
boundary. The consequence is stated plainly: Zetsu can tell you a model is unusable
and name the missing variable, but it cannot use the model on your behalf.

## Safety model

| Tier | Behaviour |
|---|---|
| `READ_ONLY` | autonomous within verified scope and ROE |
| `STATE_CHANGING` | approval determined by operation-specific risk, not blanket approval |
| `DESTRUCTIVE` | explicit, operation-bound researcher approval |

The researcher is the sole human approver. Approval binds to the operation's details
and authorization fingerprint, so a generic approval cannot authorize a different
operation. No approval overrides scope, ROE, hard prohibitions, or policy
enforcement. A rollback plan is a documented recovery procedure, not proof of
reversibility.

Program policy is ingested from real program text, reviewed by a researcher, and
enforced at the outbound request boundary — scope and exclusions, permitted methods,
required headers, and store-backed sliding-window rate limits that survive a
restart.

## The live boundary

The live path composes, reconnoitres, and drives the real orchestrator, but is
**dormant by design**:

```python
LIVE_TRANSPORT_ENABLED = False
```

```bash
./scripts/zetsu live status                  # is the gate open, and why not
./scripts/zetsu live recon <engagement-id> \
    --allow-host app.example.com             # read-only discovery, GET/HEAD only
./scripts/zetsu live browser --server playwright   # what the host offers, as a proposal
```

`live recon` refuses without an explicit allowlist, and every request passes the
policy gateway, the permit issuer, the scope validator and the transport's own
refusals. Local integration uses `--local-lab`, which admits loopback and RFC 1918
while still refusing cloud metadata, link-local, multicast and reserved ranges.

`LiveTransport` refuses to construct while that is `False`, even when handed a valid
activation token, resolver, allowlist, and sender. `SocketSender` dials only
validated pinned addresses and performs no name resolution; it refuses redirects and
verifies TLS with no downgrade path. The path is read-only: `GET` and `HEAD` only,
so a state-changing method cannot reach a target at all.

Activation requires the researcher to approve
`docs/architecture/live-capability-design-and-review.md`, supply an explicit
destination allowlist, and change the two activation constants deliberately. This is
the one setting nobody else should flip.

## Verified capability, stated precisely

The requirement registry records two separate dimensions, because they answer
different questions:

- **Implementation completeness** — `COMPLETE` 20, `PARTIAL` 332, `MISSING` 1.
- **Operational availability** — `ACTIVE` 327, `INACTIVE_BY_APPROVED_DESIGN` 3,
  `DEFERRED_BY_APPROVED_DESIGN` 5, `NOT_OPERATIONAL` 18.

A capability can be complete and deliberately inactive. It cannot be called inactive
unless the code exists and is verified — so the adapters that have only a registered
disabled stub behind them, and the vulnerability classes that are taxonomy-only with
no verification engine, are recorded as `NOT_OPERATIONAL`, not as "switched off".

### What is operational

Everything in the mock-only scope: recon over deterministic fixtures, the full
investigation loop, hypotheses, execution through policy and capability checks,
Evidence, verification, the review panel, findings, draft reporting, learning,
playbooks, scheduling, checkpoints and recovery, the dashboard, and the CLI.

### What is not, and why

- **Live execution in the shipped configuration** — one closed gate, no target
  authorized. The transport, resolver, sender, permit issuer and adapter are
  implemented, composed and tested against a local server.
- **Authenticated reconnaissance** — discovery is anonymous. Surfaces behind a login
  are not found, and no live account or session handling exists yet.
- **Subdomain enumeration and crawling** — live recon seeds from the engagement's own
  scope origins and probes a fixed path list. There is no wordlist crawl and no
  wildcard enumeration.
- **Most vulnerability-class verifiers** — fourteen subclasses have a real verifier
  that decides from recorded evidence: reflected, stored, DOM, SQL, NoSQL, SSTI and
  HTML injection; CORS, open redirect, host-header injection and security headers;
  SSRF, XXE and path traversal.

  Thirty-four remain mock-backed: the authentication, authorization, business-logic
  and cache/smuggling families, plus LDAP/XPath and command injection, backup and
  debug exposure, deserialization, parser handling and referer validation. A mock
  exercises the control plane and does not decide the class.
- **Browser** — a real adapter drives a browser through a discovered MCP server and
  produces rendered snapshots as Evidence; live recon records client-rendered
  surfaces as features when a browser is configured. It is read-only, refuses
  `browser_run_code_unsafe`, and is inactive while the live gate is closed. A page
  executes its own JavaScript and can reach the network itself, so pointing a browser
  at a destination is a stronger act than fetching it; the discovery report says so.
- **IMAP, external research, report submission, external Evidence storage** —
  contracts and typed refusals, no implementation.
- **External model providers** — the catalogue and assignment layer are real;
  invocation is not wired to an external provider.

## Documentation

| Path | Contents |
|---|---|
| `docs/architecture/v0.7_architecture.md` | cumulative architecture, sections 1–36 |
| `docs/architecture/v0.8_architecture_addendum.md` | addendum, sections 37–54 |
| `docs/architecture/adr/` | implementation decisions |
| `docs/architecture/decisions/` | researcher decisions (DDRs) |
| `docs/architecture/architecture-requirement-registry.json` | generated requirement registry |
| `docs/architecture/agent-control-centre.md` | the agents page and model layer |
| `docs/architecture/browser-capability.md` | the MCP browser adapter and DOM XSS |
| `docs/security/` | execution security boundaries |
| `docs/testing/` | defect registry and test reports |
| `docs/reports/final_sweep_2026-12-08.md` | architecture and registry sweep |
| `docs/reports/overnight_build_2026-12-09.md` | live path, verifiers, and their evidence |

## Project layout

```text
src/research_core/   domain, persistence, recon, hunting, hypotheses, execution,
                     verification, critic, orchestration, learning, reporting,
                     dashboard, CLI
tests/               deterministic unit, integration, adversarial and multi-process tests
docs/                architecture, security, testing and decision records
scripts/             reproducible developer commands
```

## Development

- Read `docs/architecture/` before changing architecture-sensitive behaviour.
- Run `./scripts/test.sh` after changes and report actual results.
- Preserve the separation between scope, eligibility, policy, execution, evidence,
  and investigation state.
- Keep credentials, cookies, tokens, and engagement evidence out of Git and out of
  fixtures.
- A new external-effect capability needs its own safety review and enforcement
  tests; it is never an incidental change.
