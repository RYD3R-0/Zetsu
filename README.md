# Zetsu

**An evidence-driven web research system for authorized bug bounty work.**

Zetsu runs a research engagement the way a careful investigator would: it maps the
surface it is allowed to touch, forms specific hypotheses about how that surface could
fail, tests them, and refuses to call anything a finding until recorded evidence
supports it.

The system is built around one rule:

> **No conclusion without Evidence a verifier can read.**

A hypothesis is not a finding. A finding is a claim that passed deterministic
verification against a recorded exchange or a rendered page, and that survived an
independent review panel. Anything weaker is reported as unresolved, and that is a
first-class outcome rather than a failure.

---

## What it is for

Bug bounty programs pay for verified vulnerabilities. The expensive mistakes are not
missed bugs — they are *reported* ones that turn out to be false, misread, or
out of scope. Zetsu is built to make that failure mode rare:

- **Scope is enforced at the request boundary**, not in a prompt or a checklist. Every
  external operation passes a scope validator, a policy engine, a single-use permit
  issuer, and a transport that refuses anything not explicitly allowed.
- **A class-specific verifier decides every claim.** It can withhold a positive finding;
  it can never grant one that the generic evidence path refused.
- **Independent review is mandatory** before a report can be drafted, and the gates
  cannot be skipped by calling the reporting service directly.

---

## What it does

```
Discovery → Understanding → Hypothesis → Investigation → Verification → Learning
     ↑                                                                        │
     └────────────────────── recon re-entry ──────────────────────────────────┘
```

The lifecycle is non-linear. An investigation that uncovers a new host can ask for
another reconnaissance pass without anything restarting, and a rejected hypothesis
becomes input to the next round rather than a dead end.

**Reconnaissance** — discovers assets, applications, features, endpoints and API surfaces
from real responses, seeded from the engagement's own scope rules. DEEP depth follows the
application's own links, which is the one mechanism that finds a surface nobody
enumerated in advance. Client-rendered surfaces are discovered through a real browser
adapter when one is configured.

**Understanding** — reads features as behaviour rather than as URLs: what a feature
does, what it touches, what it assumes about authorization.

**Hypothesis** — generates specific, testable claims, each tied to a feature, a technique
and a plan for what evidence would confirm or refute it.

**Verification** — decided per vulnerability class by a verifier with a defined evidence
contract. 48 of 53 subclasses have one today; each refuses the tempting wrong answer
(see [Coverage](#coverage)).

**Review** — a critic raises objections from the evidence, and a review panel gates
reports on them.

**Learning** — outcomes feed back into the next round of discovery.

---

## Interfaces

### CLI

```bash
pip install -e .                      # or run from the repo with PYTHONPATH=src

zetsu discover <program-url> --activate   # read a program page and onboard from it
zetsu engagement create --name "ACME" --scope-file scope.txt
zetsu engagement activate <engagement-id>
zetsu program-policy ingest --engagement <id> --file program.md
zetsu live recon <engagement-id> --depth DEEP   # read-only, policy-gated
zetsu live hunt <engagement-id> --resume --phases 1,4,8  # read-only live engine over the assessment phases
zetsu live recon <engagement-id> --depth DEEP \
    --session-file ~/.secrets/linktree.headers \
    --session-host linktr.ee --session-host www.linktr.ee \
    --session-label linktree-account-a --browser  # authenticated SPA recon
zetsu web serve                       # Dashboard, signed in, one link
zetsu web demo                        # the same, against synthetic data
zetsu runtime drain <engagement-id>   # perform Dashboard commands queued by the UI
zetsu health
```

**Authenticated reconnaissance** uses a session the researcher supplies, not a login
Zetsu performs: a state-changing `POST /login` is still fail-closed in this architecture.
The session file is one `Name: value` header per line (a `Cookie` or bearer token), must be
owner-only (`chmod 600`), is read once per run, and is never written to Evidence or printed.
`--session-host` is mandatory and exact: the header is attached only to those hosts, so an
in-scope redirect cannot hand the cookie to a different host. The label is recorded as
session metadata; the credential is not.

At Standard and Deep, Zetsu follows a published `<sitemapindex>` to its child sitemaps (bounded),
and reads the application's own script bundles for declared API paths. The bundle body is never stored (bundles can embed keys); the extracted paths
are recorded as leads, and only an observed response becomes a feature. Routes that the
SPA builds at runtime are not visible to static analysis. `--browser` installs the
session cookies in a headless browser context (via a fixed script in the adapter, never
caller code), navigates the page, and records the rendered text plus the network request
list as Evidence. The page's own JavaScript runs; that is an explicit external-tool opt-in.

### OpenCode

OpenCode is one supported host, not a dependency. When Zetsu runs under it, the Dashboard
binds to the launching session through OpenCode's documented HTTP API and shows which
session and engagement are live — including the subagents that session started. It
never reads prompts, messages or credentials, and it will not adopt a session because it
looks like Zetsu's: the id must come from the host's own declaration of *this* process.

`zetsu web serve` writes the signed link to `console-link.txt` (mode `0600`) in the data
directory, so a host that started the console can present it without either side
inventing a protocol.

### Dashboard

A loopback-only research console. `zetsu web serve` mints a signed link and prints it;
there is nothing to log in to, because whoever can read that terminal can already drive
Zetsu. The link is an unguessable capability — five redemptions, fifteen minutes,
exchanged for a `SameSite=Strict` cookie — so another local process that scanned the port
cannot take over the console and press *authorize*.

| Page | What it shows |
|---|---|
| **Overview** | What needs a researcher's attention, risk distribution, research funnel, methodology progress, engagement controls |
| **Phases** | The 22-phase assessment overlay mapped to Zetsu's taxonomy, live vs mock classes, and per-Engagement progress. It is additive: Zetsu's original WSTG-sourced playbook methodology and methodology research service are unchanged and remain authoritative. |
| **Case board** | The 3D investigation scene, and the traced thread of any selected record |
| **Agents** | Specialists with their real task states, and a control centre for them |
| **Coverage** | Which vulnerability classes have a real verifier, and which do not |
| **Findings / Reports / Evidence** | The verified output, risk band and filters, the rendered report with a print-to-PDF path, and the record behind it |
| **Settings** | Effective runtime boundary, provider readiness, kill switch, scheduler, notifications and adapter state (read-only) |
| **Governance / Operations / Audit** | Approvals, recovery, and the event log |

The Dashboard is not a monitor. Researcher actions become durable commands that a running
Zetsu claims and performs; the page reports *queued* until the runtime reports the
outcome, because a dashboard that shows "paused" because a button was clicked is lying
about the system.

---

## The case board

The 3D scene is drawn from `/api/graph`, which is a projection of persisted records:
every node is a row, and every edge is a foreign key or a recorded relationship. Nothing
is inferred, and a reference whose target has no record is dropped and counted rather
than drawn.

**Depth is the lifecycle.** Discovery sits furthest from the viewer, evidence and findings
nearest, so orbiting walks the investigation forward in time. Layout is a deterministic
function of each record, never a force simulation — a node moves because a record was
added, not because the layout settled differently on this load.

Pan, zoom, orbit (pointer or keyboard), filter by stage, search by name, select any record
to see its real details and trace its immediate investigation. The layered 2D board and a
relationship table remain, and are the accessible equivalent: the canvas is `aria-hidden`
because a picture of a graph is not the graph.

---

## Architecture

```
                    ┌──────────────────┐
                    │   Orchestrator   │  control plane: what to do next
                    └────────┬─────────┘
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                    │
┌───────▼──────┐   ┌─────────▼────────┐   ┌───────▼────────┐
│    Recon     │   │   Hypothesis     │   │    Learning    │
└───────┬──────┘   └─────────┬────────┘   └───────┬────────┘
        │                    │                    │
        └────────────────────┼────────────────────┘
                             │
                    ┌────────▼─────────┐
                    │ Verification     │  class-specific, evidence-only
                    └────────┬─────────┘
                             │
                    ┌────────▼─────────┐
                    │ Review panel     │  critic + gates, mandatory
                    └────────┬─────────┘
                             │
                    ┌────────▼─────────┐
                    │    Reporting     │
                    └──────────────────┘

  every external effect ↓
  ┌──────────────────────────────────────────────────────────┐
  │ Scope → ROE → Policy → Permit (single use) → Transport   │
  └──────────────────────────────────────────────────────────┘
```

**The Orchestrator is the control plane; the Execution Engine is the execution
authority.** Nothing performs an external effect by calling a transport directly. The
broker that signs permits runs in a separate process, holds the private key, and
re-derives policy and scope itself — a worker receives a signed permit, never the key.

**State dimensions are separate and stay separate:** scope, eligibility, policy,
execution, evidence, and investigation state. A subsystem is not "complete" because it
has a table, a service class and a route; it has to participate in the actual lifecycle.

### Key modules

| Module | Responsibility |
|---|---|
| `research_core/orchestrator.py` | Control plane: sequences recon, hunting, hypothesis, execution |
| `research_core/execution.py` | Execution authority: policy, permits, refusals |
| `research_core/broker_process.py` | Separate process that signs permits and re-checks scope |
| `research_core/verification.py` | Claim verification and the class-verifier dispatch |
| `research_core/class_verifiers.py` | Sixteen class-specific verifiers, one registry |
| `research_core/review_panel.py` | Mandatory gates between a finding and a report |
| `research_core/live_recon.py` | Scope-aware discovery, crawling, client-rendered capture |
| `research_core/investigation_graph.py` | The research graph projection the board draws |
| `research_core/web_ui.py` | Loopback console: routes, CSP, launch links, command intake |
| `research_core/runtime_commands.py` | The Dashboard's command channel, runtime side |

---

## Coverage

Honest status, generated from the registry rather than asserted in prose.

### Vulnerability classes

| | Count | Meaning |
|---|---|---|
| **Verifier-backed** | **48** | A verdict is derived from recorded evidence by a class-specific verifier |
| Mock-backed | **0** | Nothing is decided by a fixture |
| Observation-only | 2 | No executable control decision exists (sensitive-data disclosure) |
| Not representable | 3 | Needs a capability the runtime does not have |

All 48 are listed on the **Coverage** page in the Dashboard, with the evidence contract
each one applies.

**What "verifier-backed" claims, and what it does not.** It means the verdict is decided
by class-specific logic reading recorded evidence, and that it refuses the tempting wrong
answer for its class: a `200` is not an authentication bypass, a reflected header is not
cache poisoning, an echoed price is not price manipulation. Fifteen of the 48
verifier-backed classes have also been exercised through the read-only live path on the
loopback lab (fourteen of which also run against an authorized target; BRW-07 is
loopback-only). One authorized target was assessed in authenticated and unauthenticated
passes, producing only informational `MIS-04` observations; that is not the same as
confirming a higher-impact finding on a production target, which still requires an
engagement whose surface exposes the class's evidence.

Three classes are declared not representable, with the reason recorded rather than the
class quietly dropped:

| Class | Why |
|---|---|
| `BRW-03` clickjacking | Needs a framing browser observing a victim origin |
| `BRW-05` request smuggling | Needs a front-end/back-end parser pair to disagree |
| `INJ-10` client-side data flow | Needs a source-to-sink model over a rendered page |

### Requirements registry

`docs/architecture/architecture-requirement-registry.json`, 353 entries:

| Dimension | Counts |
|---|---|
| Implementation completeness | `COMPLETE` 20, `PARTIAL` 332, `MISSING` 1 |
| Operational availability | `ACTIVE` 327, `INACTIVE` 4, `DEFERRED` 5, `NOT_OPERATIONAL` 17 |
| Runtime status | `LOCAL_REAL_IMPLEMENTATION` 206, `SYNTHETIC_OR_MOCK` 132, `DISABLED` 14, `BLOCKED` 1 |

Implementation completeness, integration, verification, availability and approved
inactivity are **separate measures**. A capability can be implemented and intentionally
inactive; it is never reported as a mock for that reason.

Regenerate and check:

```bash
python scripts/architecture_registry.py --write
python scripts/architecture_registry.py --check
```

---

## Setup

**Requirements:** Python 3.11+, Linux or macOS (loopback-only networking presence).

```bash
git clone https://github.com/RYD3R-0/Zetsu.git
cd Zetsu
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
zetsu health
```

`zetsu health` reports PASS/WARN/FAIL and must not be ignored:
`mock_only` means no default adapter is a real one, `external_ready` lists capabilities
that exist but are not enabled, and `execution_enabled` is the exposure and must be empty.

### Configuring a program

Zetsu will not infer authorization. You supply it, and it is recorded:

```bash
zetsu engagement create --name "ACME" --scope-file scope.txt
zetsu engagement activate <engagement-id>
zetsu program-policy ingest --engagement <id> --file program.md
zetsu program-policy review <policy-id> --approve
```

The program policy carries scope, rules of engagement, rate limits and required headers.
Nothing outside it is contacted.

### Live mode

Live execution is gated in source (`LIVE_TRANSPORT_ENABLED`) **and** requires an explicit
destination allowlist at the call site. Enabling it is a researcher decision with a
documented review: `docs/architecture/live-capability-design-and-review.md`.

---

## Testing

```bash
./scripts/test.sh                        # the full suite
python -m unittest tests.test_live_recon # one area
```

The suite is the specification. A few conventions worth knowing:

- **Revert-testing.** A guard is only proven when removing it makes a specific test fail.
  Every security guard in this repository has been revert-tested, and several tests
  reported success for the wrong reason until they were rewritten.
- **No `.pyc` shadowing.** Revert-tests clear `__pycache__` first: a stale `.pyc` once
  made three guards look proven when the edited source was never imported.
- **Real local services.** Live transport, recon and browser tests run against servers the
  test starts on `127.0.0.1`. Nothing contacts an external host.

Tests that need a host capability skip with a stated reason rather than passing silently.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/README.md`](docs/README.md) | Index of every document, by purpose |
| [`docs/architecture/v0.7_architecture.md`](docs/architecture/v0.7_architecture.md) | The original architecture |
| [`docs/architecture/v0.8_architecture_addendum.md`](docs/architecture/v0.8_architecture_addendum.md) | Cumulative addendum |
| [`docs/architecture/adr/`](docs/architecture/adr/) | Approved decision records |
| [`docs/architecture/architecture-requirement-registry.json`](docs/architecture/architecture-requirement-registry.json) | The generated registry |
| [`docs/architecture/live-capability-design-and-review.md`](docs/architecture/live-capability-design-and-review.md) | What activating live execution requires |

---

## Status

**Engineering complete for the mock-only and read-only local-live scopes.** The
lifecycle runs end to end, the Dashboard controls the real runtime across process
boundaries, and the case board draws the real graph. **Ready for authorized read-only
engagement onboarding.**

Fifteen live read-only classes are enabled: MIS-04, MIS-02, MIS-05, BRW-02, BRW-04,
BRW-06, BRW-07, BRW-08, INJ-05, INJ-07, INJ-09, SRF-03, AZ-01, AZ-02, and AUTH-01.
Fourteen execute against an authorized target through the policy gateway and the
reviewed transport when the transport is activated; BRW-07 cache poisoning remains
loopback-only. Class correctness is defined by the loopback lab. One authorized target
was assessed in authenticated and unauthenticated passes, producing only informational
`MIS-04` observations and no confirmed higher-impact finding. The target passes used the
documented activation review, not the committed default.

**Not authorized for any specific target.** That requires a researcher to select an
eligible program, supply its scope and rules of engagement, and complete the live
activation review. Zetsu will not infer it, and this repository does not contain it.

Known gaps, stated rather than hidden:

- **No higher-impact live finding has been confirmed against a real target.** The live
  classes have correct verdicts on the lab. One authorized target was assessed in both
  authenticated and unauthenticated passes; those passes confirmed only informational
  security-header observations. A higher-impact confirmation is the next step and needs
  a target whose API surface is observable.
- **Only the fifteen enabled classes run live; state-changing and business-logic classes
  do not.** Enabling a state-changing or business-logic class (for example
  `AUTH-03/04/06/07`, `AZ-03/05`, `BL-01..06` or `BRW-01`) needs approval, rollback and
  kill-switch enforcement plus a separate safety review; `AGENTS.md` forbids adding that
  capability as an incidental change. The remaining verifier-backed classes stay
  mock-only or deferred.
- **Claim generation is PARTIAL for six classes** (`AZ-04`, `AZ-05`, `AZ-06`, `BL-03`,
  `BL-05`, `BL-06`): their scope cannot be generated automatically, so a researcher states
  it.
- **Subdomain enumeration is bounded, not exhaustive.** At DEEP depth, under a wildcard
  scope rule only, a built-in candidate set is resolved; a wildcard-DNS zone is detected
  and reported rather than turned into assets. Discovered names are added to the same
  run's seeds and requested.
- **The live loop is read-only.** Hypothesis execution and verification are real for the
  fifteen enabled classes once the transport is activated; authenticated discovery uses a
  researcher-supplied, host-bound session and never performs a login POST. Discovered
  links and sitemap entries are filtered for state-changing and traversal paths; recon's
  fixed well-known path fetches are outside that filter, but they remain a fixed GET
  allowlist issued through the policy gateway.
- **Twelve adapters remain contracts.** Each needs an external service, credentials, or a
  separate approved safety review.

---

## License

**No license file is present in this repository.** Absent an explicit license, the
default is that all rights are reserved: the code is publicly readable but not licensed
for reuse, modification, or redistribution. If this repository is intended to be open
source, that is a decision for its owner to make and record here.
