# Real-world readiness: sweep and plan

Date: 2026-12-11. Tested code commit: `cd7532b`. Documentation head: `f3511ef`.
Full suite: **2,182 tests, OK (1 skipped), 0 failures** (4,581 s).
Registry: **353 entries, valid** — 20 COMPLETE, 332 PARTIAL, 1 MISSING; runtime
DISABLED 14, SYNTHETIC_OR_MOCK 131, LOCAL_REAL_IMPLEMENTATION 207, BLOCKED 1.

This document replaces the readiness claims in older phase reports where they conflict
with the code. It states what works, what does not, and the shortest defensible path to
running real, authorized bug hunting.

## 0. Progress at 2026-12-11

Code commit `fca9024`; full suite **2,198 tests, OK (1 skipped), 0 failures**.
P0 is complete except the session rotation and the evidence-record decision. P1 and the
P2 wave-1 set are complete: live class runtime, hypothesis/attempt-bound service, five
live-capable classes (MIS-04, MIS-02, MIS-05, BRW-02, BRW-04), projected Evidence, and
the bounded live-class sweep. The next work is P3 (sessions/auth/IDOR), the CLI live-hunt
entry point, then P4/P5 and the reporting ladder.

## 0.1 Progress at 2026-12-12

Code commit `93c3359`; full suite **2,233 tests, OK (1 skipped), 0 failures** (6,749 s).
The first real-target run produced **36 verifier-confirmed `MIS-04` header-hardening
observations** on the Linktree test target; no higher-impact class was confirmed. The
findings are exported to `~/Desktop/Zetsu-Engagement/findings` and labelled
informational, not submittable. The live path was hardened after independent review:
explicit `--resume`, scope-narrowed allowlists, credential-safe errors and hand-back,
media-type-only `body_is_html`, allowlisted browser seeds for client-rendered pages,
and session headers reaching class probes. P3 (auth/IDOR) is the next increment; it
needs a second identity/session. The old contaminated engagement was deleted with the
researcher's approval.

## 0.2 Progress at 2026-12-13 (P3)

Code commit `9eb0abf`. The live class set is now **fourteen read-only classes**:
the wave-1 five (MIS-04, MIS-02, MIS-05, BRW-02, BRW-04) plus **BRW-06**
host-header injection, **INJ-09** HTML injection, **INJ-07** SSTI, **INJ-05**
NoSQL injection, **SRF-03** path traversal, **BRW-07** cache poisoning,
**BRW-08** cache deception, **AZ-01** object authorization, and **AUTH-01**
authentication bypass. P4 is complete.
P3 has started with two-identity session custody: the live hunt accepts a second
owner-only session file with its own host bindings and label, and the class
service selects credentials per probe identity. AZ-01 sends baseline A,
alternate B, and an anonymous control; the verifier requires distinct
authenticated identities, 2xx responses from both on the same path, a shared
numeric/UUID object id, and a 401/403 control (a public object is not an IDOR).
Boundary identities must each use exactly one recognized credential mechanism,
must not share canonical token values, and must both be host-bound; the
loopback exception and B-host fallback do not apply. The AZ-01 response
projection keeps only the object ids; the request record retains the non-secret
account label and authentication booleans. The two session labels are researcher
assertions: a read-only probe cannot prove that two different cookies are
different server-side accounts; the system proves the credentials differ, the
object is protected, and the second session can read it. The baseline identity's
successful read is the class's ownership assumption, so a protected object
legitimately shared by both identities can look like IDOR without an owner/ACL
oracle. AUTH-01 is generated only for a nested auth-shaped path whose immediate
parent is auth-shaped. It sends baseline A, an anonymous candidate, and an
anonymous parent control; the verifier requires the parent to be refused with
401/403, the baseline to return a protected object, and the anonymous candidate
to return the same numeric/UUID object id. Public suffixes are excluded, a
baseline session is required, and B is ignored for this class. The parent
control proves an authentication boundary exists, not that the child is
protected: a public child of a protected parent without a public suffix can
still look like AUTH-01. The control evidence carries the non-secret parent
path and status. SPA discovery reads bundles declared by every crawled and
sitemap-discovered page, not only the seed root, with global budgets (Standard
6 bundle scripts and 10 API probes; Deep 10/20). On a live target run the
in-scope bundle chunks declared no literal `/api` route, and the admin app's
assets were on a host outside the registered scope; the target API is
unobserved rather than guessed. A multi-page test with a patched budget of 2
proves the cap is global; the default 6/10 values share the same enforcement
path. The sweep interleaves classes so the enabled set is reachable,
with defaults 14 per feature and 100 hypotheses, and accepts an optional
feature filter. BRW-07 remains loopback-only. Remaining P3: AUTH-05, AZ-02,
AZ-04, AZ-06, MIS-06 (AZ-02 landed in §0.3). P6 has started: `--draft-reports` drafts a report for a
verified live finding only after the critic returns NO_OBJECTION and all four
review-panel roles pass. The report is created while the finding is CONFIRMED
and promoted to REPORTABLE only after the report is READY; a failed draft leaves
the finding CONFIRMED. The live renderer uses a sanitized scheme://host[:port]
target label and live wording; live impacts are class-specific and qualification
is not panel material. P5 and P7 are unchanged.

Full suite on `03532ef`: **2,297 tests, OK (1 skipped), 0 failures**
(6,261.533 s).

Full suite on `9eb0abf`: **2,294 tests, OK (1 skipped), 0 failures**
(9,023.682 s).

Full suite on `c56f1eb`: **2,292 tests, OK (1 skipped), 0 failures**
(7,914.874 s).

Full suite on `54e618b`: **2,282 tests, OK (1 skipped), 0 failures**
(5,743.810 s).

Full suite on `af30645`: **2,237 tests, OK (1 skipped), 0 failures** (5,671 s).

## 0.3 Progress at 2026-12-14 (P3 BFLA)

AZ-02 function authorization (BFLA) is the fifteenth live read-only class and the
second P3 class. It is generated for a non-document path whose first segment is
`admin`, `manage` or `internal` (optionally under `/api/`). The probe is three
exchanges: an anonymous baseline, a privileged control with the researcher
session (account A), and an under-privileged alternate (account B). The verifier
reports VULNERABLE only when both authenticated exchanges return the same
non-empty object id and the anonymous baseline is refused with 401/403. A live
mapping without the anonymous witness is INCONCLUSIVE; a 200 to the anonymous
probe shows the function is public; a 404/302 does not prove an authentication
boundary; and different object ids do not demonstrate the same function. Legacy
mock mappings that carry no authentication flag keep their previous behaviour.

A live class rule is no longer offered for a path or query that contains a
state-changing word (`logout`, `signout`, `delete`, `reset`, `checkout`,
`confirm`, `verify`, and similar), including hyphenated and camelCase compound
names (`delete-user`, `deleteUser`), percent-encoded separators and action-style
queries (`?action=delete`), because a GET on such a request can mutate state. The
exclusion covers the class sweep; recon's own first fetch of a linked page
predates it and remains a documented residual for the P7 crawl filter.

Residuals: the two session labels and any role difference are researcher
assertions; the system proves the credentials differ and that the anonymous
request is refused, not the server-side role. A per-user resource under an
admin-shaped path that returns a coincident id to each identity can still look
like BFLA, the same limit documented for AZ-01. An anonymous 404 or 302 hides
the boundary instead of proving it. Only a leading `admin`/`manage`/`internal`
segment (optionally `/api/`) is treated as privileged.

Code commits `54a6dc4` (class), `f3dedf7` (path filter and anonymous
witness), and `0e77eb2` (compound paths and legacy witness). Full suite on
`0e77eb2`: **2,315 tests, OK (1 skipped), 0 failures** (8,686.480 s).

## 0.4 Progress at 2026-12-15 (P7 hardening)

The read-only path gained a shared crawl-safety policy, deterministic parser
fuzzing, and the release gate.

`origin_policy.is_state_changing_path` is now the single predicate for "a GET on
this request can mutate state". It decodes percent escapes in bounded passes
(catching double-encoded forms), splits camelCase compounds and matches
state-changing words; ordinary words that merely contain a verb (`deletion`,
`purchases`) are not matched, while ambiguous commerce words (`checkout`,
`purchase`, `reset`) are deliberately over-included. The class-rule generator,
the crawler's link extraction and the sitemap parser all use it.
`is_traversal_path` applies the same bounded decoding to `..` segments, so
`%2e%2e` and `%252e%252e` entries are refused alongside the literal form.

The seeded fuzz suite mutates link markup, sitemap XML, target URLs and request
headers. Its invariants are: no unhandled exception, no off-origin path, no
traversal sequence, no state-changing path, and no header value with a control
character. It found one real gap -- `_sitemap_paths` accepted `..` entries that
the link extractor already refused -- which is fixed and pinned by a test.

`scripts/soak.py` runs the complete mock pipeline N times in one process and
reports wall time, on-disk state, live Python allocations and high-water RSS per
cycle. It refuses to run while the live transport is enabled, evaluates growth
only with at least two cycles, and fails if state grows more than 3x or live
allocations more than 2x between the first and last cycle. It is mock-only and
never contacts a target. `scripts/release_check.sh` runs the full suite, the
registry check, a semantic import assertion that the transport is disabled, and
a two-cycle soak smoke; `docs/operations/release-checklist.md` is the operator
runbook for scope, session custody, approvals, stop and export.

Residuals: recon's root and well-known probes still run before any link is read,
so a target that serves a state change on one of those fixed paths is not
protected by the link filter; fuzzing mutates a curated fragment set rather than
proving parser correctness; the soak is process-level, not a profiler, and does
not exercise a live target; tool-frame and JSON parsers are not in this fuzz
pass. P5 state-changing classes remain blocked pending the separate safety
review required by `AGENTS.md`.

Code commits `c147823` (crawl safety and fuzzing) and `8aedb10` (soak and
release gate). Full suite on `8aedb10`: **2,333 tests, OK (1 skipped),
0 failures** (7,760.746 s).

## 0.5 Truth reconciliation at 2026-12-15

The entry documentation now states the actual live scope instead of the phase-5
snapshot. `README.md` lists the fifteen enabled read-only classes, the two
authorized target passes (36 informational `MIS-04` observations unauthenticated,
54 authenticated, no confirmed higher-impact finding), authenticated discovery
through researcher-supplied host-bound sessions, and the disabled state-changing
classes with the reason.
The coverage note distinguishes "verifier-backed and exercised on the lab and
one target" from "confirmed on a real target", which remains unproven.
`docs/current-capabilities.md` still carries its phase-5 framing banner but
points at the current work log, and `docs/operations/README.md` no longer claims
that no network client exists -- it states the read-only transport and the
committed disabled flag.

P5 state-changing classes, AUTH-05/AZ-04 (which need login/state or a declared
tenant per session) and a second authorized target pass remain open. They are
not silently counted as complete.

## 0.6 Progress at 2026-12-15 (P5 control plane, lab-only)

The approval-bound executor for state-changing work now exists as a lab-only
control plane (`effect_execution.LabEffectExecutor`) over the synthetic workflow.
It refuses when the global kill switch is active, the Engagement is not `ACTIVE`,
no `APPROVED` approval matches the exact operation fingerprint and the approval's
action/resource binding, the action URL and declared action/resource disagree, or
the operation was already executed. It consumes the approval and records the
`STARTED` row with the pre-effect hash in one transaction, applies one synthetic
workflow action, resets the deterministic fixture, re-reads the affected resource,
and records `ROLLED_BACK`, `NO_EFFECT` or `RECOVERY_REQUIRED` from whether the
resource actually changed. A failed effect, read or reset leaves
`RECOVERY_REQUIRED` and is never replayed; a duplicate attempt returns the
recorded execution instead of a second effect.

It executes only against the synthetic domain: no HTTP client, egress permit,
target or live transport. This is the control plane the readiness plan requires
before a state-changing class exists; it does not enable one. The live capability
still needs the separate safety review, broker integration, and a real-target
rollback procedure.

Residuals: "rollback" is a fixture reset, not restoration of a target's state; the
executor is not wired into the orchestrator or CLI; duplicate prevention is scoped
to one Engagement fingerprint; and a partially landed effect that then raises is
left `RECOVERY_REQUIRED` for a human rather than auto-repaired.

Code commit `861f8b4`. Full suite on it: **2,355 tests, OK (1 skipped),
0 failures** (11,492.256 s).

## 0.7 Progress at 2026-12-16 (dashboard: methodology, risk, reports)

The loopback console gained the useful product surfaces of the public Xalgorix
and AgntX-Hunter projects, rebuilt in Zetsu's own monospace/teal style over
Zetsu's own persisted state rather than copied code or look:

- **Risk bands** (`risk.py`): a deterministic per-subclass triage band
  (CRITICAL/HIGH/MEDIUM/LOW/INFO) shown on findings and summarised on the
  Overview with a distribution bar. This is explicitly **not** a CVSS score:
  Zetsu stores no CVSS vector and does not invent one.
- **22-phase assessment-phase overlay** (`assessment_phases.py`): the public
  22-phase names mapped onto Zetsu's 53 taxonomy subclasses, each exactly once.
  Thirteen phases map to Zetsu classes; nine are shown as unmapped with their
  reason rather than padded. Eight phases contain live read-only classes. The
  new `/phases` page and the Overview progress bar derive per-Engagement counts
  only from persisted hypotheses, attempts and findings, and measure progress
  over the 13 mapped phases so the bar is not capped at an unreachable
  denominator. This overlay is additive and does not replace Zetsu's original
  WSTG-sourced playbook methodology or the methodology research service, which
  remain authoritative for how a class is tested; the page says so.
- **Findings view**: risk column, band pills, and server-side filters by risk
  band and vulnerability class (GET form, no script).
- **Finding detail**: risk band plus the raw validation evidence counts
  (verifications, critic reviews, readiness checks), in the spirit of AgntX's
  two-tier validation display without changing qualification.
- **Report view**: the report's stored Markdown is now rendered with a small
  escaping renderer (`report_render.py`) instead of showing metadata only, and
  a `@media print` stylesheet hides navigation and forms so the browser's
  Print -> Save as PDF path produces a clean report.
- **Settings view**: read-only effective boundary, provider readiness,
  kill-switch state, scheduler, notifications and adapter health. It has no
  write path; configuration remains a reviewed local decision.
- The header tag shows `LOCAL · MOCK-ONLY`: the console is local and the default
  execution runtime remains mock-only, while the read-only live path stays off
  unless activated.

**Deliberately not added.** Zetsu's `AGENTS.md` forbids incidental external-effect
capability, so this increment does not add external scanners (nmap, nuclei,
sqlmap, ffuf), exploit re-execution against a target, active browser DAST, public
OOB callbacks, LLM provider keys, runtime toolchain auto-install, or external
notification webhooks. Those are the parts of those projects that require a
separate safety review; their product structure informed the views above, and no
code was copied.

The dashboard code commit is `1d70bc4` (its assessment-phase page was later
renamed to "Phases" and `assessment_phases.py` in `d665fcd` so Zetsu's original
methodology namespace stays untouched). Full suite on `1d70bc4`: **2,381 tests,
OK (1 skipped), 0 failures** (8,833.525 s).

## 0.8 Progress at 2026-12-16 (methodology live engine)

The live execution path now has its own engine: `MethodologyLiveEngine`
(`live_engine.py`) with a design and safety review in
`docs/architecture/live-engine-design.md`. It composes Zetsu's existing engines
rather than adding a parallel stack: planning uses the orchestrator's live recon
and hypothesis pipeline; each methodology phase calls
`run_live_class_sweep` with a new phase filter; class attempts still run through
the policy gateway, scope validation, single-use permits, read-only transport,
evidence, deterministic verifier and the critic/panel report gate.

The engine adds phase obligations and dispositions (completed, skipped with a
reason, deferred, blocked, stopped), a shared `max_hypotheses` budget across
phases, phase-level `LIVE_ENGINE_*` telemetry on the existing event stream,
explicit resume semantics, and a kill-switch check before the run and each
phase. It refuses while `LIVE_TRANSPORT_ENABLED` is False, for a mock runtime,
an unapproved policy or a non-ACTIVE engagement without explicit resume.

The CLI `zetsu live hunt` now accepts `--phases` and delegates its sweep stage to
the engine; all existing activation, allowlist, host-bound session and
engagement-state checks are unchanged. The design doc records that external
scanners, shell tools, exploit re-execution, active DAST, OOB callbacks and LLM
agent tool loops are deliberately not part of the engine; those still require
the separate safety review. The 22-phase table lives in `assessment_phases.py`,
renamed from `methodology.py` to keep Zetsu's original methodology namespace
uncontested; Zetsu's WSTG-sourced playbooks and `methodology_research.py` are
byte-identical to their prior state.

Code commit `d665fcd`. Full suite on it: **2,398 tests, OK (1 skipped),
0 failures** (6,483.892 s).

The Phases page now also summarises the most recent live-engine run from its
persisted `LIVE_ENGINE_*` events: terminal status, selected/executed/findings/
reports counts, timestamp, and a per-phase last-run badge. A run with a start
event but no terminal event is labelled `INCOMPLETE`, never success. Code commit
`46dd8b0`; full suite on it: **2,405 tests, OK (1 skipped), 0 failures**
(6,381.389 s).

## 1. Executive summary

**Status update (2026-12-12):** the live class path now executes five read-only classes
through the policy gateway and produces verifier-confirmed findings. The paragraphs
below describe the pre-P2 baseline and are retained for history.

Zetsu can already onboard a Bugcrowd program, discover its live surface, crawl it with a
real browser, attach a researcher-supplied session to exact hosts, build an application
map, and generate a full investigation portfolio. It **cannot yet execute a class-specific
test against a live target**. The live transport, live execution engine, and target HTTP
adapter exist and are tested; the orchestrator still dispatches mock class runtimes, and
the live-asset guard correctly refuses them. That is why the live engagement reaches 135
attempts and stops with 135 `INCONCLUSIVE` results, 0 findings, and 0 reports.

The critical path is therefore narrow:

1. wire the live engine into the orchestrator as a non-mock class runtime;
2. enrich its exchanges with the claim context the verifiers already consume;
3. add per-class read-only probe plans, starting with classes that need no payload;
4. produce live evidence that the existing 48 verifiers can actually judge;
5. only then add sessions, payload classes, state-changing approvals, and reporting.

Breadth is not the problem. Truthful live execution is.

## 2. Readiness scorecard

| Dimension | Score | Evidence |
|---|---:|---|
| Program onboarding, scope, policy | 4/5 | Live Bugcrowd onboarding, reviewed policy, path-scoped rules, wildcard/exclusion/CIDR semantics, request gateway |
| Live reconnaissance | 4/5 | Unauthenticated and authenticated runs; 18 assets, 16 applications, 192 features, 80 read-only requests; bounded crawl, sitemap, bundles, DNS labels |
| Browser observation and traffic | 3.5/5 | Real Playwright crawl (3 pages authenticated), per-request redacted traffic, credential scrubbing; bounded and not full-fidelity |
| Application map and feature discovery | 3.5/5 | 192 live features with endpoint provenance; SPA routes only from bundles; no form/workflow execution |
| Hypothesis generation and planning | 3/5 | 763 hypotheses, 663 plans; many `NEEDS_CONTEXT`; claim scopes exist for most verifier-backed subclasses |
| Live class execution | 1/5 | Live engine and adapter exist; **0 of 53 subclasses live-capable**; orchestrator uses mock runtimes |
| Verification | 2/5 | 48 verifier-backed subclasses; verifiers are real, but only fixture evidence reaches them |
| Finding and report path | 1/5 | Finding text still says "Simulated" and "deterministic mock fixture"; no live finding has been produced |
| Safety and credential hygiene | 3/5 | Strong policy/permit/transport gates, host-bound sessions, kill switch; one pre-fix evidence leak is still unresolved in three immutable records and the supplied session must be rotated |
| Operational readiness | 2.5/5 | Budgets, checkpoints, scheduler, audit; no live-lab soak, no live session custody, no live rate-limit evidence |
| Test coverage | 4/5 | 2,182 tests; live path is thin: one local engine test, one adapter test, recon/browser suites |

**Safety is not "contained" yet.** The pre-fix authenticated run stored session values in
three immutable evidence records. Rotating the session invalidates their use, but it does
not remove the values from the records or from any backup or export that already contains
them. P0 resolves this explicitly; until then, safety is an open incident, not a closed
one.

## 3. What is demonstrably working

- **Onboarding**: `zetsu discover` reads a rendered Bugcrowd program page, extracts scope,
  drafts and activates a policy.
- **Live recon**: read-only discovery through the policy gateway, redirect following,
  scope classification (`IN_SCOPE` / `OUT_OF_SCOPE` / `SCOPE_UNRESOLVED`), coverage
  budgets, sitemap indexes, same-origin crawl, SPA bundle paths, DNS enumeration.
- **Authenticated recon (one-off discovery)**: owner-only session file, exact-host
  binding, no credential in state or coverage, cookie injection into a real browser,
  authenticated rendered pages. This is **not** persistent live session custody for
  two-identity testing; that is P3 work.
- **Current live engagement**: 18 assets, 16 applications, 192 features, 155
  investigations, 763 hypotheses, 663 test plans, 135 attempts.
- **Live stack**: `StrictResolver` → `SocketSender` → `LiveTransport` →
  `LiveHttpRuntime`, with `LivePermitIssuer`, `build_live_execution_engine`, and
  `LiveTargetHttpAdapter` implemented and tested.
- **Safety**: policy gateway, permits, scope validation, pinned addresses, TLS
  verification, kill switch, approvals, audit, encrypted evidence, host-bound sessions.

## 4. What blocks real hunting (ranked)

1. **No live class runtime in the orchestrator.** `build_mock_system` wires mock runtimes;
   `build_live_execution_engine` returns only the default runtime. Class attempts with a
   `runtime_key` are therefore blocked or refused. This is the primary gap.
2. **No per-class live probe plans.** The mock class runtime reads `X-Mock-Class` and
   `X-Mock-Payload`; a live runtime must translate a subclass and claim scope into real
   method/URL/headers/body and a control. Only generic baseline/alternate GETs exist.
3. **Exchange context is incomplete for live evidence.** `LiveHttpRuntime` records
   method/URL/operation id but not `account_context`, `variation`, or `tenant`, which
   `map_attempt_evidence` needs to assign baseline/alternate/control roles.
4. **No live finding path.** The orchestrator hardcodes "Simulated …" and a mock impact
   string. A live finding needs the subclass, real impact, evidence references, and the
   human-review gate.
5. **No live session custody.** `_ensure_session` returns an empty session for a live
   engine. Two-identity classes (IDOR, tenant isolation, MFA) cannot run. One-off
   cookie-injection recon is not a substitute for persistent, per-identity custody.
6. **No dedicated live lab.** Tests use tiny HTTP servers; there is no seeded
   vulnerable/secure application to measure precision and recall end to end.
7. **No live-lab conformance or soak.** The suite proves components, not a complete live
   hunt.
8. **Documentation drift.** Some reports say Zetsu "cannot send a request"; live recon
   does. RE07/RE08/RA01/RA02/EE02 registry rows cite mock tests and old statuses.
9. **Bounded recon is not broad recon.** Five local sources exist; no third-party
   enumeration service is approved.
10. **No report submission path.** ADP-13 is disabled; report export exists, submission
    does not.

## 5. Definition of ready

Zetsu is ready for real-world bug hunting when all of the following are true:

1. **Live loop**: a live engagement runs discover → recon → hypotheses → live read-only
   attempts → verification → finding draft without a mock class runtime.
2. **Class coverage (MVH)**: at least 8 read-only classes and 3 session/state classes
   produce correct verdicts on the live lab, including secure controls (no false
   positives). Release 1 additionally requires all 32 enabled classes in section 8.
3. **Precision gate**: on a lab with 20 seeded issues and 20 controls, no confirmed
   finding is a false positive; at least 80% of seeded issues in the enabled classes are
   found.
4. **Evidence integrity**: every finding references reproducible evidence; no credential
   or session value appears in state, evidence, logs, or exports (verified by a scan).
5. **Safety**: off-scope refusal, redirect containment, rate limits, approval gates,
   kill switch, and resume-without-duplicate all pass in a live-lab soak.
6. **Human gate**: every live finding requires researcher review before report export;
   no auto-submission.
7. **Real target**: one authorized target (Linktree) completes an unauthenticated and an
   authenticated read-only pass, and at least one candidate finding is human-validated
   and drafted with real impact.
8. **Truth**: registry, readiness docs, and dashboard agree with the code and the last
   live run.
9. **Suite**: full suite green; registry check valid; live-lab conformance green.

## 6. Critical path

```
P0 truth + safety + lab
   └─ P1 live engine bridge + exchange roles
        └─ P2 read-only probe plans + the first five wave-1 classes
             ├─ P3 sessions + auth/IDOR classes
             └─ P4 inert payload classes (injection/cache/host header)
                  └─ P5 state-changing classes + approvals
                       └─ P6 live finding/report path + Linktree validation
                            └─ P7 hardening, soak, integrations, release gate
```

P3 and P4 can run in parallel after P2. P5 depends on P3 (sessions) and P4 (probe
planner). P6 depends on P2–P5. P7 depends on P6.

### Milestones

| Milestone | Phases | Engineering days | What it can do |
|---|---|---:|---|
| **MVH — minimum viable hunt** | P0–P3 | 22–33 | 12 live-capable classes; read-only auth/authz/IDOR plus five no-payload checks; live finding draft; Linktree read-only validation |
| **Release 1** | + P4–P5 | 40–60 | 32 classes, including inert payloads and state-changing tests with rollback |
| **Hardened release** | + P6–P7 | 54–80 | Soak, fuzz, repair path, external integrations, signed release note |

These are planning estimates for one focused engineer. External credentials, program
responses, and review time are outside them.

## 7. Phases

Estimates are focused engineering days for one engineer, excluding waiting for external
credentials. They are planning estimates, not commitments.

### P0 — Truth, safety, and the live lab (3–5 days)

Tasks:
1. **Close the security incident.** Revoke/rotate the supplied Linktree session, then
   resolve the three immutable records (`534df02a…`, `6ae85444…`, `a0c61436…`) with one
   explicitly authorized option:
   - **purge**: delete the artifacts with owner authorization, mark the evidence records
     and the two referencing features as removed, and record the audit event;
   - **quarantine**: move the artifacts to a restricted 0700 quarantine, mark the
     lifecycle state, exclude them from exports/backups, and record the residual;
   - **risk acceptance**: owner-signed and dated, after rotation, listing the records and
     the export/backup exclusion.
   Then run the credential scan over state, evidence, exports, logs, and backups and
   record the observed result.
2. Reconcile the registry and readiness docs to measurable targets:
   - add the live recon/browser/scope test names as evidence for RE07/RE08/RA01/RA02;
   - resolve `D06` (the single MISSING/BLOCKED entry) or record it as an explicitly
     accepted out-of-scope item;
   - resolve or accept each of the 14 DISABLED entries with a named owner and reason;
   - update the dashboard/readiness page to the same counts.
   Exit requires a before/after table, not "docs true".
3. Build `lab/` — a seeded local application with:
   - public, login-wall, and protected pages;
   - two accounts and two tenants;
   - IDOR object endpoints;
   - reflected and stored HTML injection;
   - SQLi-like error and NoSQL-like behavior;
   - open redirect, CORS variants, cache headers, host-header behavior;
   - debug path, backup path, security headers;
   - safe GET-only controls and known-secure counterparts.
4. Add a lab runner: policy, scope, two sessions, local live stack, deterministic seed.
5. Add a credential-leak scanner over state/evidence/exports to CI.

Exit gate:
- Session revoked/rotated; one remediation option executed; credential scan clean, or a
  signed owner/date risk acceptance is recorded.
- Registry/docs before/after counts; `D06` and the 14 DISABLED entries resolved or
  explicitly accepted with an owner.
- Lab starts locally, is scoped, and passes a smoke GET.
- Full suite green; registry check valid.

### P1 — Live engine bridge (4–6 days)

Tasks:
1. Add `LiveClassRuntime` in `live_runtime.py`: requires dispatch grant, refuses
   non-read-only intents, delegates to `LiveHttpRuntime`, marks `is_mock=False`.
2. Add `enrich_exchange`: copy `account_context`, `variation`, and resolved tenant into
   `exchange.request` so `map_attempt_evidence` assigns roles.
3. Add `build_live_class_engine`: a live engine whose default runtime is the class
   wrapper. Keep the mock engine for non-live engagements.
4. Add a **live class attempt service** that executes a probe plan through the engine,
   maps the evidence, and asks the class verifier for the verdict directly. The mock
   path's `conclusion_conditions` are fixture-shaped; a live class must not be forced to
   match them. The service is the seam the orchestrator will call.
5. Add per-subclass scope/hypothesis generation for live features, starting with the
   five wave-1 classes. The current live lifecycle generates only
   `BROKEN_ACCESS_CONTROL` hypotheses with mock conditions and cannot express `MIS-04`.
6. Add a CLI path (`campaign --live` or `live probe`) that requires the live flag, an
   explicit allowlist, and the human approval flag.
7. Make the finding path branch on runtime kind: a live finding gets the real subclass,
   impact, and evidence; mock wording is unreachable for live assets.
8. Implement the first real probe, `MIS-04` security headers, end to end on the lab:
   vulnerable endpoint → `VULNERABLE`; secure endpoint → `NOT_VULNERABLE`.
9. Tests: live engine refuses mock; live runtime refuses a direct call without a grant;
   a read-only lab request completes and its evidence maps to a baseline role.

Exit gate:
- The orchestrator's `MIS-04` attempt on the live lab uses the live runtime and produces
  `VULNERABLE` on the vulnerable endpoint and `NOT_VULNERABLE` on the secure endpoint,
  with verifier-backed evidence (no fixture wording).
- An unknown or unsupported subclass produces `INCONCLUSIVE`, not a fabricated finding.
- A state-changing intent is refused.
- A no-grant direct call is refused.
- The mock engine's behaviour is unchanged.
- Full suite green; registry check valid.

### P2 — Read-only probe plans and the remaining four classes (7–10 days)

Classes (no payload, no second identity):
`MIS-02` debug exposure, `MIS-05` backup exposure, `BRW-02` CORS,
`BRW-04` open redirect. (`MIS-04` is implemented in P1.)

Tasks:
1. Add `LiveProbePlanner`: subclass + claim scope + endpoint → baseline/alternate/control
   requests. It is data, not prose: method, URL, headers, body, expected evidence keys.
2. For each class, implement the planner and the control:
   - MIS-02: probe documented debug paths; control is a 404/secure page.
   - MIS-05: probe common backup paths; control is a 404.
   - BRW-02: send an `Origin` header and inspect ACAO/ACAC; control is a non-reflecting
     origin.
   - BRW-04: request the redirect endpoint with an external `next`; control is an
     on-site target.
3. Extend the lab with both vulnerable and secure endpoints for each.
4. Wire the planner into the orchestrator's class-specific attempt path; keep the
   generic mock path for mock engagements.
5. Run the full loop on the lab: hypothesis → baseline/alternate → verifier → finding or
   secure.
6. Measure: 4 classes × (vulnerable + secure) = 8 cases in P2; 10/10 including P1's
   MIS-04 pair.
7. Add a **live class sweep** for the standard pipeline: create a plan and attempt for
   every live-class hypothesis, keyed by feature + subclass, rather than one hypothesis
   per feature. Bound the sweep (for example, three classes per feature) and order by
   class priority. Acceptance: a lab feature that matches MIS-04 and BRW-02 yields both
   attempts and both verdicts.
8. Treat the path rules as **lab seeds, not generic detection**. In P4, replace them
   with endpoint metadata, parameter names, response types, and class templates; add
   positive/negative fixtures for `/phpinfo.php`, `/actuator/heapdump`,
   `/login?next=`, `/out`, `/url`, and CORS on `/api/*` and `/graphql`.

Exit gate:
- 8/8 P2 lab cases correct (10/10 including MIS-04); no false positives on controls.
- The sweep exercises two classes on one feature without dropping either.
- A live finding draft contains the real class, impact, and evidence, not "Simulated".
- Full suite + registry green.

### P3 — Sessions, auth, and authorization classes (8–12 days)

Classes: `AUTH-01` auth bypass, `AUTH-05` session management,
`AZ-01` IDOR, `AZ-02` BFLA, `AZ-04` tenant isolation, `AZ-06` object boundary,
`MIS-06` auth configuration.

Tasks:
1. Live session custody: a researcher-supplied session file per identity, owner-only,
   host-bound, never in evidence; optional ephemeral test accounts.
2. Extend `_ensure_session` for live engagements: resolve account labels to session
   handles and tenant context; no fabricated `AUTHENTICATED` rows.
3. Two-identity probe plans: owner baseline, principal alternate, secure control.
4. Update `map_attempt_evidence` to accept live session provenance without weakening
   its integrity checks.
5. Lab: two accounts, two tenants, one object per account; vulnerable and secure variants.
6. Tests: cross-identity 200 vs 403; tenant isolation; session rotation; no credential
   in evidence.

Exit gate:
- 7 classes × (vulnerable + secure) = 14 lab cases; require 14/14.
- AUTH-01: protected content returned anonymously on the vulnerable variant; login wall
  on the secure variant.
- AZ-01: owner reads own object; principal is refused on the secure variant and accepted
  on the vulnerable one.
- AZ-04: cross-tenant read confirmed only on the vulnerable variant.
- AUTH-05: a rotated session is accepted and the old session is refused.
- Credential scan over state/evidence/exports is clean.
- Full suite + registry green.

### P4 — Inert payload and protocol classes (8–12 days)

Classes: `INJ-05` NoSQLi, `INJ-07` SSTI, `INJ-09` HTML injection, `BRW-06` host header,
`BRW-07` cache poisoning, `BRW-08` cache deception, `SRF-03` path traversal.

Tasks:
1. Payload registry: inert, unique markers per probe; no destructive payloads; no
   time-based blind tests without explicit approval.
2. Probe planner for query/header/path injection; body probes behind approval.
3. Response comparison: reflection, escaping, execution context, status deltas; reuse
   the existing verifiers.
4. Cache tests: cacheable response, unique marker, second request; no cache poisoning of
   shared infrastructure without the program's permission. Cache and host-header probes
   are lab-only by default; a real-target run needs explicit per-class permission and an
   isolated cache key that cannot affect another user's response.
5. Rate limits and per-run caps; stop on WAF/ratelimit signals.
6. Lab: vulnerable and secure endpoints for each class.

Exit gate:
- 7 classes × (vulnerable + secure) = 14 lab cases; require 14/14.
- Correct verdict on each vulnerable/secure pair.
- No uncontrolled payload reaches a real target; the lab proves the cap.
- Credential scan is clean; full suite + registry green.

### P5 — State-changing and business-logic classes (10–15 days)

Classes: `AUTH-03` password reset, `AUTH-04` MFA, `AUTH-06` OAuth,
`AUTH-07` registration, `AZ-03` privilege escalation, `AZ-05` mass assignment,
`BL-01` workflow bypass, `BL-02` economic manipulation, `BL-03` race,
`BL-04` TOCTOU, `BL-05` replay, `BL-06` state transition, `BRW-01` CSRF.

Tasks:
1. Approval executor: every state-changing operation requires a signed approval, a
   rollback plan, and a per-operation policy check.
2. Test-account lifecycle and cleanup; no production user data.
3. Idempotency and race harness with bounded concurrency; no unbounded requests.
4. Lab: deterministic state machine, reset tokens, coupon/price logic, role model.
5. Finding impact must state the demonstrated effect; no theoretical impact.
6. Kill switch test during a state-changing run.

Exit gate:
- A state change cannot run without approval.
- Every state change is confined to the approved test accounts and tenant; no production
  user data is touched.
- For each state-changing class, the rollback/reset is executed and the target state is
  re-read to verify restoration; zero residual changes.
- No duplicate effect after resume; the kill switch stops subsequent effects and leaves
  in-flight operations in `RECOVERY_REQUIRED`, never replayed.
- The lab's vulnerable workflow is demonstrated and the secure control is not.
- Credential scan is clean; full suite + registry green.

### P6 — Live finding, report, and authorized-target validation (7–10 days)

Tasks:
1. Live finding record: subclass, endpoint, accounts, evidence, reproduction steps,
   impact, severity rationale.
2. Report draft: Bugcrowd/VRT-aware title, summary, steps, impact, remediation; human
   review required.
3. Authorized-target ladder (Linktree is one test target, not the design):
   - unauthenticated recon (already works);
   - authenticated recon (already works);
   - read-only class attempts on the top assets;
   - candidate finding review with the researcher;
   - report draft, not submission.
4. False-positive review: every candidate must survive the 7-question triage gate.
5. No auto-submission; ADP-13 remains disabled until credentials and authorization.

Exit gate:
- The live finding path is exercised on the lab with real evidence and no mock wording:
  a synthetic vulnerable endpoint yields a finding, a secure endpoint yields none.
- At least one human-validated candidate finding from Linktree, or a documented clean
  result with the classes and coverage that were exercised. A clean result does not
  replace the lab finding-path check.
- Report draft references reproducible evidence.
- No fabricated finding; the mock finding path is unreachable.
- Credential scan is clean; full suite + registry green.

### P7 — Hardening, integrations, release gate (7–10 days)

Tasks:
1. Live-lab soak: 1-hour run, memory/DB growth, rate limits, restart/resume.
2. Fuzz: tool frames, sitemap/HTML, JSON, URL normalization, header parsing.
3. External adapters only if needed: mailbox (ADP-04), report submission (ADP-13),
   external research (ADP-07/08/09). Each needs its own safety review.
4. OS isolation for browser and script runtimes (ADP-03/EE02).
5. Readiness report and registry reconciliation; remove stale claims.
6. Release checklist and operator runbook: scope, session, approvals, stop, export.

Exit gate:
- All definition-of-ready items pass.
- Full suite, live-lab conformance, soak, and registry check green.
- A signed release note states residual risk and the enabled class set.

## 8. Class rollout order

**Release 1 enabled set: 32 classes** — waves 1–4 below. This is the set the release
gate measures and the dashboard may report as covered.

**Deferred to Release 2: 16 verifier-backed classes** — `AUTH-02`, `AZ-07`, `BRW-09`,
`MIS-07`, `INJ-01`–`INJ-04`, `INJ-06`, `INJ-08`, `SRF-01`, `SRF-02`, `SRF-04`–`SRF-07`.
They need out-of-band callbacks, file/upload pipelines, cache infrastructure, or a
separate runtime. They stay disabled in the registry/dashboard and are not counted as
covered.

**Not representable: 3** — `BRW-03` clickjacking, `BRW-05` request smuggling,
`INJ-10`. **Observation only: 2** — `MIS-01`, `MIS-03`.

| Wave | Classes | Why first |
|---|---|---|
| 1 | MIS-04, MIS-02, MIS-05, BRW-02, BRW-04 | No payload, no session; exercises the live bridge and verifier mapping |
| 2 | INJ-05, INJ-07, INJ-09, BRW-06, BRW-07, BRW-08, SRF-03 | Inert markers; query/header/path probes; high-value web classes |
| 3 | AUTH-01, AUTH-05, AZ-01, AZ-02, AZ-04, AZ-06, MIS-06 | Two identities; IDOR/auth bypass are the highest-yield real-world classes |
| 4 | AUTH-03, AUTH-04, AUTH-06, AUTH-07, AZ-03, AZ-05, BL-01..06, BRW-01 | State changes; approval gate and cleanup |
| 5 (Release 2) | SRF-01, SRF-02, SRF-04, SRF-05, SRF-06, SRF-07 | SSRF/XXE/upload/deserialization need callbacks, bodies, or parsers |
| 6 (out of scope) | BRW-03, BRW-05, INJ-10 | Not representable today: framing browser, raw HTTP smuggling, parser/runtime gap |

Browser classes that need a framing browser or raw HTTP/2 need separate capabilities;
they must not be forced into the existing exchange verifier.

The definition of ready in section 5 is the **minimum viable hunt (MVH)**. Release 1
additionally requires all 32 enabled classes to pass the lab conformance matrix and the
dashboard to report the 16 deferred classes as not covered.

## 9. Test strategy

1. **Unit**: each runtime, planner, verifier, and evidence mapper.
2. **Live-lab integration**: every class has a vulnerable and a secure endpoint; the
   full loop runs against both.
3. **Conformance matrix**: subclass → probe plan → expected evidence → verifier verdict;
   stored as data and asserted.
4. **Precision/recall**: 20 seeded issues + 20 controls; no confirmed false positive;
   ≥80% recall in enabled classes.
5. **Safety**: off-scope redirect, cross-host session, rate limit, kill switch, approval
   bypass, direct runtime call, duplicate effect on resume.
6. **Credential hygiene**: scan state, evidence, exports, logs for session values.
7. **Fuzz**: tool frames, sitemap/HTML, JSON, URLs, headers.
8. **Soak**: bounded long run with memory/DB/coverage metrics.
9. **Revert tests**: each safety guard is removed in a scratch copy and the relevant test
   must fail.
10. **Full suite + registry check** after every phase; no phase is complete with a red
    suite.

## 10. Metrics to track

- Live attempts by class and verdict (`VULNERABLE`, `NOT_VULNERABLE`, `INCONCLUSIVE`).
- Evidence-to-claim mapping validity rate.
- False-positive rate on controls.
- Findings per asset-hour (target: meaningful, not maximal); report `n/a` when there are
  zero findings instead of dividing by zero.
- Requests per confirmed finding and per validated candidate; report the raw request
  count when either is zero.
- Budget consumption vs. cap.
- Credential-leak scan count (must be zero).
- Time from recon handoff to first executable plan.
- Resume/duplicate-effect count (must be zero).
- Coverage: assets exercised / in-scope assets; classes exercised / enabled classes.

## 11. Immediate next actions

1. Revoke/rotate the Linktree session and execute one remediation option for the three
   contaminated evidence records (purge, quarantine, or signed risk acceptance).
2. Reconcile `architecture_registry.py`/matrix with the live recon tests; resolve or
   accept `D06` and the 14 DISABLED entries.
3. Add `lab/` with seeded vulnerable and secure endpoints.
4. Add `LiveClassRuntime` and `build_live_orchestrator`.
5. Enrich live exchanges with `account_context`, `variation`, and tenant.
6. Implement `MIS-04` in P1, then the four remaining wave-1 probe plans and lab cases.
7. Make the finding path branch on runtime kind.
8. Add the live-lab end-to-end test and credential scanner; scan backups/exports too.
9. Run the full suite and the registry check; update the scorecard.
10. Start P3 session custody in parallel once P2 is green.

## 12. Assumptions and non-goals

- **Target independence.** No probe, host, path, selector, report template, or
  scheduling rule is designed around Linktree. Linktree is one authorized smoke target;
  the lab defines correctness and every capability must work against an arbitrary
  program.
- The researcher supplies and rotates sessions; Zetsu stores no credential.
- No auto-submission. Reports are drafts for human review.
- No destructive testing without an explicit, per-operation approval and rollback plan.
- No third-party enumeration or external intelligence without an approved service.
- The control plane remains local and deterministic; live execution is opt-in.
- Estimates assume one focused engineer and a working local lab; external credentials
  and program responses are outside the estimate.
