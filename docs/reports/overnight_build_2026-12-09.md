# Overnight Build, Integration & Verification — 2026-12-09

## 1. What this session implemented

Five capabilities that existed as contracts, taxonomy entries, or disconnected parts
are now real, integrated, and verified against live local services.

| Capability | Before | Now |
|---|---|---|
| Composed live stack | every part tested alone; nothing assembled them | `live_stack.build_live_stack` composes and refuses safely |
| Live reconnaissance | `ReconEngine` iterated a fixture registry | `LiveReconEngine` discovers from real responses through the Execution Engine |
| Live orchestrator | mock-only in practice | the real orchestrator drives live recon and the full lifecycle |
| Target-HTTP adapter | contract, `DISABLED` | `LiveTargetHttpAdapter` dispatches over the composed stack |
| Reflected-XSS verification | taxonomy-only | real verifier, wired into claim verification |
| SQL-injection verification | taxonomy-only | boolean-differential verifier |
| Credential handling | cookies persisted in Evidence | redacted at the execution boundary |
| Live entry point | none: library code only | `zetsu live status` and `zetsu live recon` |

## 2. Defects discovered and fixed

None of these were test failures. The suite was green before and after; each was
found by making the system actually run against something.

### 2.1 Response credentials were persisted in Evidence (security)

The execution engine stored the exchange it received, and a live response routinely
sets a session cookie. That put a working credential into local Evidence and every
export of it. `_redact_exchange_headers` strips credential-bearing request and
response headers from the **stored** record only; the in-process exchange is untouched.

### 2.2 Fabricated vulnerability findings (correctness, severe)

Driving the orchestrator with live recon produced eleven findings titled
"Simulated broken_access_control in Robots policy" — REPORTABLE — from a `200 OK` on
`/robots.txt`. The orchestrator requested `runtime_key="access_control"`, a scripted
mock class runtime answered with a configured boundary failure, and the pipeline
recorded it as a vulnerability that would have reached a report.

The execution engine now refuses to dispatch a scripted mock runtime when its own
default runtime is not a mock. Revert-tested end to end: four fabricated findings with
the guard removed, zero with it.

### 2.3 A policy listing a bare IP authorised nothing (correctness)

`_HOST_LINE` required a TLD and `_CIDR_LINE` required a prefix, so an IP-scoped
program parsed to *no in-scope asset* and review refused it with "authorises nothing".
`permits()` then skipped every IP-shaped entry when matching, so even a parsed IP
could never match itself. IP entries now parse and match exactly; CIDR matches by
containment.

### 2.4 Live recon produced no plannable endpoints (disconnection)

Live recon recorded no `endpoints` array, so every hypothesis had no executable
endpoint and the planner refused it as imprecise — correctly, and permanently. Each
observed path is now an endpoint with only the methods that answered, and an `UNKNOWN`
function class rather than a guess.

### 2.5 SQL injection needs a differential, not a response

A single response cannot prove SQL injection: an error page or a returned row may be
ordinary behaviour. The verifier compares a baseline against a true and a false
predicate, plus a control. Two tempting positives are refused: a control that matches
the true predicate means the endpoint reacts to the quote rather than evaluating a
predicate, and a baseline that already matches one polarity means the difference may
be the value rather than the predicate.

It sends nothing destructive -- no `UNION` extraction, no `SLEEP`, no write. A
time-based payload proves injection by delaying a shared resource, which is a
denial-of-service risk on a live target.

### 2.6 The live path had no entry point

`live_stack` and `LiveReconEngine` were reachable only from tests. A grep for
production callers returned nothing: the capability was implemented, verified, and
impossible to invoke through the CLI or dashboard. `zetsu live status` and
`zetsu live recon` close that.

Driving the command then produced a second real defect: every request failed with
"Broker authorization unavailable; dispatch failed closed". The broker is a separate
process that isolates *mock* dispatch at OS level; the live path has its own
equivalent authority in the permit issuer plus the transport's effect-boundary
checks. Requiring the broker made the whole live path unreachable.
`build_live_execution_engine` states `broker_required=False` at the one place that
knows a stricter authority is present.

### 2.7 Three copies of the mock-classification rule, already disagreeing

`is_mock_runtime` appeared three times with hand-written class tuples: one listed six
runtimes and two listed four. `MockAccessControlRuntime`, `MockBusinessLogicRuntime`
and `MockFileHandlingRuntime` were therefore labelled `MOCK_*` on the success path and
`RUNTIME_*` on the cancel and error paths — a fabricated exchange recorded as though
it were real. A `startswith("Mock")` fallback masked the drift, so the behaviour was
accidentally correct while the code asserted two different things.

There is one definition now, structural rather than a name list: anything deriving
from `MockRuntime` is a scripted mock, and the three standalone runtimes are declared
with a test that fails if the declaration and the hierarchy disagree.

### 2.8 The XSS verifier inspected nothing

The verifier read a mapping key that `map_attempt_evidence` does not produce. The
mapping provides `baseline`, `alternate`, `control` and `mapped`; the verifier read
`control` plus a non-existent `positive`, so it only ever looked at the control
exchange and never at the reflection it exists to judge.

Fixing the key names exposed a second error in the same loop: those keys hold *lists*
of exchanges, not single records, so a dict-only check skipped all of them.

**The tests passed while the verifier inspected nothing**, because the test helper
built its mapping with a key that matched the bug. The helper now uses the real shape
and the fix is verified against a mapping produced by the production code path.

### 2.9 Smaller defects found while building

- `ModelRegistry(models=[])` was silently replaced by the mock defaults (a caller
  could not express "no models").
- The gateway's provider loop shadowed its own `provider` parameter, recording a model
  inconsistent with the one requested.
- `::1` was rejected by the reserved check before the loopback check in lab mode.
- `_origin_of` dropped the port, so two services on one host compared equal.
- The injection verifier tested the body for `<` before reading the content type, so
  a JSON reflection was reported as vulnerable.
- The sitemap was parsed from the root document rather than the sitemap, so deep depth
  behaved identically to standard depth.
- Seeds were read from a non-existent `ScopeRule.value` attribute.

## 3. Live capability: what was activated, and how it was tested

`LIVE_TRANSPORT_ENABLED` remains **False** in the source tree. Live mode was enabled
**only inside test modules and probe scripts**, for their duration, and restored
afterwards. No production default was changed.

Every live test target was a `127.0.0.1` server started by the test itself. No request
left this machine, no external target was contacted, and no real credential was used.

Local-lab mode (`allow_private_addresses`) admits loopback and RFC 1918 so the live
path can be exercised at all. It is an explicit argument, visible in a diff, and it
does **not** relax cloud metadata, link-local, multicast, reserved, this-network,
documentation, benchmark, shared or 6to4 ranges — those stay refused in every mode.

## 3a. Defects the tests did not catch, and why

Four defects in this session were **invisible to the suite while it was green**:

| Defect | Why the tests missed it |
|---|---|
| XSS verifier inspected no exchange | the test helper built a mapping with the same wrong key |
| Three `is_mock_runtime` copies disagreed | a `startswith("Mock")` fallback masked the difference |
| `VERIFIER_BACKED` broke three tests | the classification rule was copied into four places |
| Volatile-field stripping untested | three successive test versions passed with the rule removed |

Each was found by reading the code against its contract, or by the full suite after a
change that should have been local. That is the argument for the revert-test
discipline this session used: a guard that no test detects is a guard that will be
deleted by the next refactor without anyone noticing.

## 4. Tests and results

### New suites

| Suite | Tests | What it proves |
|---|---|---|
| `test_live_stack.py` | 12 | the stack composes; a real request returns the served body; POST, out-of-scope, metadata, unreviewed policy and permit reuse refused |
| `test_live_recon.py` | 14 | discovery from real responses; gated paths recorded as gated; absent paths not recorded; no cookie in Evidence; never a state-changing request |
| `test_live_orchestration.py` | 7 | the orchestrator runs on live recon; **no fabricated findings** |
| `test_live_adapter.py` | 9 | real dispatch, honest `external_effect`, never the default, engagement mismatch refused |
| `test_injection_verification.py` | 26 | reflection, escaping, executing context, JSON and 5xx inconclusive; withholds but never grants |
| `test_sql_verification.py` | 13 | differential verdicts; control and baseline-polarity positives refused; volatile fields ignored |

### Final certification

**1,709 tests, 0 failures, `EXIT=0`** against `d12c918`. The commit did not change
during the run; the only working-tree difference before and after was this report
being written, and `git diff d12c918..HEAD -- src/ tests/` confirms source and tests
are byte-identical to the certified commit.

### Suites re-run

`test_full_mock_integration` **94 tests, OK** · `test_operations` **64, OK** ·
`test_live_transport`/`resolver`/`sender`/`runtime`/`permit_issuer` **220, OK** ·
`test_phase2_web_security` **19, OK** · registry **12, OK**

### Revert-tested guards

Every guard added in this session was removed, the specific test observed to fail, and
the file restored byte-identically. Two were **not detected on the first attempt** and
the tests were strengthened rather than the claim weakened:

- the mock-destination guard needed both its checks removed (defense in depth);
- the `confirmed_by_class` guard was only tested at the helper, not the call site;
- the fabrication guard's lifecycle test attached an engine with no runtimes dict, so
  `runtime_key` was ignored rather than refused — the test now reproduces the real
  configuration and fails with four fabricated findings when the guard is removed.

## 5. Architecture and registry

`operational_availability` continues to answer availability separately from
completeness. ADP-01's recorded reason now names the composed stack and the adapter
with their tests. CLS-INJ records that reflected and stored XSS are verifier-backed
while the other injection subclasses remain taxonomy-only. Registry regenerated from
its generator; `--check` passes; 353 entries.

## 6. What remains incomplete

Stated without softening:

1. **Five of ten injection subclasses are only mock-backed** (`INJ-05` to `INJ-09`:
   SSTI, LDAP/XPath, command injection, HTML injection, client-side data flow), and
   two are declared unrepresentable without a browser engine (`INJ-03` DOM XSS,
   `INJ-10` client-side data flow). Three are verifier-backed: `INJ-01`, `INJ-02`,
   `INJ-04`. The whole `BRW` family remains taxonomy-only.
2. **No browser engine.** DOM XSS, clickjacking, and client-side data-flow cannot be
   verified without one, and a server-side verifier cannot substitute.
3. **No live authentication.** Live recon is anonymous-only; authenticated surfaces
   are not discovered.
4. **Eleven adapters** still have contracts and typed refusals only: DNS, browser,
   IMAP, account provider, model provider, methodology/blind-spot/external research,
   MCP, external evidence storage, program onboarding, report submission.
5. **No subdomain enumeration or wordlist crawl.** Live recon seeds from the
   engagement's own scope origins and probes a fixed path list.
6. **State-changing live operations remain impossible by design**: `GET`/`HEAD` only,
   and DDR-07's approval model is not designed.
7. **Live mode is not activated** in the shipped configuration.

## 6a. Delivery

| Commit | Purpose |
|---|---|
| `bb168ec` | compose the live stack; local live integration |
| `1255731` | live reconnaissance engine; credential redaction |
| `6d71a5c` | reflected-XSS verifier |
| `5e7da99` | wire the verifier into claim verification |
| `d121e33` | live recon drives the orchestrator; no fabricated findings |
| `70c5c3d` | real target-HTTP adapter |
| `49f5a5d` | SQL-injection differential verifier |
| `b79f9bc` | remove the duplicated classification rule the suite caught |
| `1057608` | live CLI entry point; unify mock classification |
| `04d8213` | read the exchange mapping the verifier is given |
| `d12c918` | dispatch SQL claims to the differential |

Branch `main`, pushed to `origin/main`. No force-push, no history rewrite, no
destructive checkout. Each commit was scanned for credential-shaped strings before
being committed; none were present, and no runtime state or Evidence is tracked.

## 7. Readiness verdict

**READY WITH DOCUMENTED RESTRICTIONS**, with one material change from the previous
sweep: the read-only live path is no longer a set of parts. It composes, it
reconnoitres a real host, it drives the real orchestrator, it exposes a real adapter,
it has a CLI entry point, and it does not fabricate findings.

The most consequential result of this session is not a feature. It is that three of
the defects found were cases where **a component existed, was tested, and was not
connected to anything** -- the live stack, the XSS verifier's exchange mapping, and
the SQL verifier's registration. Each looked complete in isolation. A capability that
nothing calls is not a capability, and the registry should stop recording it as one:
the honest classification for library code with no entry point is `NOT_OPERATIONAL`,
and that is now what the adapter and CLI work closed.

It is still not ready to hunt a real target, because reconnaissance is anonymous and
bounded, nine injection subclasses have no verifier, no browser engine exists, and
eleven adapters are contracts. Those are the next stage's work.

## 8. Recommended next priorities

1. **A browser engine adapter** — unblocks DOM XSS, clickjacking, client-side flows,
   and is a prerequisite for several `BRW` classes.
2. **The remaining injection verifiers** — SQLi and SSTI are the highest-value and
   share the marker/reflection pattern already built.
3. **Live authentication** — account and session management against a program's own
   login, which also unlocks the authenticated surfaces most programs care about.
4. **Subdomain enumeration** under an explicit wildcard scope rule, as its own
   capability with its own budget.
5. **The safety review for activation** — the four researcher decisions in
   `docs/architecture/live-capability-design-and-review.md` are still open, and they
   are the only thing between this code and a live send.
