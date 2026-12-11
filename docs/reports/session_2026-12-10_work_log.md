# Session work log — 2026-12-10

A durable record of what this session changed and what it found, so an interruption does
not cost the reasoning. Every claim here corresponds to a commit; the commit is the
authority if the two disagree.

## Commits

| Commit | Content |
|---|---|
| `07407bf` | Broker parent-death detection, demo production isolation, bounded launch links |
| `e08da28` | 3D investigation board, stream cursor and tail semantics |
| `bd1fd3e` | Merge **comparison** budget (separate from the proposal budget) |
| `87a8388` | Merge-queue test states the outcome, not the mechanism |
| `1395470` | README rewrite, `docs/README.md` index, documentation tests |
| `bda0353` | Footer states the real execution boundary |
| `bd6aa93` | `.gitignore` repair, this work log |
| `c25869b` | Two tests that encoded superseded contracts |
| `231a57b` | **48 verifiers: no vulnerability class decided by a fixture** |
| `cc087de` | Scope-gated subdomain enumeration with wildcard detection |
| `5669314` | Stale status claims corrected; links checked in all 88 docs |
| `02b93d9` | Host session list cached (state read was 6.5s) |
| `4435029` | One mechanism per cell on the coverage page |

## The largest change: no class is decided by a fixture

Thirty-two vulnerability subclasses were mock-backed. All thirty-two now have a
class-specific verifier, and readiness *derives* its list from the registry rather than
naming classes by hand — the hand-written list had already drifted, naming sixteen while
the registry held thirty-six.

The family shares a shape: each is a differential between two recorded authorization or
state conditions, and the recurring wrong answer is that a status code means success. A
login wall, an error page, a redirect target and a correctly-authorized admin all answer
200. Every verifier therefore asks for the specific observable instead, and returns
`INCONCLUSIVE` when the evidence cannot supply it.

Seven bugs in the first draft, each caught by writing the negative case first: a reset
token pattern that missed JSON, a credential comparison against a literal `user:pass`, a
step regex where `checkout` ate the prefix of `/checkout/step/3`, `\b` failing to bound a
hyphenated header, a parser regex that matched the *correct* validation message, `str(True)`
not matching JSON's lowercase `true`, and a login-marker list where `session` matched before
`login` so the rotation check compared the wrong two exchanges.

**What this does not claim.** No verifier has been exercised against a live target. They
decide from recorded evidence and are tested against constructed cases; a real engagement
is the next step and requires authorization this repository does not contain.

## Reconnaissance

Subdomain enumeration now runs, gated twice: by DEEP depth and by the rule being a
wildcard. Wildcard DNS is detected with a canary *before* the real pass, because a zone
that answers for a name which cannot exist makes every candidate resolve — forty fabricated
assets instead of one honest limitation. The wordlist is built in rather than a path to
SecLists, which would make the engine environment-dependent, and bounded at under a hundred
labels because an unbounded list is a scanner.

## Measured defects found in the browser, not in tests

| Symptom | Cause | Result |
|---|---|---|
| "state read failed" while the stream was live | `/api/state` took 6.5s, longer than the event interval | 133ms cold, 0.0ms warm |
| Board timeline filled to its 400-tick cap in 11s | stream sent no cursor, then started at rowid 0 | 4 ticks in 12s, the event rate |
| Labels an unreadable mass | every label drawn regardless of overlap | occupancy set, nearest-first |
| Selecting a node highlighted everything | unbounded reachability on a dense graph | two hops |
| "VERIFIER_BACKED · positive IMPLEMENTED_UNTESTED" | two mechanisms in one cell | one statement per cell |

## Defects found, and how

### Seventeen orphaned broker processes

Found by inspecting the machine, not the code: `ps` showed brokers aged up to two days.
The broker owns a generated Ed25519 private key and a Unix socket, and exited only on
SIGTERM, so a client that exited without calling `stop()` left it running forever.

Fixed with two mechanisms because they cover different cases: `PR_SET_PDEATHSIG` where the
kernel offers it, and a portable parent-pid check on each accept timeout. The listener
gained a timeout, without which the check would be unreachable — a blocking `accept` never
returns for an orphan. Measured: a broker now dies ~1s after its client exits. Sixteen
leaked processes reaped; the live demo's broker preserved.

### `zetsu web demo` could seed fabricated research into the production database

It shared `--data-dir` with every other command, defaulting to `~/.local/share/zetsu`. A
demo that writes synthetic findings where real research lives is contamination, and after
the fact the records are indistinguishable. Now defaults to an isolated directory and
refuses the production one with exit 2. Refused rather than warned: a warning on a
destructive command is a command that runs anyway.

### Single-use launch links broke ordinary browser behaviour

A prefetch, a double click, or a second tab consumed the only redemption and left the
researcher on a page telling them to start over. This happened during verification and
would have happened to any user. Now bounded multi-use: five redemptions within the same
TTL. The token exists to stop a process that scanned the port, and such a process does not
hold the token on its first attempt either.

### The board's event stream replayed the entire history

Two separate bugs, found by watching the timeline instead of the assertions:

1. The board's `EventSource` sent no cursor, so every reconnect replayed from rowid 0.
   Measured: 400 timeline ticks (the cap) in eleven seconds.
2. Even with a cursor, the *first* connection started at rowid 0. `/api/events` gained
   `after=latest` — start at the head. A live view that replays three days before showing
   anything current is a view of the past. After the fix: 4 ticks in 12 seconds, which is
   the event rate.

Also found: the `latest` branch used `engagement_id` before the line that assigns it, so
the stream closed immediately. Caught by the test, not by the browser.

### Merge comparison cost was unbounded even after bounding proposals

`merge_suggestion` runs once per candidate pair, and an ineligible pair never touches the
proposal budget — so an engagement where few pairs qualify still scans every pair. At 167
hypotheses that is 13,861 comparisons for at most 25 results. There are now two budgets,
and pairs are examined closest-first so the comparison budget is spent on plausible merges.

### `.gitignore` rules that silently did nothing

Git treats everything after a pattern as part of the pattern, so `.mypy_cache/  # cache`
ignores nothing while looking like it does. Verified with `git check-ignore` before and
after. The last six rules had never worked.

### A README link to a file that has never existed

The new documentation-link test caught a link to `LICENSE` immediately. There is no
license file, so the README section now says so rather than linking to nothing: all
rights reserved, and open-sourcing is the owner's decision to record.

## Tests that could not fail, and were rewritten

This is the recurring theme of the session and the reason several guards were unproven for
longer than they should have been.

1. **Stale `.pyc` shadowing.** Three revert-tests reported "NOT DETECTED" because compiled
   bytecode from an earlier `compileall` was imported instead of the edited source.
   `__pycache__` is now cleared before every revert-test.

2. **A tautological assertion.** The merge probe asserted
   `comparisons <= _MAX_MERGE_COMPARISONS`. Raising the constant raised the bound too, so
   the test passed in exactly the case it existed to catch. It now asserts a fixed
   proportion of all pairs.

3. **A fixture that could not reach the code under test.** The comparison guard cannot be
   exercised by a fixture where merges *are* found — the proposal budget stops the loop
   first at 325 comparisons. The test simulates an always-ineligible advisor, which is the
   case the guard exists for.

4. **Testing the wrong guard.** A `403` is emitted by both the origin check and the session
   check, so a status assertion could not tell them apart. The body says which fired.

5. **An environment-dependent test.** "No session is bound without a declared id" relied on
   `OPENCODE_SESSION_ID` being unset; it passed for the wrong reason when the variable
   happened to be present. The environment is now cleared explicitly.

## Verification

Every guard changed in this session was revert-tested and observed to fail the specific
test that covers it, then restored byte-identically:

| Guard | Test |
|---|---|
| Broker dies with its parent | `test_broker_lifecycle.ParentDeathTests` |
| Launch-link redemption bound | `LaunchLinkTests.test_a_launch_link_is_redeemable_a_bounded_number_of_times` |
| Launch-link expiry | `LaunchLinkTests.test_an_expired_link_is_refused` |
| Demo refuses production data dir | `DemoIsolationTests` |
| Comparison cost bounded | `MergeComparisonCostTests` |

Browser verification of the Dashboard was performed against a real running console with a
real lifecycle, not against fixtures: launch link redemption, live event stream, node
selection with backend detail, 3D orbit, filters, and the case board at 314 records /
699 relationships.

## Remaining, stated

- 32 of 53 vulnerability subclasses have no verifier. This is the largest gap and is not
  solvable by registry edits.
- No subdomain enumeration or authenticated discovery.
- Twelve adapters remain contracts; each needs an external service or an approved review.
- No OpenCode plugin for auto-launch; the link is printed and written to
  `console-link.txt` for a host to pick up.

---

## Live readiness pass — one authorized engagement, end to end

Commit `8d59dc9`. This section records what running Zetsu against one real Bugcrowd program
proved, what broke, and where the design deliberately stops. It supersedes the earlier
"no subdomain enumeration" note below: enumeration exists, is bounded, and is exercised.

### What Zetsu did by itself

Given one URL and no transcribed scope:

- Read the rendered program page through the host's own browser MCP server (a plain HTTP
  fetch returns a JavaScript shell with no scope, and the parser refuses to guess).
- Extracted 15 in-scope entries (including one wildcard), 6 exclusions, 3 unclassified
  hostnames, a 10,000 requests/hour limit and a safe-harbour statement.
- Drafted and reviewed the policy, then activated the engagement.
- Ran QUICK then DEEP read-only recon: 65 and 358 requests, 13 then 18 assets, 155 features,
  5 enumerated subdomains, 50 followed redirects, one timed-out host, 62 candidate names that
  did not resolve.

Every request was GET, through the reviewed policy and the engagement's scope. The policy's
own path carve-out fired on a real redirect (`/s/pricing` refused, the host allowed) and was
recorded as a refusal, not as a transport failure.

### Phase-by-phase

The task-driven pipeline was run against a **copy** of the live engagement, so a mock
artifact could not contaminate the authorized store:

| Stage | Tasks completed | Output |
|---|---|---|
| recon | 1 | live discovery |
| investigate | 46 | feature investigations |
| hypothesize | 46 | 135 hypotheses |
| plan | 46 | 27 usable plans |
| attempt | 46 | 27 attempts |
| execute | 46 | 0 findings; every attempt INCONCLUSIVE |
| verify | 45 | nothing to verify |
| review / critic / qualify / report / learn | 45 each | ran, no qualified claim |

Execution was refused at the dispatch point because the architecture's execution runtimes are
the deterministic mock ones; a scripted mock cannot answer for a real target. The run's
remaining 109 tasks per stage stayed QUEUED and are reported as queued, not skipped.

### Defects fixed (each measured before it was fixed)

1. `ExecutionEngine` defaulted to the mock egress broker, so the live path could not send.
2. A path-scoped policy exclusion was applied to the whole host; the inverse would have
   authorised a whole host from one path inclusion.
3. A redirect was treated as "nothing here", so every production host looked empty.
4. Any duplicate response header was refused; CDNs send `x-nextjs-prerender` twice.
5. One timeout poisoned the transport for every later host.
6. The transport allowlist could not express a wildcard, so enumerated names were unreachable.
7. A permit refusal left the operation `PREPARED` forever.
8. Recon reported refusals as transport faults and reused a stale reason across hosts.
9. A failed run stayed `RUNNING` with unattributed assets.
10. A second run reported the first run's discoveries as its own, and counted endpoints by
    counting features.
11. A changed page title created a second application for the same asset.
12. Fonts, images, css and webmanifest files were recorded as application features.
13. Enumeration recorded hosts and never requested them; excluded names were still marked
    in scope.
14. Live recon never produced the Recon Handoff the research loop consumes.
15. `/overview` returned 500 as soon as adaptive actions existed (argument shadowing).
16. The mock dashboard engine could fabricate findings for an engagement holding live assets.
17. The phase summary claimed "no external network request was made" during live recon.

### Stated limits

- Execution and verification remain mock-runtime capabilities. Live read-only probes per
  vulnerability class do not exist; the engine refuses the substitution rather than faking it.
- Client-rendered surface is observed only when a browser adapter is configured.
- No authenticated discovery. The non-login phase has no accounts, and none are fabricated.
- Three vulnerability classes remain not representable; 48 of 53 are verifier-backed.
- A mock verdict for an engagement with live-recon assets is refused, keyed on the provenance
  string live recon writes (`live recon observation`, `dns-enumeration:`), not on domain shape.

### Verification

343 targeted tests across recon, transport, sender, stack, resolver, program policy, policy
enforcement, CLI, adapters, browser adapter, onboarding, UI and orchestration passed. Each new
guard was revert-tested: path coverage, refusal ledger, failed-run state, enumeration policy,
static-link filter, seed canonicalisation, mock-on-live assets, banner rendering. The full
suite result is recorded in the final report of this session.

### Final live state, after the pipeline was bounded

The engagement was rebuilt on the final code and run to its natural stop. Records:

| Measure | Value |
|---|---|
| Assets / applications / features | 18 / 18 / 165 (canonical origins, no `:443` duplicates) |
| Feature investigations | 165 (every feature) |
| Hypotheses | 721 (621 READY_FOR_TESTING, 100 NEEDS_CONTEXT) |
| Test plans / attempts | 621 / 125 |
| Attempt results | 125 INCONCLUSIVE (mock runtime refused for live surface) |
| Findings / reports / verifications | 0 / 0 / 0 |
| Adaptive proposals | 125 revise, 25 split, 4 merge — bounded |
| Leads | 259 |
| Recon runs / handoffs / duplicates | 6 / 6 / 0 |
| Synthetic sessions | 0 |
| Mock evidence | 0 |
| Engagement state | AWAITING_RESEARCHER |

Researcher handoff: stop evidence names the live read-only pass (not "mock-only"); 100
context-blocked hypotheses; 721 unresolved and explicitly not disproven.

Defects fixed after the first phase pass:

- **Composite hypotheses were O(n^2).** `generate_composite_hypotheses` paired every feature
  with every other feature in an application. One live application with 76 features produced
  2,850 pairs; the engagement reached 3,987 hypotheses and 3,387 context-blocked rows. The
  review set is bounded at 25 candidates.
- **Split proposals were unbounded.** The evolution advisor proposed a split for every
  eligible hypothesis; one pass left 3,396 open proposals. Open split proposals are bounded
  at 25; resolving one frees a slot for the next.
- **One recon run produced two handoffs.** The engine and the orchestrator both built one;
  the service is now idempotent per `recon_run_id`.
- **A completed attempt stage could hide that it had no plan.** The stage returns the reason
  and the summary reports `unplanned_features` (40 on the final pass).
- **The stop reason said "mock-only" after a live pass.** It now reflects the live read-only
  transport and the execution boundary.

## 2026-12-11 — Rendered crawl, traffic hygiene, and RA02 scope classification

Final code commit: `0570d1f`. Full suite on that tree: **2,174 tests, OK (1 skipped),
0 failures** in 4,532 s. Architecture registry `--check`: **353 entries, valid**
(COMPLETE 20, PARTIAL 332, MISSING 1; runtime BLOCKED 1, DISABLED 14, LOCAL_REAL 207,
SYNTHETIC_OR_MOCK 131).

### Closed

- **RE07 — browser-driven crawl.** A configured browser adapter now crawls a bounded
  number of same-origin links found in the rendered DOM (Quick 1, Standard 4, Deep 8),
  breadth first. It strips fragments, excludes static payloads (images, fonts, media,
  archives, JSON/XML/text data, manifests, WASM), and skips obvious side-effect routes
  (`logout`, `signout`, `delete`, `revoke`, ...) including extension and query-action
  variants (`/delete.php`, `/index.php?action=logout`). Proven against real Playwright.
- **RE08 — observable traffic.** For a bounded number of requests, method, URL, status,
  request headers, response headers, and a capped response body are captured. Request
  bodies are never read. Redaction is content-based rather than frame-dependent: line
  headers (case-insensitive), obs-fold continuations, JSON header objects, JSON
  credential keys, query-string credentials, and the concrete cookie values the caller
  holds. It is applied to headers, bodies, URLs, the network listing, and console
  messages before Evidence. Browser page and traffic budgets are enforced run-wide.
- **RA02 — scope after discovery.** `classify_scope_status` is the single classifier for
  both the Policy Engine and live recon. Recon distinguishes `IN_SCOPE`,
  `OUT_OF_SCOPE`, and `SCOPE_UNRESOLVED`, cites the rule that decided the outcome, and
  records unresolved redirect targets in `scope_unresolved` without fetching them.
  Unresolved assets are not counted as out-of-scope origins.
- **Parser regression.** A quoted Playwright result followed by framed code is decoded
  whole (the failure that lost a crawl's `pages` array). Empty `pages` lists no longer
  hide top-level text; a quoted scalar followed by framed JSON no longer loses the JSON.
- **RW10** remains the advisory depth recommendation recorded with its reason.

### Review record

Two independent patch reviews were run and their findings resolved before commit:
quoted-frame parsing, parsing outside the exception guard, caller-payload mutation,
format-dependent redaction, unscrubbed bodies/URLs, per-origin budgets, empty-`pages`
fallback, side-effect filter gaps, and provenance citing an inclusion rule for an
exclusion outcome. The fixes were re-verified with targeted tests and the full suite.
A final narrow review approved the last two corrections: query action verbs now use the
same stem-prefix rule as paths, and quoted prose survives an unrelated trailing object.

### Remaining boundaries (not marked done)

- **EE02 live class runtimes.** The runtime categories and shared control interface
  exist, and `LiveHttpRuntime` sits behind the deny-by-default transport gate. Activating
  live class execution is an external-effect capability: `AGENTS.md` requires a separate
  safety review, explicit design, and enforcement tests before implementation. It was
  not activated, and attempts on live surface remain `INCONCLUSIVE` by design.
- **RA01 third-party enumeration.** Five local discovery sources are implemented (fixed
  surface paths, sitemap and sitemap indexes, same-origin crawl, DNS labels, SPA
  bundles). No third-party discovery service was added; that needs an approved egress
  service. RA01's "multiple appropriate approaches" is met without one.
- **Authenticated Linktree validation** was not re-run: the researcher-supplied session
  expired and was deleted. The engagement remains `AWAITING_RESEARCHER`; no credential
  was stored in state or Evidence.

## 2026-12-11 — Authenticated live validation and credential-scrub hardening

Final code commit for this pass: `cd7532b`. Full suite: **2,182 tests, OK (1 skipped),
0 failures** in 4,581 s.

### Authenticated live validation

A fresh researcher-supplied session was bound to `linktr.ee` and `www.linktr.ee` and
used for a Standard recon run with the browser adapter:

- 18 assets, 16 applications, 192 features, 80 read-only requests.
- The browser crawl parsed 3 rendered pages; the observation is marked
  `authenticated: true`.
- No new assets were invented; `scope_unresolved` was empty.
- The session file was owner-only, outside the repository, and was removed after the
  run. State and Evidence contain no new session values.

### Security incident: raw browser frame stored on parse failure

The first authenticated run (before the parser fix) hit rendered text containing raw
newlines. The frame decoder invalidated the crawl JSON, and the adapter fell back to the
raw tool result, which includes the generated cookie-injection code. Three immutable
evidence records from that run contain session values:

- `534df02a-1152-4633-9355-416d2f545674`
- `6ae85444-c8f1-469d-aa76-0059fd11cbf8`
- `a0c61436-cf78-4d53-a7cc-df968acbec42`

The second authenticated run, after the fix, produced 3 parsed pages and no new leaks
across the recent evidence records. The records are encrypted at rest and the evidence
store is intentionally create-only, so they were not rewritten. The supplied session
must be revoked/rotated; it was also disclosed in the operator conversation.

Fixes in `cd7532b`: structured JSON keeps its escapes; a failed parse stores a marker,
never the raw frame; session values are collected as canonical raw/decoded/encoded
variants with scheme-stripped tokens and unquoted cookies; short benign cookies are not
over-redacted; dynamic `Set-Cookie` values are included; every browser and HTTP evidence
field is scrubbed before storage.

### EE02 authorization

The researcher approved the four recommended live-capability defaults (unauthenticated
first, self-owned first target, human approval on the first request, existing
kill-switch/no-replay rollback), recorded in
`docs/architecture/live-capability-design-and-review.md` section 8. Live class-runtime
implementation still needs the self-owned target and the orchestrator/probe-contract
wiring; the mock runtime remains the default.

## 2026-12-11 — First live hunting loop and five wave-1 classes

Final code commit: `fca9024`. Full suite: **2,198 tests, OK (1 skipped), 0 failures** in
7,795 s. Registry: 353 entries, valid.

### What now works end to end

- A live-class hypothesis is generated for live HTML document endpoints, then a
  hypothesis/attempt-bound service loads the scope, feature, plan, application, and
  asset from stored records; the scope is never a caller argument.
- The service executes only GET/HEAD for the enabled subclass, through the policy
  gateway, scope validation, permit, and transport. The endpoint must be recorded on
  the feature's own Evidence; the application/origin come from the feature.
- The registered class verifier decides the verdict. Five classes are live-capable:
  MIS-04 security headers, MIS-02 debug exposure, MIS-05 backup exposure, BRW-02 CORS,
  BRW-04 open redirect.
- A vulnerable exchange produces `SUPPORTED`, two Evidence records, a real finding
  (registry-derived class and impact, no "Simulated"), an independent verification, and
  a `CONFIRMED` hypothesis.
- `run_live_class_sweep` executes the live-class hypotheses the standard one-per-feature
  pipeline leaves unattempted, bounded per feature and per run; it refuses a mock engine.
- Live-class Evidence is a projection, not a raw exchange: safe header allowlists,
  marker-only debug bodies, and hash/size-only backup bodies. MIS-05 stores
  `[backup body omitted: N bytes, sha256 …]`; a plaintext `DB_PASSWORD` never appears.
- The local lab carries isolated secure/insecure variants; the end-to-end test proves
  five real findings from one live run on it.

### Review record

The live path was reviewed in multiple narrow rounds. Final approvals covered the
exact live-class identity and hypothesis/attempt binding, registry-derived finding
metadata, terminal hypothesis promotion, projected evidence, and the wave-1 probe
mechanism. Blocking findings resolved included caller-controlled scope/application/
origin, raw browser frames, credential-bearing headers/bodies, and the one-hypothesis-
per-feature gap (the sweep).

### Remaining (not marked done)

- **P3 sessions/auth/IDOR**: persistent live session custody, two identities/tenants,
  AUTH-01/05, AZ-01/02/04/06, MIS-06.
- **P4 inert payload classes**: INJ-05/07/09, BRW-06/07/08, SRF-03; generic path/parameter
  discovery to replace the lab path seeds.
- **P5 state-changing classes**: AUTH-03/04/06/07, AZ-03/05, BL-01..06, BRW-01; approval
  executor, rollback/reset verification, kill-switch behavior.
- **P6 live finding/report path**: report draft and authorized-target validation; the
  finding path is proven on the lab, not yet on Linktree.
- **P7 hardening**: soak, fuzz, CLI live-hunt entry point, external adapters only with
  review.
- **Security incident**: the three pre-fix evidence records still contain session
  values; the supplied session must be revoked/rotated. No new leaks were observed.
