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
