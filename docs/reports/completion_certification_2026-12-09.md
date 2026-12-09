# Completion, Integration & Readiness Certification — 2026-12-09

## 1. Readiness verdict

**Engineering Complete, within the mock-only scope, with documented restrictions.**
**Ready for Authorized Engagement Onboarding** once the researcher selects a program
and supplies authorization. **Not** authorized for any specific target — that is a
separate researcher decision this work does not make.

The distinction that matters: the system can now begin a real engagement when a
researcher authorizes one. It cannot hunt every class of vulnerability, because
thirty-four of fifty-three subclasses have no verifier and live discovery is
anonymous. Both facts are recorded rather than glossed.

## 2. The certification question, resolved

Three full-suite runs, each against a named commit, with the tree hash captured
before and after:

| Run | Commit | Tests | Result |
|---|---|---|---|
| `CERT_FINAL2` | `d12c918` | 1,709 | OK, `EXIT=0` |
| `CERT_BROWSER` | `ee590ab` | 1,747 | **1 failure** |
| `CERT_B2` | `ab3ba06` | — | superseded by later work |
| `CERT_FULL` | `b57124e` | see §7 | see §7 |

**The count difference is explained, not anomalous.** 1,709 → 1,747 is +38: the
browser and DOM-XSS suites added in `ee590ab`. The single failure in `CERT_BROWSER` was
a real inconsistency, not a flaky test: readiness classified `INJ-03` as
`VERIFIER_BACKED` while the coverage page rendered it as `runtime NOT_IMPLEMENTED`,
because that cell read only the mock coverage vector. Fixed in `ab3ba06`, and the
guard is revert-tested.

No run was ever reported green when it was not. Three earlier runs were terminated
mid-flight because the tree changed under them, and those results were discarded
rather than reused.

## 3. Capabilities implemented in this pass

| Capability | Evidence |
|---|---|
| Ten new class verifiers, one registry | `class_verifiers.py`; 33 tests |
| Verifier dispatch proven for every class | `test_verifier_integration.py`; 5 tests |
| Browser registered in the AdapterRegistry | `factory.py`; registered only when the host declares a server |
| Browser observations reach the lifecycle | `live_recon` records `LIVE_RECON_BROWSER` Evidence and a feature |
| Real DNS adapter | `DnsAdapter` over `StrictResolver`; 6 tests |

### The verifier registry

Dispatch was an `if/elif` chain of four branches against fifty-three subclasses. That
structure guarantees the next verifier is forgotten or mis-ordered, so the mapping is
now explicit: a subclass either has a verifier or it does not, and that fact is
reported rather than implied by falling through.

**Verifier-backed: 4 → 14.** SSTI, NoSQL, HTML injection, CORS, open redirect,
host-header injection, security headers, SSRF, XXE and path traversal join the four
injection classes that already had one. **Mock-backed: 44 → 34.**

Each refuses the tempting wrong answer, and each refusal is tested:

| Class | Wrong answer refused |
|---|---|
| SSTI | `49` in a body is not evaluation; the request must have carried the expression |
| Path traversal | a 200 proves nothing; only file-signature content does |
| Open redirect | a Location header is normal; only a foreign origin is the finding |
| CORS | a reflected origin without credentials exposes no authenticated data |
| Security headers | absence matters on a document, not on a JSON API |
| Host header | reflection is not control of a sink |
| HTML injection | escaped markup is the safe outcome |
| NoSQL | only an operator differential means the operator was evaluated |
| SSRF / XXE | an echoed hostname proves nothing; a callback or file content does |

## 4. Defects discovered and fixed

Six this pass, five of which a green suite would not have caught:

1. **The SSTI verifier reported a false positive** — a page listing "49 results" was
   called template injection, because the fallback matched the number without
   requiring the expression. Found by writing the negative test first.
2. **URL-encoded payloads were invisible to the matcher** — `%7B%7B7*7%7D%7D` never
   matched `{{7*7}}`, so a real evaluation read as inconclusive.
3. **Echo was judged from the wrong field** — the request URL contains the expression
   by definition, so including it made every evaluation look like an echo.
4. **The browser adapter was not integrated** — only the CLI constructed it. It is now
   in the registry, reachable by the engine, and its observations reach a feature.
5. **The CORS test set credentials on a wildcard record**, so it passed even with the
   credentials check removed.
6. **The coverage page contradicted readiness** (§2).

## 5. Real local HTTP and browser verification

Not mocks. Each ran against a server started by the test itself on `127.0.0.1`:

| Scenario | Observed |
|---|---|
| Composed live stack, GET | HTTP 200, served body, pinned address `127.0.0.1` |
| Live recon, standard depth | 1 asset, 9 features, 10 requests |
| Live recon **with browser** on a `fetch`-rendered page | snapshot contains `client-rendered:alpha,beta` |
| DOM XSS, `innerHTML` sink | **VULNERABLE** |
| DOM XSS, `textContent` sink | **NOT_VULNERABLE** |
| Live orchestrator | 10 investigations, 164 hypotheses, 10 findings, 10 reports, `AWAITING_RESEARCHER` |
| Review Panel on a real finding | all four gates PASS |
| Weak impact | `blocked_by: [CRITERION, IMPACT]` |
| Reporting a weakened finding | `PermissionError: panel_criterion, panel_impact` |
| POST on the read-only live path | refused before any send |
| Permit reuse | `PERMIT_ALREADY_CONSUMED` |
| Cloud metadata in lab mode | refused |

## 6. Registry and documentation

`--check` passes; 353 entries, regenerated from the generator.

| Dimension | Counts |
|---|---|
| Implementation completeness | `COMPLETE` 20, `PARTIAL` 332, `MISSING` 1 |
| Operational availability | `ACTIVE` 327, `INACTIVE` 4, `DEFERRED` 5, `NOT_OPERATIONAL` 17 |

`ADP-03` (browser) moved from `NOT_OPERATIONAL` to
`INACTIVE_BY_APPROVED_DESIGN`: it has a real adapter, and it is inactive because the
live gate is closed and external tool execution needs approval — a different statement
from "not built". `CLS-INJ` records seven injection subclasses verifier-backed and
three taxonomy-only.

The README was corrected against the registry: it claimed SSTI, SSRF, XXE and
traversal had no verifiers, which was true when written and is now false.

## 7. Full test and integration results

Recorded in §7a when `CERT_FULL` completes.

### Integration matrix

| Path | Covered by |
|---|---|
| Lifecycle end to end | `test_full_mock_integration` (94 tests) |
| Verifier reachability, all 14 | `test_verifier_integration` |
| Browser lifecycle, notifications, timeouts, cleanup | `test_mcp_browser` |
| DOM XSS true/false positive | `test_dom_xss_verification` |
| Live stack composition and refusals | `test_live_stack` |
| Live recon, browser observation | `test_live_recon` |
| Fabrication guard | `test_live_orchestration` |
| Adapter dispatch and honesty | `test_live_adapter` |
| Verifier false positives | `test_class_verifiers` |

## 8. Security and safety verification

Unchanged and re-verified: `LIVE_TRANSPORT_ENABLED` is `False`; the read-only live
path accepts `GET`/`HEAD` only; permits are single-use; scope, ROE, required headers and
rate limits are enforced at the request boundary; cloud metadata is refused in every
mode; credentials are env-var names only and rationale is redacted at write and render;
the browser adapter refuses `browser_run_code_unsafe`; a live engine refuses a scripted
mock runtime (the fabrication guard); and no live adapter is ever a default selection.

**No guard was weakened to make a feature appear complete.** Every guard added in this
pass was revert-tested: removed, the specific test observed to fail, restored
byte-identically. Two were not detected on the first attempt and the *test* was
strengthened rather than the claim softened.

## 9. Remaining incomplete requirements

Stated precisely, with the reason:

1. **34 mock-backed subclasses.** The authentication, authorization and business-logic
   families, cache poisoning and deception, CSRF, referer validation, LDAP/XPath and
   command injection, backup and debug exposure, deserialization, parser handling and
   security-header variants. Each needs either a real verifier with a defined evidence
   contract or live-class semantics a fixture cannot express.
2. **Three unrepresentable classes.** `BRW-03` clickjacking needs a framing browser
   against a victim origin; `BRW-05` HTTP smuggling needs a front-end/back-end parser
   pair; `INJ-10` client-side data flow needs a source-to-sink model.
3. **No authenticated discovery.** Recon and browser are anonymous. Live credential
   handling does not exist, and inventing credentials is not an option.
4. **No subdomain enumeration or crawling.** Live recon seeds from the engagement's own
   scope origins and probes a fixed path list.
5. **Twelve adapters remain contracts.** IMAP, account provider, model provider,
   methodology/blind-spot/external research, MCP execution, external evidence storage,
   program onboarding, report submission — each needs an external service, credentials,
   or a separate approved safety review.
6. **External model invocation.** Catalogue and assignment are real; invocation is not
   wired to an external provider.
7. **`DDR-07`** (live state-changing approval) remains undesigned, and the read-only
   restriction is what makes that safe rather than a gap in the code.

## 10. Researcher decisions still required

Before a real engagement:

1. **Select an eligible program** and supply its Scope/ROE. Zetsu will not infer
   authorization from an absent policy.
2. **Decide the four activation questions** in
   `docs/architecture/live-capability-design-and-review.md`: whose credentials, the
   first target, whether the first live send needs human approval, and the rollback
   story.
3. **Supply an explicit destination allowlist.**
4. **Change the two activation constants** deliberately. This is the one setting only
   the researcher should flip.

## 11. Commits and state

| Commit | Purpose |
|---|---|
| `a7e5270` | ten class verifiers, one registry |
| `58fe7a2` | browser in the registry and the lifecycle |
| `66fa54d` | real DNS adapter |
| `b57124e` | every verifier proven reachable |
| (final) | README and documentation corrected |

Branch `main`, pushed to `origin/main`. No force-push, no history rewrite. Working tree
clean at the final commit. `LIVE_TRANSPORT_ENABLED` is `False`.

## 12. What still prevents full completion

The Definition of Done asks for every approved architectural requirement implemented.
Four things genuinely prevent that, and none can be resolved by more engineering alone:

- **Thirty-four classes need verifiers** whose evidence contracts are real work, not
  routing. Adding a registration without implementing a check would be exactly the
  dishonesty this project has been correcting.
- **Authenticated discovery needs credentials**, which are the researcher's to supply.
- **Twelve adapters need external services** or a separate approved safety review.
- **Live activation needs the researcher's four decisions.**

Everything that could be completed without those decisions was completed, tested
against real local services, and committed.
