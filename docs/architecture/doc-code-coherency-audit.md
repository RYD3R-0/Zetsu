# Doc/code coherency audit

**Audit date:** 2026-12-06, Europe/Bucharest. The snapshot was frozen at **23:43:48**.
**Tree:** commit `75c877d` plus the uncommitted and untracked working-tree changes present at that time.
**Scope:** the eight documents named in the audit request.
**Mode:** read-only. No existing file was edited. No full test suite was run. Evidence is code reading, short CLI probes, parsing the registry and matrix, test-function counts, and the previously completed full mock demo in `/tmp/zetsu-audit-demo`.

## 0. Snapshot and method

### 0.1 Concurrent edits

The audited documents were being edited while this audit ran. Several contradictions present in an earlier snapshot were corrected before the snapshot below; the documents themselves now say so (for example `docs/architecture/phase18-progress-and-limitations.md:344-345`, `:350-351`, `:361-364`; `docs/architecture/technique-learning-and-trust-boundary.md:41-44`; `docs/testing/defect-registry.md:772-786`).

This report describes **only the 23:43:48 snapshot**. Findings that no longer reproduce are listed in Appendix D rather than in the contradictions table. A frozen copy with hashes is in `/tmp/opencode/docaudit-snapshot/`.

### 0.2 Snapshot hashes

Line numbers in this report refer to these versions.

| Document | Lines | SHA-256 |
|---|---:|---|
| `docs/architecture/phase18-progress-and-limitations.md` | 370 | `0280f64f4c7f80da1406825a1cfb3e2fdd8e430ee2a64e410792b97663fa0e8b` |
| `docs/architecture/remaining-work-analysis.md` | 61 | `36057ffea3cd30aa36044d80048dfd75be6839dca54e406775fedda42ced0e35` |
| `docs/architecture/build-target-and-completion-criteria.md` | 85 | `26c026147101fa113befb56d21096063fa463ee947959548a165d4c48f2ba823` |
| `docs/architecture/integration-surfaces.md` | 69 | `a3e7f73c71639e3b3b6b47d18024655a1afb4b671243e72e825ba01c1bad1b0e` |
| `docs/architecture/technique-learning-and-trust-boundary.md` | 97 | `5278f758e5720db84ba9affb94d7e7ab8b3647014e5db3efff4a60a8dba402bf` |
| `docs/architecture/feature-implementation-matrix.md` | 288 | `316b3ff29788e3b0db9b3ef0794c4119e7845630b9ab608f4e467e21976bb209` |
| `docs/testing/defect-registry.md` | 1,436 | `04cefdd77a30faae7926fa05f3f13faf7ff60bd21afcabc56abbac1eab9fe270` |
| `README.md` | 181 | `1d1d23ac1ba216454fc73321a0131449211bd7bdd556350e14da99f1756a38cf` |

The four "current state" notes (`phase18`, `remaining-work`, `build-target`, `integration-surfaces`) and `technique-learning` are untracked (`??`) at this tree. The registry is the canonical requirement inventory (`docs/architecture/feature-implementation-matrix.md:3-9`).

### 0.3 Verdict vocabulary

- **WRONG** — the statement does not match current code.
- **IMPRECISE** — defensible only in a narrower scope than the wording implies, or an incomplete enumeration.
- **UNFALSIFIABLE** — no acceptance criterion is stated.
- **UNVERIFIED** — a measurement not reproducible from the current tree, or a claim with no stated method.
- **Severity:** `MISLEADING`, `UNDERSTATED`, or `STALE`, as requested.

### 0.4 What was checked

Full reads of all eight documents; code inspection of the referenced modules; parse of all 353 registry entries and all 263 feature-matrix data rows; test-function counts; CLI probes for `zetsu web` and `engagement create`; a pre-fix class-readiness import; and the measured full mock demo. Commands are in Appendix C.

## 1. Contradictions

### 1.1 Material contradictions

| ID | Document:line | Verbatim claim | What the code does | Code evidence | Severity |
|---|---|---|---|---|---|
| C-01 | `docs/architecture/phase18-progress-and-limitations.md:366-369` | "`ClassReadinessRegistry._taxonomy_ids()` previously fell back to `set(_SUPPORTED)`, conflating \"supported\" with \"registered\". Five valid taxonomy classes (INJ-03, INJ-10, BRW-03, BRW-05, MIS-01) raised `UnknownVulnerabilityClass` when no store was attached." | Only **four** classes raise: INJ-03, INJ-10, BRW-03, BRW-05. `MIS-01` is a literal `_SUPPORTED` key and resolves as `OBSERVATION_ONLY`; importing the pre-fix HEAD module confirms `status("MIS-01")` succeeds while `status("INJ-03")` raises. The same document says the opposite three lines earlier: "`MIS-01` is **not** one of the classes that \"raise\"" (`:363-364`). | `src/research_core/class_readiness.py:22`, `:210`, `:329-345`; HEAD probe in Appendix C | MISLEADING |
| C-02 | `docs/architecture/remaining-work-analysis.md:57-59` | "308 entries suppress their real state behind a shared string. ... Populating those 308 is" | The registry now has **305** placeholder entries, and the same document says so at `:11`. The 308 in the closing section is both stale and internally inconsistent. | Registry measurement; `src/research_core/architecture_registry.py:1015-1017` | STALE |
| C-03 | `docs/architecture/remaining-work-analysis.md:19-40` | "## The 30 specific items" followed by 13 adapters, 10 class-runtime entries, and 4 researcher-owned decisions | The heading and the conclusion (`:16`, `:44`) say 30, but the enumerated buckets sum to **27**. The three omissions are `D07`, `D11`, and `D12`, all of which now carry specific `remaining_work` text. | Registry `remaining_work` for `D07` (`architecture-requirement-registry.json:1895`), `D11` (`:2011`), `D12` (`:2045`) | UNDERSTATED |
| C-04 | `docs/architecture/feature-implementation-matrix.md:282` | "\| ADR-003 \| Local SQLite state and separate artifact directory \| PARTIALLY_IMPLEMENTED \| Partial \| Partially integrated \| ... \|" | The canonical registry records ADR-003 as `COMPLETE` / `LOCAL_REAL_IMPLEMENTATION`. ADR rows are skipped by the matrix parser, so the `--check` path can never detect the divergence. Caveat: the registry's ADR completeness is assigned by construction (`architecture_registry.py:915`), so neither side is evidence-derived. | `docs/architecture/architecture-requirement-registry.json:812-822`; `src/research_core/architecture_registry.py:884-885`, `:915` | STALE |
| C-05 | `docs/architecture/feature-implementation-matrix.md:280` | "... `test_cli_full_demo_runs_complete_mock_pipeline`; `test_operations.py` \| technology-decisions.md; pyproject.toml; src/research_core \|" | `test_operations.py` is a **module name**, not a test function. The project now has a test that forbids module-style test tokens (`tests/test_phase10_audit.py:59-66`), but it checks only registry entries; the matrix's ADR cell is never validated. | `tests/test_phase10_audit.py:59-66`; `src/research_core/architecture_registry.py:1110`; `tests/test_operations.py` | UNDERSTATED |
| C-06 | `docs/architecture/build-target-and-completion-criteria.md:55-57` | "6. **Uncertain-effect reconciliation.** A crash between dispatch and result leaves a visible `RECOVERY_REQUIRED` record; never blindly retried. Status: not built." | The mock operation store has exactly this reconciliation: `RecoveryService.recover_started_operations` scans `STARTED` operations, transitions them to `RECOVERY_REQUIRED` with `replay_permitted: False`, and is asserted in two test files. What is missing is the live transport's durable record (`phase18:124-125`). The status should distinguish mock from live, as items 4 and 5 now do. | `src/research_core/recovery.py:21-46`; `tests/test_operations.py:319-330`; `tests/test_full_mock_integration.py:2164-2175`; `phase18:124-125` | UNDERSTATED |
| C-07 | `docs/architecture/feature-implementation-matrix.md:113` | "\| RA07 \| DNS and IP Resolution \| PARTIALLY_IMPLEMENTED \| Partial \| Partially integrated \| ... \| discovery.py static fixture resolver; no DNS \|" | `discovery.py` does use a static fixture resolver, but a real resolver implementation now exists: `StrictResolver` performs `socket.getaddrinfo` and address policy (`live_resolver.py:175-240`, 41 tests); `resolve_and_validate` pins (`live_transport.py:586`). It is unwired, not absent. The matrix declares itself a historical base-row view (`:7-9`), which mitigates but does not remove the confusion: the cell states "no DNS" as a current fact, the same claim `README.md:143` was corrected for. | `src/research_core/live_resolver.py:175`, `:237`; `src/research_core/live_transport.py:586`; `src/research_core/discovery.py:20-24` | UNDERSTATED |
| C-08 | `docs/architecture/feature-implementation-matrix.md:117` | "\| RA11 \| Researcher Identity, Aliases, and Test-Account Mailbox Integration \| PARTIALLY_IMPLEMENTED \| ... \| identity.py signed local approver; no mailbox/aliases \|" | `mailbox.py` implements `ResearcherIdentityService.add_alias` (`:112`) and `SyntheticMailbox` (`:58`), and the factory constructs the mailbox (`factory.py:163`). The row's "no mailbox/aliases" is stale; the remaining gap is live IMAP, not the absence of the alias/mailbox model. Historical-scope caveat as C-07. | `src/research_core/mailbox.py:58`, `:112`; `src/research_core/factory.py:163` | UNDERSTATED |
| C-09 | `docs/testing/defect-registry.md:1382-1391` | "- **Still free text (reproduced with a nonsense value):** `add_asset.scope_status` and `eligibility`, ... `complete_test_attempt.result`, ... `set_evidence_lifecycle.state` (and it accepts a cross-engagement `engagement_id`), ..." | All four named fields are now guarded: `add_asset` rejects unknown scope status/eligibility, `complete_test_attempt` rejects an unknown result, and `set_evidence_lifecycle` rejects an unknown state and verifies that the Evidence belongs to the supplied `engagement_id`. The entry's table status says "Partially fixed, enumerated", so the body list is stale for those items. | `src/research_core/research_store.py:330-332`, `:2038`, `:4927`, `:4933-4940`; probe in Appendix C | STALE |

### 1.2 Imprecise or minor

- `docs/architecture/feature-implementation-matrix.md:11`: "Total decision IDs: **254**." The table contains **263** data rows (254 base + 9 ADR), and the registry has 353 entries. The intro at `:7-9` correctly scopes 254 to base IDs; "Total" does not.
- `docs/architecture/remaining-work-analysis.md:38-40`: "`DDR-07` is the state-changing approval model, which blocks any live mutating operation." The mock-scope model is implemented; DDR-07 is specifically the **live** model (`build-target:49-54`). "The state-changing approval model" overstates what is deferred.
- `docs/architecture/build-target-and-completion-criteria.md:58-60`: item 7's "Status: in progress" has no done criterion or class list; marked unfalsifiable in Appendix B.
- `docs/architecture/phase18-progress-and-limitations.md:133-145`: "Eight playbooks required capabilities ... Two of those ... unblocked" and "Six playbooks correctly stay blocked" hold only if read as **sourced** playbooks. At the time of the capability work, 10 playbook versions required an undeclared capability: those 8 sourced ones plus two legacy class playbooks (`PB-BRW-02-CORS-CREDENTIALED-READ`, `PB-INJ-01-REFLECTED-CONTEXT`) blocked on `browser_context`. Today the seeded DB still has 8 blocked (the six sourced plus those two legacy ones). The unqualified noun understates the total by two; it is imprecise, not wrong, for the sourced subset.
- `docs/testing/defect-registry.md:1252-1255`: "`tests/test_report_readiness_fail_closed.py` (5 tests: unreviewed is not ready, a material objection blocks it, and a reviewed finding with no objection is ready, so the fix does not simply block everything)." The count (5) matches the file, but the parenthetical enumerates only three of the five tests. The two added with DEF-057 are named in DEF-057 itself.
- `README.md:48` and `README.md:55`: "Cooperative cancellation during a running local mock operation." is duplicated in the Phase 6 changelog. Editorial only.

## 2. Stale defect/limitation entries

The earlier stale limitation block in `docs/testing/defect-registry.md` has been corrected in this snapshot. It now matches the code:

- Checkpoint restore restores task-attempt history and `scheduler_rate_events`, and the bullet says so (`defect-registry.md:772-776`; code `checkpoint.py:131`, `:357-370`, `:394-405`).
- In-flight cancellation is described as cooperative, with hard mid-effect interruption still open (`defect-registry.md:777-781`; code `execution.py:888-905`, `:990-992`; `tests/test_phase6_integration.py:191-245`).
- Scheduler time-window history is now described as restored (`defect-registry.md:784-786`; code `checkpoint.py:394-405`).
- The defect index now has **62 rows** and the document has **62 sections** (61 numbered + `DEF-P5-01`); the table-to-section diff is empty.
- Test counts now match: DEF-053 28 (`:1138`), DEF-054 13 (`:1180`), DEF-056 5 (`:1252`).

One limitation-like status remains stale: build-target item 6 (C-06). One defect-entry list remains stale: DEF-060's "still free text" list includes four fields that are now guarded (C-09). `defect-registry.md:789-790` ("External providers, live DNS/Browser ... are not available under Mock-Only") is **not** stale: the resolver exists but is deliberately unavailable to the product path.

## 3. Numbers that no longer hold

| # | Document:line | Document value | Real value | Method |
|---|---|---|---|---|
| N-01 | `phase18:367-368` | five taxonomy classes raised | four: INJ-03, INJ-10, BRW-03, BRW-05 | import the pre-fix module; call `status()` |
| N-02 | `remaining-work:57`, `:59` | 308 placeholder entries | 305 | exact placeholder substring over 353 registry entries |
| N-03 | `remaining-work:19-40` | 30 specific items | 30 in the registry, but only 27 enumerated; `D07`, `D11`, `D12` omitted | registry `remaining_work` values |
| N-04 | `feature-implementation-matrix:11` | 254 "Total" decision IDs | 263 table data rows; 353 registry entries | parse all rows |
| N-05 | `defect-registry:1252` | "(5 tests:" followed by three descriptions | 5 tests in the file; 3 described | `grep -c "    def test_"` |

### 3.1 Numbers that now hold

These were re-measured and match the documents:

- `phase18:16-17`: 40 authored drafts, union 43 of 53 classes.
- `phase18:28-30`: current registry has 17 `COMPLETE` (14 ADRs + `MOCK-01/02/03`).
- `phase18:63`, `:109`: 55 live-transport tests, 19 live-runtime tests.
- `phase18:160-161`: 25 `reasons.append` sites, 3 `_split_authority` issue strings, 30 distinct reason strings from 38 inputs.
- `phase18:286-288`: 157 gaps = 74 `HYPOTHESIS_NEEDS_CONTEXT` + 42 `HYPOTHESIS_WITHOUT_TEST_PLAN` + 41 `TEST_PLAN_WITHOUT_ATTEMPT`.
- `phase18:303-304`: 51 plans, 0 imprecise.
- `phase18:342-343`: 8 `claim_generation: PARTIAL` classes.
- `remaining-work:11-14`: 305 placeholder, 30 specific, 4 PARTIAL with no tests.
- `remaining-work:21-29`: 13 adapters; 12 `DISABLED` + `ADP-05` `SYNTHETIC_OR_MOCK`; registry-wide DISABLED 16.
- `feature-implementation-matrix:15`: 94 / 11 / 5 / 14 tests in the four cited files.
- `feature-implementation-matrix:276`: nine ADRs in `docs/development/technology-decisions.md` (nine headings; the registry has 14 ADR entries because ADR-010..014 live in `docs/architecture/adr/`).
- `README.md:30`: 32 class fixtures, with fifteen at Phase 7.
- Registry: 353 entries; 335 PARTIAL; 17 COMPLETE; 1 MISSING; 305 placeholder; 30 specific; 4 PARTIAL no-test; 13 ADP; 10 CLS; 4 DDR.
- Full demo: 51 plans; 0 imprecise; 10 attempts all `SUPPORTED`; 10 findings all `REPORTABLE`; 10 `CONFIRMED`, 157 `UNRESOLVED`; `AWAITING_RESEARCHER`.
- Seeded playbooks: 47 versions (40 sourced + 7 legacy), 46 classes; the 40 sourced drafts carry 87 citations.
- Tests: live_transport 55; live_runtime 19; live_resolver 41; finding transitions 28; evidence-derived critic 9; verification false-negative 5; hypothesis vocabulary 13; report readiness 5.
- Defect registry: 62 table rows and 62 sections.

### 3.2 UNVERIFIED numbers and claims

| Claim | Location | Why UNVERIFIED |
|---|---|---|
| 152 gaps / 111 plan gaps / 24 `NEEDS_CONTEXT` | `phase18:278-280` | Explicitly "before this change"; the prior tree is not available. |
| 111 → 87 plan gaps | `phase18:282-283` | Historical measurement; the same paragraph now labels 87 historical and gives the current 157/74/42/41 split. |
| 93 plans / 42 imprecise | `phase18:299-300` | Historical "before the guard"; current run is 51/0. |
| 32 of 32 `CONFIRMED` | `phase18:308` | Historical pre-fix sweep; not rerun. |
| "progressed 3 → 8 classes" | `technique-learning:74` | No test name or command is given; no matching assertion was found. |
| Network namespace `EPERM` / seccomp x86_64-only | `defect-registry.md:768-770`, `:787-788` | Platform/environment claims; not executed. |
| "Status: in progress" for balanced verification | `build-target:60` | No completion criterion or class list. |
| "Mock-only scope is nearly exhausted" | `remaining-work:48` | A judgment, not a measurement. |
| "complete local research loop" | `README.md:8` | Undefined; the demo reaches `AWAITING_RESEARCHER`. |
| MFA/reset "Verified by differential" | `phase18:142-143` | The cited test file contains differential tests, but this audit did not execute them. |

## 4. Documents that are accurate

### 4.1 `docs/architecture/phase18-progress-and-limitations.md` — accurate except the tail

Depth: full 370-line read; every load-bearing claim traced to code or measured.

Verified:

- `:15-20`: 40 sourced drafts cover 43 of 53 classes; the seeded DB additionally holds legacy class playbooks.
- `:24-31`: eighteen `COMPLETE` at the time of the fix, fourteen ADRs; current registry 17; `D01` moved to `PARTIAL`.
- `:40-49`: sandbox is constructed and registered under `sandbox_class`, is dispatchable, and is not selected by any claim mapping (`factory.py:259-280`; `tests/test_sandbox_wiring.py` 4 tests; orchestrator `runtime_keys` at `:1373-1390`).
- `:51-77`: live transport gated three ways; 55 tests; GET/HEAD only; redirects not followed; single-use permits; `OPERATION_NOT_RECORDED` with zero sender calls (`tests/test_live_transport.py:771-780`).
- `:79-89`: resolver implemented and tested (41 tests), unwired; sender absent; live approval model deferred.
- `:100-110`: adapter does not consume the permit; zero consume calls in the adapter (`tests/test_live_runtime.py:256-273`).
- `:114-129`: the remaining live items are accurate.
- `:133-149`: of the sourced playbooks, two are unblocked and six remain blocked across four capabilities; two legacy playbooks are also blocked (see §1.2).
- `:153-166`: original thirteen ambiguity classes, now wider; 25/3/38/30 measurement matches.
- `:192-201`: durable `technique_id`/`playbook_id` attribution and its immutability through `update_hypothesis`/`conclude_hypothesis`.
- `:203-209`, `:251-259`: atomic provenance batches (`provenance.py:195`; `orchestrator.py:1271`; 7 tests).
- `:221-233`: attempt rationale on `TEST_ATTEMPT_COMPLETED` (`research_store.py:2087-2097`); idempotent adaptive actions (`research_store.py:1304-1311`).
- `:235-245`: consumption race narrowed; named test at `tests/test_verification_consumption_race.py:257`.
- `:278-289`: 157/74/42/41 current, 87 historical.
- `:291-294`: `ATTEMPT_NOT_EXECUTED` exists (`coverage.py:942`; `tests/test_coverage_gaps.py:196`).
- `:299-304`: 51 plans, 0 imprecise; all remaining attempts `SUPPORTED`.
- `:311-338`: class-fixture negative control; `secure-control` third pass and control conditions exist; 32 fixtures all have control values.
- `:342-364`: eight PARTIAL classes; AZ-05 has a builder (`technique_hypotheses.py:106`); MIS-01 observation-only and wired.

Only the final paragraph (C-01) is wrong.

### 4.2 `docs/architecture/remaining-work-analysis.md` — top counts accurate, tail stale

Depth: registry parsed and every bucket counted.

Verified:

- `:5` 335 PARTIAL.
- `:11-14` 305 placeholder, 30 specific, 4 no-test.
- `:21-29` 13 adapters; 12 DISABLED + `ADP-05` mock; registry-wide DISABLED 16.
- `:31-38` ten CLS entries, all `SYNTHETIC_OR_MOCK`.
- `:38-40` the four DDR entries are researcher-owned.

Exceptions: C-02, C-03, and the DDR-07 wording in §1.2.

### 4.3 `docs/architecture/build-target-and-completion-criteria.md` — accurate except item 6 and the vague item 7

Depth: every item traced to a code path or test.

Verified:

- Item 1 "not built" (`:31-34`): no live effect boundary; the mock broker is deny-by-default but not live (`egress.py:57-160`).
- Item 2 "partial; ODD-01/ODD-02 open" (`:35-38`): accurate (`open-design-decisions.md:8-9`).
- Item 3 "not built" (`:39-41`): sandbox reports `network_namespace_isolated: false` (`sandbox.py:183`).
- Item 4 "half built" (`:42-48`): resolver, pin validation, and missing sender described correctly.
- Item 5 "built for mock scope, missing for live" (`:49-54`): policy/execution/test references are accurate.
- Item 6 is C-06.
- Item 7 is unfalsifiable.
- Item 8 "plan-precision guard added; gap types corrected" (`:61-62`): 51/0 and new gap types.
- Item 9 "Knowledge approved before it executes" (`:63-69`): approval + integrity gate, source review not a gate.
- Item 10 (`:70-76`): redaction explicitly limited to viewer/export; content-aware redaction open.

### 4.4 `docs/architecture/integration-surfaces.md` — fully accurate

Depth: every table row traced to code; CLI probed.

- `:20` entry point; `:21` `create_server(host="127.0.0.1", port=0)` and non-loopback `ValueError` (`web_ui.py:16`, `:37-39`).
- `:22` `zetsu web serve`; bare `zetsu web` exits 2; default 8765; `--port 0` for ephemeral (verified).
- `:23` `dashboard.DashboardService.export_html` (`dashboard.py:729`); `:24` `_render` (`web_ui.py:916`); `:25` tool catalog and external-MCP denial (`tool_catalog.py:203`, `:475`).
- `:27` API default 0 vs CLI 8765, stated correctly; `_LOOPBACK_HOSTS` is the allow-list.
- `:35-52` loopback/no-external-assets/no-secrets/identity-bound constraints are consistent with the code.

### 4.5 `docs/architecture/technique-learning-and-trust-boundary.md` — accurate except one unverified sentence

Depth: full 97-line read; every invariant traced to code.

- `:25-26` the two trust axes and their limits.
- `:28-44` approval + integrity is the only content-trust gate; `_trusted` is necessary but not sufficient; capability, fixture/builder, and class readiness also gate scope attachment (`technique_hypotheses.py:244-253`, `:542-547`, `:575-640`).
- `:69` `NEEDS_CONTEXT` never receives a Test Plan (`hunting.py:1101-1102`; `research_store.py:1884`, `:1906`).
- `:70` `_trusted` requires APPROVED + integrity (`:244-253`).
- `:71` non-precise builder results are rejected (`:403-408`); every fixture table entry validates as precise, asserted table-wide at `tests/test_technique_trust_boundary.py:319-330`.
- `:72-73` candidates are advisory with no authorization key; event flags are `advisory_only`/`execution_authorized` (`hunting.py:814-815`).
- `:92-97` durable `technique_id`/`playbook_id` exist and are read first by feedback (`research_schema.py:110-111`; `technique_feedback.py:494-505`).
- `:74` is UNVERIFIED (3 → 8).

### 4.6 `docs/testing/defect-registry.md` — accurate except DEF-060's stale list

Depth: all 62 table rows compared to sections; DEF-051..DEF-061 read against code, earlier sections spot-checked; cited test files counted.

- DEF-051: `VerificationEngine.verify` writes `UNRESOLVED` for `INCONCLUSIVE`/`NOT_VERIFIED` (`verification.py:76-93`); 5 tests.
- DEF-052: `derive_critic_review` used at both orchestrator sites and the factory handler (`orchestrator.py:211-219`, `:668-676`; `factory.py:457-476`); 9 tests.
- DEF-053: transition table and freshness/evidence gate (`research_store.py:60-116`, `:2301-2415`); 28 tests.
- DEF-054: `update_hypothesis` validates both vocabularies (`research_store.py:1523-1527`); 13-test file.
- DEF-055: agent-task states validated (`research_store.py:3145-3146`; tests at `test_hypothesis_vocabulary.py:164`, `:181`).
- DEF-056: `critic_reviewed` required (`reporting.py:42`, `:81`); 5 tests.
- DEF-057: verification/critic outcome vocabularies (`research_store.py:2476-2477`, `:2551-2552`).
- DEF-058: empty `related_id` refused for record-bearing Lead states (`research_store.py:6074`).
- DEF-059: `conclude_hypothesis` does not source a verification (`research_store.py:1632-1652`); honest open entry.
- DEF-060: remaining unguarded vocabularies, enumerated (see C-09 for the three now-guarded fields still listed).
- DEF-061: `python -m research_core.cli` now has the `__main__` guard (`cli.py:2297`); `tests/test_cli_entrypoint.py` has 3 tests, matching the entry.
- Limitations block and the index are now accurate (see §2).

Exceptions: C-09 (three now-guarded items still listed as "still free text") and the DEF-056 parenthetical in §1.2.

### 4.7 `README.md` — accurate except one duplicate bullet

Depth: boundary claims traced to code; fixture and DNS text re-checked.

- `:11-14` no live request path: `LIVE_TRANSPORT_ENABLED = False` (`live_transport.py:115`), activation token (`:120`), no concrete `Sender` (`:308`), no factory wiring.
- `:18-19` no-fetch provenance: authored summaries, `external_access` false, `UNREVIEWED` (`playbooks.py:997-1055`).
- `:30` 32 fixtures, with 15 at Phase 7.
- `:143-148` DNS resolver implemented but unwired; redirect recheck/sender/differential still missing.
- `:149-152` no live HTTP/Browser/Tool/Script runtime.
- Duplicate bullet at `:48`/`:55` (editorial).

### 4.8 `docs/architecture/feature-implementation-matrix.md` — base matrix accurate; several historical cells stale

Depth: 263 data rows parsed; 254 base statuses compared to registry `matrix_reported_status` (zero mismatches); cited test files counted.

- `:11` 254 base decision IDs (but not a "total"; N-04).
- `:15` 94/11/5/14 exact.
- `:276` nine ADRs in `technology-decisions.md`.
- `:280` four real ADR-001 test names exist; the fifth token is C-05.
- `:282` ADR-003 diverges from the registry (C-04).
- `:113`, `:117` carry stale "no DNS"/"no mailbox/aliases" source-evidence cells (C-07, C-08). The matrix's own `:7-9` historical-scope note mitigates but does not remove the confusion.

## 5. Top five ranked corrections

None was applied.

### 5.1 `docs/architecture/phase18-progress-and-limitations.md:366-369` — five taxonomy classes

Why first: it is a factual error in a "correction" section and contradicts the same document three lines earlier (`:363-364`).

Replace lines 366-369 with:

```text
`ClassReadinessRegistry._taxonomy_ids()` previously fell back to
`set(_SUPPORTED)`, conflating "supported" with "registered". Four valid taxonomy
classes (INJ-03, INJ-10, BRW-03, BRW-05) raised
`UnknownVulnerabilityClass` when no store was attached. The fallback now uses the
static taxonomy, so all 53 classes resolve.
```

### 5.2 `docs/architecture/remaining-work-analysis.md:57-59` — 308 should be 305

Why second: the same document already says 305 at `:11`; the closing section is the only stale copy.

Replace line 57 with:

`305 entries suppress their real state behind a shared string. A registry whose`

Replace line 59 with:

`"needs a researcher decision" cannot drive planning. Populating those 305 is`

### 5.3 `docs/architecture/remaining-work-analysis.md:19-40` — enumerate all 30 items

Why third: the heading and conclusion say 30, but the list accounts for 27. The three missing entries are the ones with the most recent specific text.

At `:19`, keep `## The 30 specific items`; after the DDR paragraph at `:40`, add:

```text
**3 guard-completeness entries (`D07`, `D11`, `D12`)** — each carries specific
remaining work in the registry: D07's hypothesis conclusion gate is still
enforced in the engine rather than the store; D11 still has a caller-supplied
critic boolean, unbound critic Evidence, and caller-assertable verification
provenance; D12's CONFIRMED_VULNERABILITY does not require the related finding
to hold a verified CONFIRMED qualification.
```

### 5.4 `docs/testing/defect-registry.md:1382-1391` — DEF-060 still lists guarded fields

Why fourth: DEF-060 is the inventory of unguarded status vocabularies; listing already-guarded methods makes the next audit pass re-check work that is done, while the table says "Partially fixed".

Replace lines 1382-1391 with:

```text
- **Still free text (reproduced with a nonsense value):**
  `update_feature_investigation_model.state`,
  `append_feature_review_record.outcome`, `create_report_outcome.status`,
  `create_account_session.auth_state`, `record_evidence_access.outcome`,
  `update_knowledge_item.confidence`, `create_verification_chain.outcome`,
  `record_model_invocation.outcome`, `record_task_attempt.state`,
  `add_discovery_record.state`, `add_crawl_page.state`,
  `record_egress_event.outcome`, `create_campaign_loop.state`,
  `update_campaign_loop.state`.
```

(`add_asset.scope_status`/`eligibility`, `complete_test_attempt.result`, and `set_evidence_lifecycle.state` are now guarded; `set_evidence_lifecycle` also verifies the Evidence engagement.)

### 5.5 `docs/architecture/build-target-and-completion-criteria.md:55-57` — item 6 status

Why fifth: this is a live-readiness criterion, and "not built" understates a reconciliation path that exists for mock operations. Items 4 and 5 already make the mock/live split explicit; item 6 should too.

Replace lines 55-57 with:

```text
6. **Uncertain-effect reconciliation.** A crash between dispatch and result
   leaves a visible `RECOVERY_REQUIRED` record; never blindly retried.
   Status: **built for mock scope, missing for live.** `RecoveryService` marks
   `STARTED` operations `RECOVERY_REQUIRED` with `replay_permitted: False`
   (`recovery.py:21-46`, pinned by `tests/test_operations.py:319-330`); the live
   transport still writes no durable record (`phase18:124-125`).
```

The matrix cells in C-04, C-05, C-07, and C-08 are lower-impact historical corrections; their exact replacements are in §1.1 and are not repeated here.

## Appendix A. Adjacent out-of-scope drift

1. `src/research_core/technique_feedback.py:10-27` still says `technique_ids`/`playbook_ids` are dropped at persistence and "The only durable technique reference is therefore the rationale text". The columns exist (`research_schema.py:110-111`), are written (`research_store.py:783-784`, `:815`), and this module reads them first (`technique_feedback.py:494-505`).
2. `src/research_core/class_readiness.py:333-335` comment says `MIS-01` was among the classes reported as an unknown taxonomy entry; `MIS-01` is `_SUPPORTED` at `:210`. This is the code-comment twin of C-01.
3. `src/research_core/policy.py:265` says "no approval executor exists" while `execution.py:624-664` creates and consumes approvals. The message is probably live-scoped, but as written it is stale.
4. `README.md:48` and `:55` duplicate the cooperative-cancellation bullet.
5. `docs/architecture/open-design-decisions.md:9` (ODD-02) says "No DNS, redirects, or live requests in this slice", while `live_resolver.py` implements DNS and `live_transport.py:586` pins addresses.
6. `src/research_core/architecture_registry.py:915` assigns `"implementation": "COMPLETE"` to every ADR and leaves `tests: []` (`:1110`); the 14 ADRs reported as `IMPLEMENTED_BUT_UNTESTED` are a bookkeeping artifact, not evidence that the ADRs lack tests.

## Appendix B. Unfalsifiable claims

- `docs/architecture/build-target-and-completion-criteria.md:58-60`: "Balanced verification ... Status: in progress."
- `docs/architecture/remaining-work-analysis.md:48`: "Mock-only scope is nearly exhausted."
- `README.md:8`: "complete local research loop."

## Appendix C. Measurement log

- Full demo: `PYTHONPATH=src python3 -m research_core full-demo --data-dir /tmp/zetsu-audit-demo` (about three minutes). 51 plans; 10 attempts all `SUPPORTED`; 10 findings `REPORTABLE`; 10 `CONFIRMED`, 157 `UNRESOLVED`; `AWAITING_RESEARCHER`.
- Coverage: `python3 -m research_core coverage <engagement-id> --data-dir /tmp/zetsu-audit-demo` → 157 = 74 `HYPOTHESIS_NEEDS_CONTEXT` + 42 `HYPOTHESIS_WITHOUT_TEST_PLAN` + 41 `TEST_PLAN_WITHOUT_ATTEMPT`.
- Registry parse: 353 entries; 335 PARTIAL; 17 COMPLETE; 1 MISSING; 305 exact-placeholder; 30 non-placeholder; 4 PARTIAL no-test (`DDR-02/03/05/07`); specific IDs include `D07`, `D11`, `D12`.
- Playbooks: `len(sourced_playbooks())` = 40, union 43 classes, 87 citations. Seeded DB: 47 versions (40 sourced + 7 legacy), union 46 classes.
- Ambiguity probe: 38 inputs → 30 distinct reason strings; AST count 25 `reasons.append` + 3 `_split_authority` issue strings.
- CLI probes: `zetsu web` → exit 2 (`web_action` required); `zetsu web serve --help` → `--port` default 8765; `zetsu web serve` binds 8765 unless `--port 0`; `engagement create --scope-origin https://Example.COM` → exit 2.
- Pre-fix class readiness: imported `git show HEAD:src/research_core/class_readiness.py`; absent from `_SUPPORTED`: `INJ-03`, `INJ-10`, `BRW-03`, `BRW-05`; `status("INJ-03")` raises, `status("MIS-01")` succeeds.
- DEF-060 guards: `add_asset` rejects scope status `TOTALLY_BOGUS` with `Unknown asset scope status`; AST inspection shows `if result not in _ATTEMPT_RESULTS` at `research_store.py:2038` and `if state not in _EVIDENCE_LIFECYCLE_STATES` at `:4927`.
- Capability blocks in the seeded DB: 8 playbook versions require an undeclared capability (2 legacy: `PB-BRW-02`, `PB-INJ-01`; 6 sourced: `PB-WSTG-ATHZ-05-OAUTH`, `PB-WSTG-CLNT-07-CORS`, `PB-WSTG-CONFIG-14-CACHE-POISON`, `PB-WSTG-INPV-01-REFLECTED-XSS`, `PB-WSTG-INPV-18-SSRF`, `PB-WSTG-INPV-21-PROTOTYPE-POLLUTION`).
- Test counts: `test_live_transport.py` 55; `test_live_runtime.py` 19; `test_live_resolver.py` 41; `test_finding_qualification_transitions.py` 28; `test_evidence_derived_critic.py` 9; `test_verification_false_negative.py` 5; `test_hypothesis_vocabulary.py` 13; `test_report_readiness_fail_closed.py` 5; `test_full_mock_integration.py` 94; `test_phase0.py` 11; `test_knowledge_workflow.py` 5; `test_stateful_phase1.py` 14; `test_phase5_security.py` 12; `test_phase8_lead_intelligence.py` 9.
- Matrix: 263 data rows (254 base + 9 ADR); zero base status mismatches against `matrix_reported_status`; ADR-001 has one module token (`test_operations.py`); ADR-003 differs from registry.
- Defect registry: 61 `ZETSU-DEF-*` rows + `DEF-P5-01` = 62 rows; 62 section headings; table/section ID diff empty.
- Snapshot freeze: `2026-12-06T23:43:48+02:00`, copied to `/tmp/opencode/docaudit-snapshot/`; all hashes match the live files at that time.

## Appendix D. Findings fixed while this audit was running

These were real contradictions in earlier versions of the same files, and are no longer present at the snapshot. They are recorded so a reader comparing against a pre-23:43 copy is not surprised.

| Earlier finding | Current correction site |
|---|---|
| phase18 said 39 drafts covering 47 of 53 classes | `phase18:16-20` now says 40 drafts, 43 of 53, and explains stored-vs-authored counts |
| phase18 described 18 `COMPLETE` as current | `phase18:26-31` now says 18 at the time of the fix, 17 current |
| phase18 called the resolver "deliberately unimplemented" | `phase18:79-89`, `:115-117` now says implemented/tested but unwired |
| phase18 said "thirteen classes" of ambiguity | `phase18:153-166` now says thirteen is a floor and gives the 25/3/38/30 measurement |
| phase18 presented 87 as the current plan-gap count | `phase18:285-289` now labels 87 historical and gives 157/74/42/41 |
| phase18 listed six PARTIAL classes and claimed AZ-05 had no builder | `phase18:342-351` now says eight classes and identifies AZ-05's builder |
| build-target called resolve-then-pin "not built" | `build-target:42-48` now says "half built" with the resolver/pin/sender split |
| build-target called the state-changing model "missing" | `build-target:49-54` now says built for mock, missing for live |
| build-target heading "Knowledge reviewed" | `build-target:63-69` now says "Knowledge approved" and explains the distinction |
| build-target claimed redaction end-to-end | `build-target:70-76` now limits redaction to viewer/export and names ODD-05 |
| integration-surfaces documented `zetsu web` and an ephemeral CLI port | `integration-surfaces:22`, `:27` now document `zetsu web serve` and 8765 |
| README claimed 15 fixtures and unimplemented DNS | `README.md:30`, `:143-148` now give 32 fixtures and the implemented-but-unwired resolver |
| defect registry omitted DEF-008..037 and DEF-P5-01 from its index | the table now has 62 rows matching 62 sections |
| defect registry called rate-event history unrestored and cancellation unsupported | `defect-registry.md:772-786` now matches `checkpoint.py:131`, `:394-405` and `execution.py:888-905` |
| defect registry counts said 27/5/3 | now 28/13/5, matching the files |
| defect registry gained DEF-061 for the `python -m research_core.cli` no-op | table row 66; section at `defect-registry.md:1411`; `cli.py:2297`; `tests/test_cli_entrypoint.py` (3 tests) |
| technique note attributed the whole gate to approval+integrity and said the durable reference was still missing | `technique-learning:37-44`, `:92-97` now correct both |
| remaining-work said 308/27, 16 adapters, all DISABLED | `remaining-work:11-29` now says 305/30, 13 adapters, twelve DISABLED + ADP-05 mock |
