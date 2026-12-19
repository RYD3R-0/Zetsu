# Requirement status overlay

This generated overlay supplements the copied architecture traceability
register. It uses the requested vocabulary:

`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `NOT_IMPLEMENTED`, `DEFERRED`, `OPEN`,
`BLOCKED`.

It does not replace the cumulative v0.7/v0.8 source documents. Statuses refer
to the captured code in `../source/`; no requirement is `IMPLEMENTED` merely
because a similarly named interface exists. **No complete major architectural
component is currently marked IMPLEMENTED.**

## Foundation and safety

| Requirement IDs | Status | Current implementation evidence | Tests and limitations |
|---|---|---|---|
| D01, TF01, STF01 — Web focus; one active Engagement | PARTIALLY_IMPLEMENTED | `source/src/research_core/domain.py` (`EngagementState`); `store.py` (`create_engagement`, `activate_engagement`); `policy.py` (`evaluate`) | `test_engagement_and_scope_persist_separately_from_eligibility`; `test_activation_requires_engagement_bound_confirmation`; multiple active Engagements are accepted (SR-06) |
| D02–D03 — L3 autonomy and operating modes | NOT_IMPLEMENTED | No Orchestrator/Agent mode implementation | No tests |
| D04, EA03–EA06, GI02–GI03 — policy and authorization controls | PARTIALLY_IMPLEMENTED | `policy.py` (`PolicyEngine.evaluate`, `RequestPolicyGateway.authorize`); `domain.py` (`OperationIntent`, `PolicyDecision`); `store.py` (state and scope) | Policy tests listed below; in-process convention, parser gaps, and authorization race (SR-01–03, SR-13) |
| D05–D09, D11–D12 — intelligence, agents, scheduling, knowledge and leads | NOT_IMPLEMENTED | No corresponding engines or persistent records | No tests |
| D10, AM01–AM05 — provider/model management and OpenCode integration | DEFERRED | Core has no model calls; stack decision is recorded in `architecture/docs/development/technology-decisions.md` | No provider/Agent adapter or tests |
| EA01–EA02, GI05 — raw Evidence and integrity | PARTIALLY_IMPLEMENTED | `store.py` (`EvidenceStore.save`, `read_verified`, `_SCHEMA`); `execution.py` evidence capture | `test_evidence_is_hash_checked_and_metadata_is_immutable`; logical triggers only; path/confidentiality/tamper limitations SR-04–05, SR-08–10 |
| EA07 — sensitive-data flow analysis | NOT_IMPLEMENTED | No detector/correlator | No tests |
| EA03–EA06, RA02–RA10, RW17–RW20 — scope, policy intake and scope change | PARTIALLY_IMPLEMENTED | `domain.py` (`ScopeRule.from_origin`, `parse_target_url`, `ScopeRule.matches`); `store.py` scope persistence; `policy.py` current rule evaluation | `test_scope_matching_is_exact_origin_and_path_segment_bounded`, `test_ambiguous_urls_fail_closed`, `test_out_of_scope_destination_is_denied_before_runtime`, `test_no_scope_rules_means_unresolved_not_in_scope`; exact-origin prototype only; no ROE parser, wildcard/exclusion/DNS/IP/redirect handling; scope version gaps SR-03/SR-14 |
| RA11–RA12 — mailbox/test-account management | NOT_IMPLEMENTED | No mailbox, credential, or account subsystem | No tests |
| RA13–RA16, EE11–EE12 — approvals, limits and stop controls | PARTIALLY_IMPLEMENTED | `policy.py` (`REQUIRE_APPROVAL`); `execution.py` held status; `store.py` lifecycle and kill switch | `test_state_change_requires_approval_and_never_reaches_runtime`, `test_global_kill_switch_blocks_and_requires_confirmation_to_disable`; no approval workflow, rate/concurrency limits, or in-flight cancellation (SR-11–12) |
| STF02 — AWAITING_RESEARCHER | PARTIALLY_IMPLEMENTED | `EngagementState.AWAITING_RESEARCHER`; `Store.await_researcher`, `resume_engagement` | `test_pause_resume_and_awaiting_researcher_states_gate_execution`; no orchestrated handoff/task lifecycle |
| RA41–RA45 — local-first/private repository direction | PARTIALLY_IMPLEMENTED | CLI, SQLite, Git repository and private remote exist | No packaging/isolation deployment, Agent system, or complete V1 |

## Reconnaissance, Hunting and hypotheses

| Requirement IDs | Status | Current implementation evidence | Tests and limitations |
|---|---|---|---|
| RA01–RA08, RE01–RE14, RW01–RW59 — Recon, assets, crawling, traffic capture, handoff | NOT_IMPLEMENTED | No Recon modules, crawler, browser, network capture, asset registry, or handoff contracts | No tests; no live network capability |
| HE01–HE05 — Hunting and Feature Investigation | NOT_IMPLEMENTED | No Hunting engine, Feature Model, or independent Feature Review | No tests |
| SHE01–SHE09 — Security Hypothesis Engine | NOT_IMPLEMENTED | No hypothesis records, graph, generation or scheduler | No tests |
| RA17–RA22 — specialist Agents and synthesis | NOT_IMPLEMENTED | No Agent runtime or Agent registry | No tests |
| RA23–RA30 — investigation plans, verification and critic | NOT_IMPLEMENTED | No Test Plan/Attempt workflow, Verification Engine, or Critic | No tests |
| RA31 — Evidence protection and governed memory separation | PARTIALLY_IMPLEMENTED | Create-exclusive artifacts request mode `0600`; hashes and separate Evidence metadata exist | Existing permissions, encryption, vault, access audit, retention controls, and memory layers are absent (SR-08–10) |
| RA32–RA35, LS01–LS06 — vulnerability chains, scheduling and learning | NOT_IMPLEMENTED | No chain model, scheduler, Learning System, or memory layers | No tests |
| OR01–OR07 — Main Orchestrator, task dispatch, queues and event-driven coordination | NOT_IMPLEMENTED | No Orchestrator or task/event scheduler | No tests |

## Execution, data and reliability

| Requirement IDs | Status | Current implementation evidence | Tests and limitations |
|---|---|---|---|
| EE01–EE06, EE10, EE13–EE14 — centralized mock execution and result separation | PARTIALLY_IMPLEMENTED | `execution.py` (`ExecutionEngine`, `MockRuntime`, `ExecutionRuntime`); `policy.py` Gateway; `domain.py` intent/result models | `test_in_scope_read_only_operation_reaches_only_mock_runtime`, `test_out_of_scope_destination_is_denied_before_runtime`, `test_unresolved_destination_is_denied_before_runtime`, `test_unknown_engagement_denial_is_audited_without_runtime_access`, `test_unsupported_destructive_method_is_denied`; only mock; runtime boundary and TOCTOU are not structural |
| EE07–EE09, EE12, EE15 — scheduling, isolation, accounts, cancellation and retries | NOT_IMPLEMENTED | No scheduler, account/session contexts, retry/cancellation mechanism | No tests; synchronous mock only |
| DA01–DA02, DA05 — basic structured records, Evidence and audit | PARTIALLY_IMPLEMENTED | `store.py` SQLite tables and methods | Evidence persistence/operation link gaps SR-04, SR-07 |
| DA03–DA04, DA06 — relationship graph, retrieval and isolation | NOT_IMPLEMENTED | No graph/search/access-control layer; only basic foreign keys | No tests; cross-Engagement linkage can be mismatched |
| RR01 — persistent initial state | PARTIALLY_IMPLEMENTED | `Store` SQLite persistence | Basic records only |
| RR02–RR06 — checkpoints, recovery, idempotency, partial preservation | NOT_IMPLEMENTED | No checkpoint/recovery subsystem | Mock runtime exception test only; storage failure after runtime not preserved (SR-04) |
| EL01–EL06 — unified Engagement lifecycle | PARTIALLY_IMPLEMENTED | `EngagementState` and Store transitions; CLI lifecycle commands | `test_pause_resume_and_awaiting_researcher_states_gate_execution`, `test_completed_engagement_is_terminal`; no full event-driven lifecycle |
| UI01–UI06 — Dashboard, approval center, command intake | PARTIALLY_IMPLEMENTED | Minimal CLI for Engagement/lifecycle/kill-switch and demo (`source/src/research_core/cli.py`) | `test_cli_creates_draft_and_requires_explicit_activation_confirmation`; no dashboard, approval interface, notifications, or auth |
| RA36–RA40, STF03 — report structure, POC, readiness, researcher command/handoff | NOT_IMPLEMENTED | No report workflow or researcher investigation-command intake | Engagement CLI commands are not the approved report/command/handoff workflow |

## Verification, reporting and global invariants

| Requirement IDs | Status | Current implementation evidence | Tests and limitations |
|---|---|---|---|
| VE01–VE06 — independent verification | NOT_IMPLEMENTED | No Verification Engine | No tests |
| CE01–CE04 — critic | NOT_IMPLEMENTED | No Critic Engine | No tests |
| ROI01–ROI07 — report outcome intelligence | NOT_IMPLEMENTED | No report/triage records or analysis | No tests |
| RWA01–RWA08 — initial report-writing requirements | NOT_IMPLEMENTED | No report authoring or qualification workflow | No tests |
| RWA09 — detailed Report Writing Agent design | DEFERRED | v0.8 explicitly defers detailed design | No implementation-specific choices assumed |
| GI01, GI04, GI06–GI12 — evidence claims, state separation, learning, target isolation, traceability and reportability | PARTIALLY_IMPLEMENTED | Some status enums, audit events, local Evidence and documentation | No full Verification/Learning/Reportability authority; cross-engagement and direct DB risks remain |
| All components requiring live HTTP, Browser or tool execution | BLOCKED | No such runtime is included; current review identified pre-live blockers | No external requests used or tested |
| ODD-01–ODD-11 — unfinalized scope, gateway, evidence, approval, runtime, model, UI and entity details | OPEN | See `architecture/docs/architecture/open-design-decisions.md` | These are design boundaries; this package does not treat them as approved implementation requirements |

## Test evidence index

All current tests are copied to `../tests/test_foundation.py`; full output is
`../tests/test-run-output.txt`. The test-to-property/limitation matrix is in
`architecture/docs/security/implementation-security-review.md`. The tests
establish only the individual mock/local properties named there, not complete
architecture decisions or live security guarantees.
