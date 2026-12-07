# Technique learning and the trust boundary

## Purpose

Zetsu derives technique knowledge from stored Playbook versions and uses it to
propose investigation candidates. This note records the trust boundary that
decision depends on: **approval plus integrity is the content-review gate;
source review is provenance transparency, not an execution gate.** It states what
each axis proves, why an inaccurately cited source cannot forge a finding, which
invariants are enforced in code, and the single place to change the policy.

## Knowledge pipeline

- **Knowledge cards** — `technique_knowledge.TechniqueKnowledgeService.cards()` projects each latest Playbook version into one card per (class, surface) pair.
- **Discovery ranking** — `technique_discovery.discover_techniques()` scores cards against observed Feature facts and records `status`, `integrity_ok`, and `source_review`.
- **Candidate generation** — `technique_hypotheses.technique_candidates()` selects one representative per class and builds a claim scope from the fixture or observed-endpoint allow-list.
- **Hypothesis** — `hunting.HypothesisEngine._technique_candidates()` persists the candidate as advisory `PATTERN` hypotheses through `Store.create_hypothesis()`.
- **Test plan** — `hunting.HypothesisEngine.create_test_plan()` refuses `NEEDS_CONTEXT`, resolves any Playbook guidance server-side, and records plan coverage.
- **Execution** — `orchestrator.MockOrchestrator._execute_claim_probe()` validates the stored scope and runs the mock runtime. No live egress exists.

## Two distinct trust axes

| Axis | Established by | Proves | Does not prove |
|---|---|---|---|
| Approval + integrity | `PlaybookRegistry.transition` requiring the `APPROVER` role and `integrity_ok` from `_decode` | The transition was recorded under the `APPROVER` role, and the stored bytes still match the reviewed content hash. | That the actor is verifiably human, that the cited sources are accurate, or that the methodology is correct. |
| Source review | `playbook_source_snapshots.review_state`, aggregated by `TechniqueKnowledgeService._review_and_ids` | That a reviewer recorded the cited snapshot as `REVIEWED` (checked against the external source) or left it `UNREVIEWED`. | Execution authority, methodology quality, or that approval occurred. |

`PlaybookRegistry.transition` checks integrity and the `APPROVER` role only. It
performs no source-review check, so an `APPROVED` version can report
`source_review == "UNREVIEWED"`. That is the documented boundary, not an
oversight: **approval plus integrity is the only content-trust gate**, and
source review is deliberately not one. Source review is surfaced in
`TechniqueCard.source_review`, the `techniques list` CLI output, and
`TechniqueKnowledgeService.coverage()` (`by_review`,
`classes_with_reviewed_technique`, `classes_unreviewed_only`).

Note precisely where the decision is made. `_trusted` (approval plus integrity)
is necessary but not sufficient before a scope may be attached: candidate
generation in `technique_hypotheses.technique_candidates` additionally requires
that no runtime capability is missing, that a fixture or observed-endpoint
builder exists, and that `class_readiness` supports the class. An earlier
version of this note attributed the whole decision to
`hunting.HypothesisEngine._technique_candidates` and mentioned only approval and
integrity, which understated the gate.

## Why unreviewed citations cannot forge a finding

Every executed scope is built by our own deterministic code from a fixed
allow-list keyed by surface and class: the taxonomy class id, a synthetic fixture
key or an observed endpoint path/method, a literal mechanism/processing-stage
value, and fixed synthetic account/tenant contexts. The builders are
`synthetic_class_claim_scope`, `rest_api_claim_scope`, `graphql_claim_scope`,
`authentication_claim_scope`, `business_logic_claim_scope`, and
`file_handling_claim_scope` (all in `claim_integrity.py`). None reads a card,
Playbook version, methodology, indicator, hypothesis pattern, or expectation.
`technique_candidates` passes only the class id, feature name, endpoint, and
default contexts to those builders.

Conclusions are then classified by `classify_evidence_against_scope`, which
compares the recorded Evidence mapping against the scope's own
`conclusion_conditions`. Approved Playbook methodology can appear as advisory
plan-step text through `playbook_plan_instructions`, but plan text is not a claim
scope, a request, or a conclusion condition. An inaccurate citation can therefore
cause an irrelevant or wasted test; it cannot supply the condition that makes a
conclusion `SUPPORTED`.

## Enforced invariants

- `NEEDS_CONTEXT` never receives a Test Plan: `HypothesisEngine.create_test_plan` raises, and `Store.create_test_plan` accepts only `READY_FOR_TESTING`, `ACTIVE`, or `DEFERRED`.
- Untrusted techniques never yield `READY_FOR_TESTING`: `_trusted` requires `status == "APPROVED"` and `integrity_ok is True`, failing closed on missing or non-boolean values.
- An imprecise scope never yields `READY_FOR_TESTING`: the observed-endpoint path rejects any builder result where `validate_claim_scope(...)["precise"]` is not `True` (`_build_surface_scope`), and the fixture path uses a closed table whose every entry validates as precise (asserted by tests).
- Every candidate is advisory and carries no execution authority: `TechniqueCandidate.as_candidate()` emits exactly the documented hypothesis fields, with no authorization key.
- Technique candidates publish `advisory_only: True` and `execution_authorized: False` in the `TECHNIQUE_CANDIDATES_GENERATED` event payload.
- Technique candidates cannot be starved by the per-feature cap: classes already proposed for a feature are read back from the generation event, so successive passes advance to uncovered classes instead of re-selecting the same top-ranked three. Verified: repeated generation on one feature progressed 3 → 8 classes.
- A failed technique write stops the batch and reports how many hypotheses were already persisted, rather than silently continuing with a hypothesis that has no quality record.

## Residual risks

- **Approval quality is a human-process risk.** Code cannot prove the approver read the methodology carefully or judged it applicable.
- **An inapplicable class can waste effort.** Approving an inaccurate Playbook may cause a test of a class the target does not exhibit. Results are inconclusive or not-supported, not fabricated, but prioritization can be misled.
- **Source review is not code-enforced.** Nothing prevents `APPROVED` with `source_review == "UNREVIEWED"`; only reviewer discipline and the surfaced provenance reduce this risk.

## How to change the policy

If the project later requires verified citations before execution, make the
change in exactly one predicate: `_trusted` in
`src/research_core/technique_hypotheses.py`, adding
`source_review == "REVIEWED"`. Also recheck the condition at the plan-creation
boundary, `HypothesisEngine.create_test_plan`, because candidate generation is
not the last step before execution.

The durable reference that recheck needs **already exists**: `technique_id` and
`playbook_id` are persisted on the hypothesis (`research_schema.py:110-111`,
written by `create_hypothesis`), the version is encoded in the `technique_id`
hash material (`technique_knowledge.py:31-38`), and the feedback service reads
those columns first. What is still missing is only the recheck itself at
plan-creation time.
