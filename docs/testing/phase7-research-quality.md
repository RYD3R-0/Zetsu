# Phase 7 Research-Quality Evaluation

This evaluation separates deterministic behavior from genuine semantic reasoning.
It does not use model self-confidence as ground truth and does not fabricate
benchmark results.

## Evaluation fixtures

| Dimension | Fixture / test | Expected result |
|---|---|---|
| Application understanding | Recon feature endpoint/assumption reconstruction | Endpoints, methods, assumptions, roles retained; contradictions surfaced by Feature Review |
| Logic-driven hypotheses | Role/ownership contexts in `test_roles_materially_change_generated_claim_context` | Generated claim dimensions change when roles change |
| Evidence-driven hypotheses | Phase 6 class and Phase 2 REST/GraphQL claim tests | Claims derive from observed endpoint/class evidence |
| Hypothesis validity | `validate_claim_scope` and conclusion-integrity tests | Missing/compound/contradictory scopes remain non-conclusive |
| Baseline and comparison | Access-control, stateful, and class fixture tests | Baseline and alternate Evidence both required for conclusions |
| Independent Feature Review | `test_feature_review_detects_model_evidence_contradiction` and review-history tests | Contradictions and gaps produce `REQUIRES_FURTHER_INVESTIGATION`/`UNDERSTANDING_INVALID` |
| Critic | Structured critic objection tests | Objections block report readiness until resolved |
| Evidence alignment | `map_attempt_evidence`, class claim tests, tamper tests | Foreign/mismatched/stale Evidence is rejected |
| Invalid-test handling | Unsupported class and blocked-attempt tests | `INVALID_TEST`/blocked remains non-conclusive |
| Coverage | Exact subclass coverage tests and class coverage record | Only valid conclusions update the intended subclass |
| Learning | Learning recommendation/outcome tests | Relevant prior knowledge changes scores; no cross-Engagement leakage |
| Duplicate avoidance | Campaign plan/attempt and idempotency tests | Completed plans are not re-executed without justification |
| False-positive resistance | Secure class runtime negative tests | Secure behavior yields `NOT_SUPPORTED`, not a finding |

## What is demonstrated

The deterministic research lifecycle is demonstrated: application modeling,
evidence-backed hypotheses, claim validation, baseline/comparison execution,
Evidence mapping, independent deterministic review, conclusion gating, coverage,
reporting, and learning.

## What is not demonstrated

- Genuine model-driven semantic reasoning.
- Novel hypothesis generation beyond templates and observed fixture context.
- LLM-based independent reconstruction or critique.
- Generalization to a live target.

Those capabilities remain blocked by the active Mock-Only policy and the absence
of an authorized local reasoning provider. The deterministic checks are not
misrepresented as semantic reasoning.
