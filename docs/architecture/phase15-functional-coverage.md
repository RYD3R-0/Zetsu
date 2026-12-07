# Phase 15 — functional coverage honesty and playbook applicability

This phase responds to a specific requirement: vulnerability coverage must mean
*the system can investigate the class*, not that a name exists in a list. It
fixes two concrete defects and adds an honest capability matrix and
class-specific methodology.

Verification: `set -o pipefail; ./scripts/test.sh` → **570 tests, exit 0**
(4,368 s). Exit status is the test process's.

## 1. Unknown classes no longer receive another class's methodology

**Defect.** In `orchestrator.py` the playbook-selection path mapped four known
classes and then used a **default tuple** for everything else. An unmapped class
was therefore planned against `AZ-01 / IDOR`. An XSS, SSRF, or OAuth claim could
silently inherit broken-access-control methodology and look covered.

**Fix.** The default tuple is removed. An unmapped class now:

- publishes a `PLAYBOOK_NOT_APPLICABLE` event with
  `reason: class_not_mapped_to_playbook`;
- selects no playbook;
- proceeds with a plan that contains no playbook guidance.

That is a recorded methodology gap, which is the correct state. A future class
gets methodology only by adding an explicit, reviewed mapping.

## 2. Capability matrix reports the weakest accurate level

**Defect.** Nothing distinguished "registered in the taxonomy" from "we can
investigate this". The 53 registry entries and 32 synthetic fixtures could read
as coverage.

**New:** `src/research_core/capability_matrix.py` and
`zetsu capability matrix [--family AUTH]`.

Every subclass is reported with exactly one level:

| Level | Meaning |
|---|---|
| `REGISTERED` | taxonomy entry only; no method bound |
| `FIXTURE_ONLY` | fixed synthetic marker exercises the control plane |
| `SHARED_RUNTIME_ONLY` | exercised via another mock runtime; depth is per-runtime |
| `OBSERVATION_ONLY` | local observation recorded; control not executed |
| `NOT_REPRESENTABLE` | declared unsupported with a reason |

The matrix also reports, per subclass: applicable **approved** playbooks, a
playbook gap flag, and a runtime kind. It explicitly sets `is_live_capable:
false` everywhere and never computes a completion percentage.

Current result: 53 subclasses — 32 `FIXTURE_ONLY`, 15 `SHARED_RUNTIME_ONLY`,
4 `NOT_REPRESENTABLE`, 2 `OBSERVATION_ONLY`, **0 live-capable**.

It is also exposed in the dashboard summary under `capability_matrix`.

## 3. Synthetic fixtures now derive outcome from the requested condition

**Defect.** Whether a class fixture returned vulnerable or secure came from
`SyntheticClassRuntime(secure=...)`, set once at construction. One runtime could
therefore never produce the secure case for the class it was testing, so a
baseline and a controlled-secure comparison could not share a runtime, and the
"vulnerable" result was a property of wiring rather than of the test.

**Fix.** `ClassFixture` gained `secure_control_value`. The runtime honours an
`X-Mock-Control` header equal to that value and models the secure implementation.
A single runtime now produces both outcomes for the same class. The default
(uncontrolled) behaviour is unchanged, and the existing `secure=True` instance
path still works. Unknown class → 404 and wrong marker → 400 remain fail-closed.

This is still a synthetic marker fixture. The docstrings and the matrix continue
to say so; the change makes the *comparison* meaningful, not the semantics real.

## 4. Class-specific playbook methodology

**Defect.** Only three seed playbooks existed, and all were drafts. Fourteen
families had no class-specific methodology at all.

**Added** four genuinely distinct draft playbooks, each with its own
investigative steps, preconditions, positive/negative/invalid conditions, and
false-positive checks — not a template with the class name substituted:

- `PB-AZ-04-TENANT-ISOLATION` — cross-tenant object access.
- `PB-AUTH-05-SESSION-LIFECYCLE` — rotation and invalidation.
- `PB-INJ-01-REFLECTED-CONTEXT` — output encoding by context.
- `PB-BRW-02-CORS-CREDENTIALED-READ` — credentialed cross-origin read.

They are created as `DRAFT`. A human `APPROVER` must review them before they can
be selected. Because they are drafts, the capability matrix still reports a
playbook gap for every subclass — which is accurate, not a bug.

## Verification

- `tests/test_capability_matrix.py` (10): every subclass appears once; nothing is
  live-capable; fixture vs registered vs observation-only are distinguished;
  unapproved playbooks are never counted; seeds are distinct and not auto-trusted.
- `tests/test_conditional_class_fixtures.py` (4): one runtime yields both
  outcomes; every fixture class supports the controlled secure case; unknown
  class and bad payload still fail closed.
- Full suite: 570 tests, exit 0.

## Still open

- No class is lab-validated or live-capable. The matrix reports this.
- Playbook methodology is drafted but unreviewed; approval is a human step.
- The seven seeded playbooks cover 8 of 53 subclasses if approved; the remaining
  gaps are visible in the matrix rather than hidden.
- Structured per-step playbook execution records, server-side trusted-guidance
  resolution, and evidence-linked step provenance remain for the next pass.
- Tool-authority, verification-snapshot, and stop-reason findings from the prior
  review are unchanged by this phase.
