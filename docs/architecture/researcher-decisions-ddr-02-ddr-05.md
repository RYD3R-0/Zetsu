# Researcher decisions DDR-02, DDR-05 and DDR-07: what was decided and built

## Why this note exists

`DDR-02`, `DDR-05` and `DDR-07` were answered by the researcher in this pass.
DDR-02 and DDR-05 were fully implementable inside the mock-only boundary. DDR-07
is decided and its classification and escalation model is implemented and
enforced, but it stays `PARTIAL` because the live transport it governs is
deliberately disabled and two of its requirements are not built. `DDR-03`
(external research activation) remains deferred: it needs a provider and
data-sanitization model that mock-only scope cannot supply.

This note records each decision, the reasoning, and the residual so a later pass
does not reopen them by accident.

---

## DDR-02 — Taxonomy granularity and ownership

### The question

> Are subclass IDs the permanent implementation unit? Which team/role owns
> taxonomy changes? How are overlapping classes resolved?

### What the code did before

53 subclass IDs were hardcoded, seeded into `taxonomy_versions`. The
`taxonomy_migrations` table existed and `resolve_entry` followed it, so renaming
had a mechanism — but `add_migration` had **no role gate**: any caller could
record a migration with only a non-empty reason. `classify_entity` accepted any
subclass ID, including a deprecated one, and `alias_of` existed with no stated
semantics. Overlap was expressible but ungoverned.

### The decision

Subclass IDs are a **permanent public identity**. Change is versioned,
append-only, and APPROVER-gated. A retired ID stays interpretable for history but
cannot receive new classifications. An alias must resolve to a canonical ID and
must represent genuine semantic equivalence, not mere relatedness.

Crucially, the registry is **not treated as an unquestionable boundary**: the
system is expected to notice when the taxonomy stops fitting what it observes, and
to propose change. Governance and discovery are deliberately separate acts.

### What was built

`src/research_core/taxonomy_intelligence.py`

- **`observe(...)`** records what an investigation actually encountered,
  separately from classification. An observation that resolves to no subclass is
  stored with `coverage_gap = 1` rather than dropped, because a silent drop is
  how a taxonomy gap becomes invisible.
- **`detect_gaps()`** finds three deterministic signals: unmapped observations,
  entities classified into several subclasses at once, and alias pressure (an
  identifier still being reached through migration often enough to suggest the
  canonical ID is not the one in use).
- **`draft_proposal(...)`** records a proposal with its reasoning, supporting
  Evidence, and a **computed impact assessment** — counts of affected
  classifications, findings that could cite the entry, and coverage links. An
  approver needs the blast radius, not a paragraph.
- **`decide(...)`** is APPROVER-only, always attributed, and single-shot: a
  decided proposal cannot be re-decided.
- **`apply(...)`** requires `APPROVED`, writes a migration, and **retires the
  aliased entry** by setting `alias_of` and `lifecycle_status = 'DEPRECATED'`.
  Writing only the migration would leave an entry that still looked canonical.
- **`classify_with_governance(...)`** refuses a retired ID for a new
  classification while leaving it resolvable for history.

`resolve_entry` now follows `alias_of` when the entry is not `ACTIVE`, and
deliberately does **not** let a bare migration row redirect a live identifier.

CLI surface: `taxonomy gaps`, `taxonomy propose`, `taxonomy proposals`,
`taxonomy decide`, `taxonomy apply`, and `taxonomy classify` routed through the
governance wrapper. A refusal prints a JSON error document and exits 2, matching
the rest of the CLI.

### Residual

- Ownership in a deployed team is still a single-APPROVER model. The question
  "which role owns the taxonomy when several people can approve" is not answered.
- There is no review panel to rank competing proposals, so two proposals that
  contradict each other can both be approved.
- **Nothing consumes `detect_gaps` automatically yet.** Discovery is callable and
  tested, but no scheduled job runs it, so the adaptive capability exists without
  being exercised unless an operator asks. Wiring it into the scheduler is the
  obvious next step and is deliberately not done here: a system that
  spontaneously proposes taxonomy changes needs an escalation policy first.

---

## DDR-05 — Composite chain conclusion semantics

### The question

> What are the aggregate conditions for a chain conclusion? How are component
> negative results, partial support, and conflicting Evidence combined?

### What the code did before

```python
valid = True
for step in steps:
    if not evidence_ids:
        valid = False
    ...
outcome = "VERIFIED" if valid else "INVALID_VERIFICATION"
```

Two outcomes, and `valid` conflated three situations: a step tested and
supported, a step tested and **negated**, and a step **never tested**. All
non-supported cases produced `INVALID_VERIFICATION`, so a chain that was *broken*
and a chain that was merely *incomplete* recorded identically, and no chain could
be meaningfully partial.

### The decision

Three-valued per step, weakest-link aggregate:

| Per-step results | Chain outcome |
|---|---|
| all `SUPPORTED` | `SUPPORTED` — confirms |
| any `NEGATED` | `NEGATED` — disproves, regardless of the others |
| otherwise (any `UNTESTED`, no `NEGATED`) | `UNTESTED` — unresolved |

A chain is only as strong as its broken link, so one negated step disproves the
composite claim. Confirm still requires *every* step, which preserves the
previous all-or-nothing guarantee for the positive case while making the negative
and incomplete cases distinguishable.

### What was built

- `ChainStepResult` in `entities.py`: `SUPPORTED` / `NEGATED` / `UNTESTED`.
- `ChainVerificationService.verify` resolves each step's result, persists the
  resolved results (not the raw input), and aggregates by the table above.
- A step that **declares** `SUPPORTED` without usable Evidence is downgraded to
  `UNTESTED`: claiming support is not support.
- An unknown declared result is refused rather than coerced.
- An undeclared step is inferred from whether it cited readable Evidence, so
  existing callers keep working.
- The **finding-level** verification outcome stays in its own vocabulary: only a
  fully supported chain writes `VERIFIED`. `SUPPORTED`/`NEGATED`/`UNTESTED`
  cannot leak into `verifications.outcome`, so the finding qualification guard
  cannot read chain vocabulary as support.

`tests/test_chain_aggregation.py` (9 tests) covers every transition, the
negated-outranks-untested case, the tested-negative-vs-never-tested distinction
that this replaced, and per-step persistence.

### Residual

- Confidence weighting across steps is deliberately **not** implemented. A
  partially supported chain is `UNRESOLVED` rather than scored, because no
  threshold has been calibrated and an uncalibrated score is a number that looks
  meaningful and is not.
- "Conflicting Evidence" is handled only in the weak sense: a step whose Evidence
  cannot be read is `UNTESTED`, not `CONFLICT`. Two pieces of Evidence that
  contradict each other within a single step are not detected; that needs a
  per-step conflict rule, which is a larger design question than DDR-05 asked.

---

## Verification for this pass

- `tests/test_taxonomy_intelligence.py` — 23 tests (18 governance/intelligence,
  5 CLI).
- `tests/test_chain_aggregation.py` — 9 tests.
- Revert experiments: 4 governance guards and 4 aggregation guards were removed
  individually; each removal failed a specific test, and every patched file was
  restored byte-identically. 8/8 load-bearing.
- Registry updated through its generator: `DDR-02` and `DDR-05` are now
  `COMPLETE` / `LOCAL_REAL_IMPLEMENTATION` / `APPROVED`, with their test and
  evidence citations. The generator previously skipped overrides for decision
  entries, so it kept reporting `DEFERRED` for decisions that had been answered;
  that is fixed, and the remaining deferred count is 4.
- `docs/architecture/remaining-work-analysis.md` counts were corrected to match
  the regenerated registry (305 placeholder of 333 `PARTIAL`, 28 open), and the
  test that pins those counts passes.

---

## DDR-07 — Live state-changing approval model

### The question

> What execution/approval model applies to POST/PUT/PATCH business/file tests in
> a future live phase? Current Mock-Only runtime uses read-only simulations.

### What the code did before

`LocalEgressBroker` already implemented the hard parts of *permitting*: a
single-use, operation-bound permit with an operation fingerprint, a TTL, and a
denial path that records an event. What it did not have was a policy for *what
may be permitted*. The broker checked that a request matched the operation it was
authorised for, not whether the operation was one that changes state. A GET that
reads a page and a DELETE that destroys an account reached the same check.

### The decision

Three tiers, deny-by-default, classified by **effect rather than method**:

| Tier | Meaning | Requirement |
|---|---|---|
| `READ_ONLY` | observes or retrieves | existing single-use permit + scope/policy |
| `STATE_CHANGING` | modifies application state or business data | one human approval bound to the exact request fingerprint, plus a stated recovery plan |
| `DESTRUCTIVE` | potentially irreversible or unusually high impact | two **distinct** approvers |

Plus four things the decision insists on:

- **Absence must not authorise.** An operation whose effect cannot be established
  is refused, not assumed safe.
- **Consent is not an override.** Scope, eligibility and policy are evaluated
  before approvals are counted, so no number of approvers can make a prohibited
  operation run.
- **Approval binds to one exact request.** Consent for one operation does not
  authorise a materially different one.
- **Minimum harm first.** A ranking of verification strategies, with "stop at the
  safest defensible level and state the uncertainty" always visible.

### What was built

`src/research_core/effect_authorisation.py`

- **`classify_effect(...)`** — deterministic and total. Methods are treated as a
  *hint* only. A read verb naming a mutating action is escalated, and a declared
  `READ_ONLY` that names a mutation is refused rather than believed, because
  believing it is exactly how a caller talks its way past the gate. An unknown
  method yields `UNKNOWN` confidence, which is refused.
- **`EffectAuthoriser.authorise(...)`** — checks, in order: effect established,
  policy permitted, rollback plan present for state changes, then the required
  number of *distinct* approvers for the exact fingerprint. The ordering is the
  point: policy refusal precedes approval counting so consent cannot resurrect a
  prohibited action.
- **`MinimumHarmPlanner`** — ranks strategies from
  `RESEARCHER_CONTROLLED_ACCOUNT` down to `DESTRUCTIVE_PROBE`, filters out
  state-changing options when authority does not permit them, and returns an
  explicit `stop_here` result rather than silently escalating.
- The **egress broker now classifies before issuing a permit**, so the mock path
  exercises the same gate a live path would, and the permit records the tier it
  was granted under.
- Every authorisation — permitted **or refused** — is persisted with tier,
  confidence, reasons and approvers (`effect_authorisations`). A refusal is the
  more important record: it is what shows the gate was reached.
- `zetsu effect classify|authorise|history` exposes the model to an operator; a
  refusal exits 2 with the reason.

### What is deliberately NOT built, and why it is recorded as `PARTIAL`

The decision asks for considerably more than a classifier, and only part of it is
implementable in mock-only scope:

1. **Ownership and authorization-boundary intelligence.** The decision requires
   distinguishing researcher-controlled entities from third-party entities and
   unknown ownership, evidence-backed rather than inferred from identifiers. What
   exists is account-session records; there is no ownership graph, no
   third-party/unknown classification, and nothing that reasons about an
   application's expected authorization model. This is the largest gap.
2. **Autonomous minimum-harm planning.** `MinimumHarmPlanner` ranks and
   recommends; it does not act on the recommendation, and nothing automatically
   chooses a safer strategy from observed application behaviour.
3. **Live enforcement.** The model is enforced at the mock broker. `LIVE_TRANSPORT_ENABLED`
   remains `False`, so it has never authorised a real operation. Enabling that is
   a separate, explicitly reviewed change, not an incidental one.
4. **Methodology research integration.** The decision's research-agent requirement
   is governed by `DDR-03`, which is still deferred.

`DDR-07` therefore remains `PARTIAL` / `DISABLED` in the registry with these
gaps named, rather than being marked complete on the strength of the classifier
alone.

### Residual

- A rollback plan is recorded but never *verified*. The decision is explicit that
  a plan must not be treated as proof of reversibility, and the implementation
  honours that by not claiming otherwise — but nothing checks that a stated plan
  is achievable.
- Two approvers are required for `DESTRUCTIVE`, and nothing prevents those two
  identities being controlled by one person. The model enforces distinctness of
  identity, not independence of interest.
- Conflict between pieces of Evidence within a single destructive probe is not
  detected here; that remains the DDR-05 residual.

---

## Review round: what adversarial review changed

A reviewer attacked all five changes. Three findings were real and are fixed;
several were not, and checking them against the source mattered — one "blocker"
did not exist.

### Real, and fixed

**A non-supporting chain left a `CONFIRMED` finding confirmed.** The chain wrote
`NOT_VERIFIED` but never touched the finding's qualification, so a finding
confirmed by an earlier verification stayed `CONFIRMED` after a later chain
negated or failed to establish it. Qualification was outliving the verification
that justified it — the state desynchronisation this project keeps closing. A
non-supporting chain now withdraws `CONFIRMED` to `UNRESOLVED` (not
`NOT_EXPLOITABLE`: a negated or untested chain is not proof the condition is
absent).

**A stored panel PASS outlived the finding it judged.** `report_handler` recorded
the panel, then a later edit to the finding's impact left the stored PASS in place
and readiness honoured it. Panel reviews now carry a snapshot digest of the fields
the verdicts depend on, and readiness reads `current_pass`, which ignores any
review whose digest no longer matches. Editing the finding forces a fresh review.

**A `NEGATED` step with no Evidence could disprove a chain.** Disproof is a claim
about the target, so it needs Evidence the same way support does. Declaring
`NEGATED` and citing nothing is now refused rather than recorded as settled.

**Effect approvals were replayable and self-grantable.** `_approvals_for` counted
distinct approvers for a matching fingerprint but never asked *when* they approved,
whether the approval had already been spent, or who was asking. An approval now
must be unconsumed, no older than the request, and not granted by the requester, so
the researcher is the sole approval authority. The two-approver rule was withdrawn
by decision: with a single authorised approver it deadlocked every operation the
researcher initiates, since the only person who could approve was also the person
asking. Independence of identity is no longer a property of the model; scope, ROE
and prohibition checks carry the control instead.

**`DEPRECATE` stranded historical classifications.** A retired entry with no
replacement stayed resolvable only to itself while refusing new classifications,
so every historical citation pointed at a dead end. `DEPRECATE` now requires
`replacement_id`, and applying it writes the alias and retires the entry, so
`resolve_entry` follows the replacement. Retired stays different from deleted.

**A failed Evidence read was still cited.** In the chain verifier the append sat
outside the `try`, so an id whose verified read raised was written into the
verification's `evidence_ids` while its step degraded to `UNTESTED` — the record
cited Evidence that had failed verification. The append now happens only on
success, and any exception type marks the step unsupported instead of aborting the
run.

### Claimed, checked, not real

- **"Empty chain produces SUPPORTED → CONFIRMED."** False. `verify` raises
  `"A verification chain requires at least one step"` before any aggregation, and
  a live call confirms it: `ValueError` and the finding stays `CANDIDATE`. The
  reviewer was working from excerpts, not the source.
- **"`all_passed` can be reached with caller-supplied roles."** False. `PANEL_ROLES`
  is a hard-coded four-tuple and `review` computes `missing` against it.
- **"`REPRODUCE` accepts any verification."** Half true, now fixed: it took the
  latest row but ignored its outcome. It now requires the latest outcome to be
  `VERIFIED`. The underlying claim ("uses any verification") was wrong — it
  already used the latest.

### Accepted with the residual recorded

- **Sanitisation is a detector, not a guarantee.** An unlabelled high-entropy
  string, a base64 or percent-encoded identifier, or a token split across a blob
  is not matched. This is latent rather than live (`EXTERNAL_RESEARCH_ENABLED` is
  `False`), and the module docstring should be read as "refuses what it
  recognises" rather than "nothing sensitive can leave".
- **CRITERION and IMPACT are presence and phrasing checks.** A hollow finding can
  satisfy them, and appending the word "observed" flips IMPACT. They raise the
  floor; they are not a substitute for the human review step.
- **NOVELTY is narrow.** It compares class plus a regex-extracted endpoint within
  one engagement, and its rationale says so.
- **Two identities can still satisfy a two-approver rule**; distinctness of
  identity is not independence of interest.
