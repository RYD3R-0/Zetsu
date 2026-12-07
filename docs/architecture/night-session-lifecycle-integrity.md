# Night session: lifecycle integrity audit

**Status:** work record, not an architecture decision. This note records what was
found, what was fixed, and what is still open during one extended autonomous
session. It is written to be falsifiable: every claim names the file and line it
can be checked against.

## What this session set out to do

The starting point was a study of four externally cloned repositories
(`docs/architecture/external-knowledge-study.md`) and the question of whether any
of their methodology should be imported. The honest answer turned out to be that
the most valuable import was not a new feature at all: it was the discipline of
asking whether Zetsu's *own* gates actually gate anything.

That question produced a single, repeatable defect class.

## The defect class

> **A gate whose pass condition is satisfied by absence.**

In several places, a guard was written so that "nothing bad was recorded" and
"nothing was ever checked" produced the same verdict. Each one looked correct in
isolation and each one made the surrounding machinery decorative.

| ID | Site | The shape of the bug |
|---|---|---|
| DEF-051 | `VerificationEngine.verify` | "could not verify" was written as `NOT_EXPLOITABLE`, i.e. absence of evidence became evidence of absence. |
| DEF-052 | both orchestrator critic call sites, `factory.critic_handler` | `material_objection=False` was passed by the caller, so the critic could not object. |
| DEF-053 | `Store.set_finding_qualification` | no transition guard at all: any value, any order, and `CONFIRMED` reachable with no verification. |
| DEF-054 | `Store.update_hypothesis` | `conclusion` and `lifecycle` accepted any string. |
| DEF-055 | `Store.update_agent_task` | `state` accepted any string. |
| DEF-056 | `ReportWriter.readiness` | zero critic reviews evaluated to "no material objection". |
| DEF-057 | `create_verification`, `create_critic_review` | outcome strings were free text, and an unknown critic outcome cleared readiness. |
| DEF-058 | `transition_lead_lifecycle` | the related-record precondition was skipped entirely when `related_id` was empty. |
| DEF-059 | `conclude_hypothesis` | conclusions were enforced in the engine, not the store: `CONFIRMED` with zero verifications. |
| DEF-060 | ~18 store methods | **(partially open)** remaining free-text status columns, enumerated. |
| DEF-061 | `python -m research_core.cli` | exited **0** having done nothing: no `__main__` guard, so a silent no-op looked like success. |
| DEF-062 | `CheckpointService.restore_live_state` | restore wrote lifecycle values straight from checkpoint JSON; a hand-built checkpoint could inject an arbitrary task state. Mitigated by closed-vocabulary value validation and an HMAC-SHA256 signature (checkpoint version 3). |
| DEF-063 | `Store.create_verification`, `record_conclusion_verification` | any caller could mint a `VERIFIED` row, making the CONFIRMED provenance requirement decorative. |
| DEF-064 | `transition_lead_lifecycle`, `record_finding_for_leads` | a Lead reached `CONFIRMED_VULNERABILITY` when its finding was merely created, i.e. still `CANDIDATE`. |
| DEF-065 | `critic_evidence.derive_critic_review` | the critic could cite Evidence the verification never reviewed, so both checks passed about different observations. |

Full write-ups, including reproduction and residual risk, are in
`docs/testing/defect-registry.md` (ZETSU-DEF-051 … 060).

## What now enforces each rule

- **DEF-051** — `src/research_core/verification.py`: `VERIFIED` writes `CONFIRMED`;
  every other outcome writes `UNRESOLVED`. The stored rationale carries a
  per-outcome note so the two cases remain distinguishable later.
- **DEF-052** — `src/research_core/critic_evidence.py` derives the verdict from
  seven stored-state checks (`finding_exists`, `evidence_present`,
  `evidence_owned`, `evidence_readable`, `verification_present`,
  `no_open_objections`, `finding_not_refuted`). `material_objection` is computed
  from the check results themselves, not from the presence of explanation
  strings, so a future check added without a matching reason still fails closed.
  `factory.critic_handler` treats the derived verdict as a **floor**: a task
  payload may raise an objection but may not clear one.
- **DEF-053** — `src/research_core/research_store.py`: an explicit transition
  table, plus, for `CONFIRMED`, four conditions read inside the same immediate
  transaction as the `UPDATE`:
  1. latest verification outcome is `VERIFIED`;
  2. it cites at least one Evidence id;
  3. it carries deterministic provenance
     (`DETERMINISTIC_ENGINE` / `local-verification-engine` /
     `DETERMINISTIC_VALIDATION`);
  4. it is newer than the most recent downgrade to a cautionary state.
  Condition 4 is what makes "a refutation cannot be undone by a stale record"
  actually true. Layer 1 alone was reviewed and found forgeable.
- **DEF-054 / DEF-055** — closed-vocabulary validation against the enum-derived
  sets that already defined the legal values.
- **DEF-056** — a `critic_reviewed` check, so readiness requires an actual review
  *and* that the review was non-material.

## How the fixes were validated

Each fix has a regression test that was demonstrated to be **load-bearing** by
reverting the fix and watching the test fail:

| Fix | Revert experiment result |
|---|---|
| DEF-051 | reverted line → 4 of 5 tests fail |
| DEF-052 | one call site reverted to `False` → source-lock test fails with a precise message |
| DEF-053 | guard disabled → 5 of 12 fail; table weakened → table-wide property test fails; freshness removed → stale-recovery test fails |
| DEF-054 | vocabulary check disabled → the bogus-conclusion test fails |
| DEF-056 | gate reverted to the fail-open form → the unreviewed-readiness test fails |

Targeted suites were run after every change. Numbers below are from the runs
recorded during the session, not estimates:

- 116 tests across every file touched by the fixes (qualification, hypothesis
  vocabulary, critic, verification, readiness, handoff, lead intelligence, claim
  evidence binding, conclusion-version binding, consumption race, provenance
  batch, mock pipeline) — all passing;
- 40 campaign and class-sweep tests — all passing;
- 22 integration tests specifically for the readiness strictness — all passing;
- 55 registry/audit/handoff/mock-pipeline tests — all passing;
- the CLI entry-point tests (3), including a subprocess run proving a real
  `state.sqlite3` is produced and that a permissive data directory exits non-zero.

The full suite contains 1,117 test methods. Its definitive result for the final
frozen tree is recorded separately and must be quoted from that run's exit code.

## An independent review changed the design three times

The first version of the DEF-053 `CONFIRMED` guard was reviewed and **rejected**
with a working exploit: an `outcome="VERIFIED"` row with an empty evidence list
satisfied it, and one stale `VERIFIED` row let
`NOT_EXPLOITABLE → UNRESOLVED → CONFIRMED` succeed with no new verification.

The rebuilt version was reviewed again and **rejected again**:

- it allow-listed a single verifier name, so `ChainVerificationService` — a
  legitimate deterministic verifier — raised *after* committing its rows. That
  was a regression I introduced, caught by an existing test;
- the freshness rule only applied when the *current* state was cautionary, so
  `NOT_EXPLOITABLE → UNRESOLVED → EXPLOITABLE → CONFIRMED` laundered a stale
  verification past it;
- my self-transition handling wrote a downgrade event for a no-op, which
  invalidated a genuinely fresh verification.

All three are fixed and each has a regression test that was shown to fail when
the fix is reverted. A third independent audit then enumerated 70 status-writing
methods, confirmed which are guarded, and identified the ones that are not
(DEF-057 … 060).

This sequence is worth recording because it is the clearest evidence in the
session that the review step was doing work rather than confirming what had
already been decided. On this defect, the first two designs were wrong.

## Corrections made to documentation

Documentation that overstated or understated reality was treated as a defect:

- `docs/architecture/external-knowledge-study.md` — the header, §3 A1/A3/A8/A12
  rows, §5 R1/R3, and §7 items 2–3 still described DEF-051/052/053 as open. They
  now record the repair plus the specific residual, with current line numbers.
- `docs/architecture/phase18-progress-and-limitations.md` — two stale claims were
  corrected: multi-record provenance was described as still refused (it is
  implemented, `PlaybookProvenanceService.record_batch`), and the downstream
  verification-consumption race was described as unprotected (it is narrowed,
  with a documented residual window). A "Three changes" list that contained four
  items was corrected.
- `docs/architecture/architecture-requirement-registry.json` — D07 and D11
  remain `PARTIAL`; their `tests`, `evidence`, and `remaining_work` now name the
  real regression tests and the real remaining gaps instead of the shared
  placeholder sentence.

## What is still open (stated, not hidden)

1. **Hypothesis conclusions are now store-enforced (DEF-059, closed).**
   `conclude_hypothesis` requires a `VERIFIED_POSITIVE` conclusion verification
   before writing `CONFIRMED`, read in the same transaction as the update.
   `DISPROVEN` deliberately requires none: disproving is the safe direction, and
   demanding a verification for "we could not establish this" would push callers
   to leave hypotheses unresolved instead. One fixture that used `CONFIRMED` as
   setup now records a real verification through a named helper.
2. **~18 status columns remain free text (DEF-060).** Enumerated in the
   registry, highest-consequence first. `add_asset` and
   `set_evidence_lifecycle` were fixed in this pass because they feed scope
   eligibility, readiness, and retention; the rest are audit/history columns or
   precondition gaps on scheduler jobs and sessions.
3. **Critic ownership.** `CriticEngine.review` still accepts a caller-supplied
   boolean in its signature. The guarantee lives in its three production callers.
4. **Critic evidence binding.** The critic checks that a `VERIFIED` verification
   exists, not that the verification's Evidence ids are the ones cited. That
   binding is enforced at the qualification gate (DEF-053 conditions 2–3).
5. **Verification writers are now gated, with a stated boundary.** A caller
   can no longer reach `create_verification` (or
   `record_conclusion_verification`) without holding a writer capability, so the
   outcome *vocabulary* (DEF-057) and the writer (DEF-063) are both closed. The
   capability is a `ContextVar` in `verification_writer.py` mirroring
   `dispatch.py`'s dispatch grant: `require_verification_writer()` raises rather
   than returning a default, the identity set is closed, and only the three
   verification engines enter a scope. This is an application-level guard, not a
   sandbox: in-process code with import rights can still assert a scope, which
   makes the bypass a reviewable act in code rather than an accident. That
   residual is real and is recorded in DEF-063.
6. **No review panel.** There is still one critic, not the role-separated
   REPRODUCE / NOVELTY / CRITERION panel the external study recommends. The
   single critic is now at least internally coherent: DEF-065 made it bind the
   Evidence it cites to the Evidence the latest verification actually reviewed,
   so the verification and the objection can no longer be about different
   observations.
7. **Legacy databases.** Rows written before these fixes may hold values the new
   tables refuse. Such rows cannot be advanced without a fresh verification, and
   an unrecognised stored value is refused rather than silently repaired. There
   is no migration.
8. **The registry placeholder.** 305 of 335 `PARTIAL` registry entries (measured
   in this pass) still carry the same shared `remaining_work` sentence. D07, D11,
   and D12 were corrected because they were the entries this session actually
   worked on; the other 305 remain an honesty gap.
9. **Checkpoint restore validates values and the digest is now keyed
   (DEF-062).** Restore validates task state, investigation state, hypothesis
   conclusion, and hypothesis lifecycle against closed sets (the last two derived
   from the enums, so they cannot drift) and refuses the whole restore on an
   unrecognised value, leaving live rows untouched. Confirmed against a real
   checkpoint carrying 113 tasks, 10 investigations and 167 hypotheses, which
   restores cleanly — so this is not a false-rejection risk. The format decision
   was taken: checkpoints are written at version 3 with an HMAC-SHA256 signature
   under a dedicated `checkpoint-keys/checkpoint.key` (32 bytes, 0600,
   owner-only directory, symlink-refusing), deliberately separate from the
   Evidence key so rotating Evidence keys cannot invalidate checkpoints.
   Version 2 checkpoints still restore through the old unkeyed digest so an
   upgrade does not strand local state; `inspect()` reports `signature` and
   `authentic`. Signature stripping — rewriting a signed checkpoint as version 2
   with the HMAC removed — is refused by comparing the checkpoint's creation
   time against the Engagement's earliest signed checkpoint, since a downgrade
   necessarily produces a new row after that epoch while a genuinely old
   checkpoint predates it. `require_authentic=False` is the explicit escape
   hatch. What this does **not** provide is remote
   attestation: it authenticates the holder of the local key file, so a caller
   who can read the key can forge a checkpoint.
10. **Full-suite evidence.** The definitive full-suite run for this tree is
   recorded separately; any claim about it must quote the actual exit code from
   that run, not an intermediate targeted run.

The two decisions above are pinned by
`tests/test_verification_writer_and_signing.py`: `VerificationWriterGateTests`
(5), `ConclusionVerificationWriterTests` (6), `CheckpointSignatureTests` (12)
and `CheckpointPromotionTests` (6).
They cover the refusal of a direct write on both verification tables, the
closed identity set, the fail-closed absence case, the `conclude_hypothesis`
provenance check, HMAC signing and tamper refusal, legacy version-2 restore,
`require_authentic`, and key-file custody (world-readable key, permissive key
directory, symlinked key). Every one of the thirteen guards was revert-tested:
removing it fails a specific test, and each patched file was restored
byte-identically. `CheckpointSignatureTests.test_world_readable_key_file_is_refused`
exists because an independent reviewer noticed the key-permission check was the
one guard no test exercised — the mode assertion only certified the mode at
creation time, which `os.open(..., 0o600)` supplies on its own.

Two further holes were found by reviewing the signature work rather than by
running it. Restore wrote `hypotheses.conclusion` directly, so a checkpoint
could promote a hypothesis to `CONFIRMED` while bypassing the DEF-059
provenance rule entirely; restore now requires the same deterministic
`VERIFIED_POSITIVE` row that `conclude_hypothesis` does, and stays idempotent
for a row that is already `CONFIRMED`. And a version-3 checkpoint relabelled as
version 2 was accepted by the permissive default — signature stripping. That is
now caught twice: by rejecting a version-2 label that still carries version-3
fields, and by comparing the row's creation time against the Engagement's
earliest signed checkpoint, since a downgrade necessarily produces a newer row
than the genuine legacy file it imitates. Because an epoch computed only from
the rows it polices would vanish if those rows were deleted, `create()` also
writes an owner-only `signed-epoch` marker beside the key, and restore falls
back to it when no signed row survives.

A third hole surfaced only under adversarial review: the claim fingerprint that
`record_conclusion_verification` binds at write time was never checked when a
verification was used to promote a hypothesis, so a verification recorded for an
earlier claim survived a revision and confirmed a claim nobody had tested. Both
promotion paths now compare it. The threat model for all of this is a caller
using the public `Store` API, not an actor writing the SQLite file directly —
that actor already owns everything the checkpoint is meant to protect.

## One clarification added during the full-suite run

`egress.is_local_mock_destination` returns True for every private literal,
including link-local cloud-metadata addresses such as `169.254.169.254`. This
looks alarming in isolation, so it was checked and documented rather than
quietly changed:

- the **mock** broker uses the predicate as an *allow* gate and makes no network
  call, so accepting a metadata address there sends nothing;
- the **live** transport uses the same predicate as a *refuse* gate
  (`live_transport.py:784`), so anything it matches is rejected as belonging to
  the mock broker.

The over-broad answer therefore fails **closed** on the one path that could send
traffic. Narrowing it to "loopback only" without deciding what should happen to
private-range targets on the live path would make those addresses *eligible* for
the live transport — the opposite of the intent. The docstring now states this
explicitly so a future reader does not "fix" it in the unsafe direction. The
change is docstring-only: the function body is byte-identical, which was
confirmed by comparing the AST with docstrings stripped.

## Next-pass plan for DEF-060 (written down so it is not re-derived)

Each item below was reproduced by the independent audit and is left open on
purpose, because each is a separate behaviour change with its own blast radius.
Ordered by consequence, not by ease:

1. **`finish_scheduler_job` (fixed in this pass).** It now requires a claimed
   state (`LEASED`, or `READY` only for `CANCELLED`) and refuses to re-finish a
   terminal job, so an unclaimed job can no longer be marked `COMPLETED` and a
   completed job can no longer be rewound. Pinned by
   `tests/test_scheduler_job_lifecycle.py`; disabling either guard fails a test.
2. **`set_evidence_lifecycle`.** Fixed in this pass at the store boundary (state
   vocabulary, non-empty rationale, evidence/engagement agreement). Kept here only
   so the next pass can confirm the retention path still behaves.
   **`add_asset` eligibility** is also fixed, and the fix needed widening once: two
   vocabularies (`AssetEligibility` and `TestingEligibility`) legitimately reach
   that column, and the first guard allowed only one, breaking a real fixture.
3. **`update_researcher_session`** allows `CLOSED -> ACTIVE`, resurrecting a
   closed durable session, and does not check existence. Fix: refuse
   `CLOSED -> ACTIVE` and raise on an unknown id.
4. **`update_feature_investigation_model` and `append_feature_review_record`.**
   Two write paths for the same review dimension; one is guarded
   (`set_feature_review_outcome`), the other is not. Fix: validate both against
   `FeatureReviewOutcome`.
5. **`create_account_session.auth_state`**, **`add_discovery_record.state`**,
   **`add_crawl_page.state`**, **`update_campaign_loop.state`**,
   **`create_campaign_loop.state`**: free text. `campaign_loop` only resumes
   loops whose state is `ACTIVE` or `PAUSED_BY_RESEARCHER`, so a nonsense value
   silently strands the loop — this is the one in the group with real
   consequence.
6. **Audit-only columns** (`record_model_invocation.outcome`,
   `record_task_attempt.state`, `record_egress_event.outcome`,
   `record_evidence_access.outcome`, `create_report_outcome.status`,
   `update_knowledge_item.confidence`, `create_verification_chain.outcome`):
   lowest priority; they are history rather than gates. Validate the vocabulary
   for consistency, not because a wrong value can gate anything.

Both items that were deliberately held back pending a design decision are now
**decided and implemented**:

- **`verification provenance` (DEF-063)** — the writers are internal. The
  outcome vocabulary can no longer be spoofed (DEF-057), the guard requires
  deterministic provenance (DEF-053), and `create_verification` /
  `record_conclusion_verification` now require an active writer capability. The
  identity set is closed, `require_verification_writer()` fails closed, and
  `conclude_hypothesis` now checks the `verifier_kind` and `guarantee` its query
  already fetched. The boundary is stated rather than implied: this is an
  application-level guard, not a sandbox.
- **The checkpoint digest (DEF-062)** — HMAC-SHA256 at checkpoint version 3
  under a dedicated local key, with version 2 still readable through the legacy
  unkeyed digest so an upgrade does not strand local state. The residual is key
  custody, not cryptography: whoever can read the key can forge a checkpoint.

`conclude_hypothesis` (DEF-059) was on this list earlier and is now **fixed**
on both write paths.

## Boundary re-checked at the end of the session

The safety posture was re-verified directly rather than assumed:

- `live_transport.LIVE_TRANSPORT_ENABLED is False`
- `tool_catalog.EXTERNAL_MCP_EXECUTION_ENABLED is False`
- no `requests`, `httpx`, `urllib.request`, or `socket.connect` import exists
  anywhere in `src/research_core/`

So the whole session's work stayed inside the mock-only boundary required by
`AGENTS.md`. Nothing here added or enabled egress, and the seven defects above
made existing gates stricter, not looser.

## Where the value actually came from

Ordered by how much they mattered, not by how hard they were:

1. **Asking whether each gate could ever say no.** Every defect here was
   introduced by a check that looked right and could not fail. A single question
   — "what input makes this return False?" — found all seven.
2. **Adversarial review of my own fix, twice.** The first two versions of the
   `CONFIRMED` guard were both wrong in different ways, and both were caught only
   because a reviewer tried to break them instead of reading them.
3. **Revert experiments.** A regression test that has never failed is a claim,
   not evidence. Every fix was validated by removing it and watching a specific
   test fail.
4. **Refusing to over-claim.** Some things stayed open (DEF-060's audit-level
   columns, the review panel, checkpoint key custody) and were written down as
   open rather than half-fixed and described as done. Others were
   reopened after a first, wrong fix (DEF-053) or found only after a second pass
   (DEF-059's second write path). The distinction between "fixed and proven" and
   "known and not fixed" is the point of the defect registry.

## Functional checks performed by hand (not only by tests)

Tests are the primary evidence, but a passing suite can coexist with a feature
that does nothing. These were run directly against the product:

- **CLI demo.** `python -m research_core demo --data-dir <dir>` produced
  `execution_status: COMPLETED`, `policy_outcome: ALLOW`,
  `network_request_sent: false`, a real `evidence_id`, and a `state.sqlite3` on
  disk. This is what exposed DEF-061.
- **CLI refusal.** The same command against a `0777` directory raised
  `PermissionError: Database directory ... must be owner-only`. The refusal is
  correct; what was wrong was that the module path reported it as exit 0.
- **Web UI served.** `WebControlCenter.create_server(port=0)` bound
  `127.0.0.1:<ephemeral>` and `GET /` returned HTTP 200 with HTML.
- **Web UI confinement.** `create_server(host=...)` refused `0.0.0.0`, `::`,
  `192.168.1.5`, and `example.com` with `ValueError` in every case, so the
  loopback-only claim is enforced rather than documented.
- **Earlier in the session:** the scope-ambiguity CLI exit code (2), the scope
  candidate proposer (5 candidates, none for `evil.test`), and the reasoning
  provider (1 claim, `authority_granted: False`).
- **CLI surfaces produce real output.** `full-demo`, `techniques coverage`, and
  `engagement list` each exited 0 and returned structured JSON, so these are not
  stubs.
- **CLI failures are visible.** `engagement show bogus-id` exited 1 with
  `{"error": "engagement not found"}`, and an unknown flag exited 2 with the
  usage message. This is the behaviour that DEF-061 broke on the module path and
  that its test now pins.

## A mistake that happened twice, and what it teaches

Two guards in this session were built with a **narrow allow-list of legitimate
identities**, and both rejected real, correct code:

- the `CONFIRMED` verification guard accepted only `DETERMINISTIC_ENGINE`, so
  `ChainVerificationService` — which is deterministic but has its own identity —
  raised *after* committing its rows;
- the `add_asset` eligibility guard accepted only `AssetEligibility`, so a fixture
  using `TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING` was refused.

The pattern is identical: a closed vocabulary was assumed to have one owner when
it had two, and the guard was written from the call site being looked at rather
than from every call site that exists. The fix in both cases was to enumerate the
real set — `_DETERMINISTIC_VERIFIERS` with three members, and the union of the two
eligibility enums — and to add a test that asserts the set itself, so adding a
fourth identity is a deliberate act rather than an accident.

The general lesson for the next pass: **when adding a vocabulary guard, grep for
every writer of that column first, and assert the accepted set in a test.** A
guard that is too narrow fails loudly in tests but silently rejects production
paths that happen not to be exercised.

## End-to-end proof that the new guard holds on the real product path

The unit tests prove the guard rejects forged state. This proves it does not
*false-reject* the legitimate path — the risk of a strictness change. A full
synthetic class sweep was run on a fresh Engagement:

```
recon DEEP -> class_coverage.run(engagement)
classes_requested: 32   classes_completed: 32   classes_not_completed: 0
findings: 32           qualifications: {'REPORTABLE': 32}
CONFIRMED/REPORTABLE lacking a VERIFIED verification: 0
hypothesis conclusions: {'CONFIRMED': 32}
```

Two things follow, and both matter:

1. The `CONFIRMED` requirement (outcome, Evidence, deterministic provenance,
   freshness) is satisfied by the real execution path. It is not so strict that
   legitimate qualification fails.
2. Not one of the 32 findings reached `CONFIRMED` or `REPORTABLE` without a
   stored `VERIFIED` verification. The invariant the guard asserts is true of
   the data the product actually produces, not just of the tests.

## Authorisation-boundary checks performed by hand

These are the gates a live capability would depend on, so they were exercised
directly rather than trusted:

- **Egress permit is single-use.** `consume` once succeeded; a second `consume`
  of the same permit raised `EgressDenied: Egress permit already consumed`.
- **Egress permit is operation-bound.** Consuming a permit issued for one intent
  against a different URL raised
  `EgressDenied: Permit fingerprint does not match the operation intent`.
- **Egress destination predicate.** `live_transport` treats
  `is_local_mock_destination` as a *refusal*, so the predicate being over-broad
  fails closed (see the note above).
- **Web UI is loopback-only.** `create_server` refused `0.0.0.0`, `::`,
  `192.168.1.5`, and `example.com`.
- **Evidence reads verify integrity.** `read_verified` re-hashes the artifact,
  refuses path escapes, and records the access outcome.

None of these were changed by this session's fixes; they were re-checked because
the fixes made several *neighbouring* gates stricter, and a stricter neighbour is
exactly where a shared precondition can silently break.

## Documentation drift is now partly mechanised

Two documentation figures drifted during this session before anyone noticed
(the placeholder count 308→305, and the specific-item count 27→30). Both were
maintained by hand, and both were wrong in the same direction: they described a
registry that had moved.

`tests/test_remaining_work_documentation.py` now recomputes those figures from
`architecture-requirement-registry.json` and asserts that
`remaining-work-analysis.md` matches:

- the placeholder count and the `PARTIAL` total;
- the specific-work count;
- the section heading number;
- the stated arithmetic *and* that it sums correctly;
- that the per-group counts (`13`, `10`, `4`, `3`) still add up to the total;
- that no `PARTIAL` entry has an empty `remaining_work`.

Rewording the prose is fine; publishing a stale number now fails a test. This is
deliberately narrow — it pins the numbers that actually drifted, not the whole
document, because a test that asserts prose becomes a test nobody maintains.

The larger documentation debt is not mechanised: 305 `PARTIAL` entries still
carry the shared placeholder sentence, and the `doc-code-coherency-audit.md`
records 31 contradictions it found. Those need human attention, not a test.

## Second pass: Lead confirmation timing and critic binding

Two items that D11 and D12 recorded as remaining work were closed in this pass.
Both were the same defect shape as the rest of this session — a gate whose pass
condition was satisfied by absence — and both needed a decision rather than only
a guard.

**DEF-064, Lead confirmation.** A Lead reached `CONFIRMED_VULNERABILITY` as soon
as a finding was created for its Hypothesis. Findings are created as
`CANDIDATE`, so the lifecycle label asserted more than had been established; the
orchestrator's own `_execute_claim_probe` did this on the normal path.
`record_finding_for_leads` documented itself as acting on a "qualified finding"
while performing no qualification check. Adding the check alone would have broken
the orchestrator's immediate linkage, which was in fact correct behaviour for an
unverified finding, so the timing had to move as well: the store now refuses the
transition unless the finding is `CONFIRMED`, and `set_finding_qualification`
promotes linked Leads inside the same transaction that confirms the finding.
Lineage and conclusion are now separate operations — `attach_lead_finding`
records the relationship, the qualification change records the conclusion.

Two alternatives were considered and rejected. Allowing `CANDIDATE` and
documenting the state as provisional would have left the label overstating what
was known. A new intermediate `UNVERIFIED_FINDING` state would have been the
cleanest semantics but changes the vocabulary for every consumer; deferring the
promotion achieves the same honesty without widening the state space.

**DEF-065, critic Evidence binding.** The critic checked that a `VERIFIED`
verification existed and that the Evidence it cited was owned and readable, but
never compared the two. Verifying against Evidence A and citing B satisfied every
check while the two judgements were about different observations. A new
`evidence_bound_to_verification` check requires the cited set to be a subset of
the verified set, so a critic may narrow its reading but not widen it.

The new check is worth a note on method: when first written it passed its own
tests and looked finished. The revert experiment showed that removing it broke
nothing, because no existing test ever cited Evidence the verification had not
reviewed. The guard was real but unproven, and the tests were added because the
mutation failed to fail. That is the same lesson as the earlier key-permission
check, and it is the reason every fix in this document is paired with a specific
test rather than a general suite run.

A second vacuity was closed in the same check. With a `VERIFIED` verification
and an empty cited list the subset relation is trivially true, so the check
reported success while comparing two empty sets. `evidence_present` already
rejected the finding, which is why no test noticed; the binding check now fails
explicitly when there is nothing to bind.

### What adversarial review changed about the Lead fix

The first version of DEF-064 was wrong in three ways that its own tests did not
catch, and all three came from a reviewer attacking the patch rather than
reading it:

1. **The link was still writable.** `attach_lead_finding` issued an
   unconditional `UPDATE leads SET finding_id`, so a confirmed Lead could be
   re-pointed at a `CANDIDATE` finding — the original defect, reached by writing
   the column instead of the lifecycle. Guarding a transition while leaving the
   column writable guards nothing.
2. **The lineage check was not anchored.** `lead_hypotheses` is many-to-many, so
   "the Lead informed some hypothesis" admitted a finding produced by a
   different hypothesis. The check now uses the finding's own `hypothesis_id`.
3. **Promotion was one-shot.** Riding the qualification edge meant a Lead
   attached after its finding was already confirmed was never promoted.
   `attach_lead_finding` now promotes in that case.

The fix also gained a demotion path, because a one-directional invariant is not
an invariant: if confidence in a finding is lost, the Leads citing it move from
`CONFIRMED_VULNERABILITY` to `NOT_VULNERABLE` with a recorded lifecycle event.
Leads already at `REPORTABLE_FINDING` are deliberately untouched — reporting is a
separate decision with its own record.

The general lesson, which this session kept relearning: a guard on the transition
function is not a guard on the state. Every write path to the column has to be
enumerated, not just the one the API makes obvious.
