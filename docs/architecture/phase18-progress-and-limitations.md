# Phase 18 — progress and limitations

## Source provenance and review

The Phase 16 source snapshots were authored summaries, not verified captures of
external source pages. This corrects the stronger provenance claims in the
Phase 16 report. Source hashes bind stored content; they do not prove that it
authentically represents an external source.

For fresh databases, the current importer creates authored summaries labelled
`UNREVIEWED`. It skips existing v1 records, so older databases may retain
misleading labels. No database was inspected to determine whether this applies
to any particular installation.

The sourced playbook drafts still require independent source review and human
methodology review. The importer ships **40** authored drafts whose union is
**43 of 53** taxonomy classes (measured from `sourced_playbooks()`, not carried
forward from an earlier phase). A seeded database additionally holds the legacy
class playbooks, so a stored-versus-authored count will differ from these
numbers; always state which one is being quoted.

## Requirement registry honesty

`scripts/phase10_audit.py` classified every entry of kind `implementation_adr`
as `FULLY_IMPLEMENTED` unconditionally, without checking whether any test was
cited. At the time of the fix the ledger held eighteen `COMPLETE` entries,
fourteen of them ADRs with an empty `tests` list, so the completion count was
structurally misleading. The current registry holds **17** `COMPLETE` entries
(14 ADRs plus `MOCK-01`, `MOCK-02`, `MOCK-03`) because `D01` was moved to
`PARTIAL`, as the next section explains. The ADR exemption is gone, so an ADR
with no cited test is no longer reported as fully implemented.

The exemption is removed, so an untested entry is reported as
`IMPLEMENTED_BUT_UNTESTED` regardless of kind. `D01` moves from `COMPLETE` to
`PARTIAL`, and its evidence now lists real source paths instead of the free-text
string `"docs/architecture + implemented subset"`. `MOCK-03` cites the egress
tests that actually assert it. A regression test asserts that an ADR with no
cited tests cannot be reported fully implemented.

## Unreachable capability: the sandbox runtime

`factory.py` constructs `sandbox_broker` and `sandbox_runtime`, and
`tests/test_operations.py` proves the process boundary works by composing a
dedicated `ExecutionEngine` with that runtime. The runtime is now registered in
the runtime table under the explicit key `sandbox_class`, but **no product path
selects that key**, so today's behaviour is unchanged and no engagement uses the
sandbox. `tests/test_sandbox_wiring.py` proves it is dispatchable and that it is
not the default. It remains opt-in until a claim class is deliberately mapped to
it.

## Live transport: built, disabled, and gated three ways

`src/research_core/live_transport.py` implements the transport layer for a real
target. It cannot send anything today, and that is enforced in code rather than
by convention:

1. `LIVE_TRANSPORT_ENABLED = False`, a module constant. No environment variable,
   config value, or constructor argument can set it.
2. Construction requires `activate=ACTIVATION_TOKEN`. There is no default.
3. Sending additionally requires an injected `resolver` and `sender`. Both are
   `None` by default, so `fetch` refuses.

`tests/test_live_transport.py` (55 tests) asserts the load-bearing property
directly: with the flag off, the token wrong, or the resolver missing, the
injected sender is called **zero times**. The transport is also read-only
(GET/HEAD only), never follows redirects (a 3xx is returned as a result so the
caller must make a new authorized request), enforces a timeout and response-size
cap, and refuses userinfo, fragments, and reserved mock destinations.

`LivePermitIssuer` supplies the missing authorization seam. `PermitAuthority`
now declares both `issue` and `consume`; the shipped `LocalEgressBroker`
implements `consume` only, so it can never vouch for a live request. The issuer
refuses first on the disabled flag, then on operation id, method, destination
shape, injected scope validation, engagement state, and policy approval.
**Issuance alone authorizes nothing:** a freshly issued permit is still refused
with `OPERATION_NOT_RECORDED` and zero sender calls until a durable `PREPARED`
operation record exists.

**What this does not yet provide:** a *wired* DNS resolver. The resolver is
implemented and tested — `StrictResolver` performs `socket.getaddrinfo` and
applies an address policy (`src/research_core/live_resolver.py:175`,
`tests/test_live_resolver.py`, 41 tests), and `resolve_and_validate` returns a
validated pin set (`src/research_core/live_transport.py:586`). What is missing is
that no product path supplies one: `LiveTransport` defaults `resolver=None` and
refuses. Also missing: a sender that connects to those pins, TLS verification
policy, OS-level process or network isolation, the *live* state-changing approval
model (the mock-scope model is implemented), and `RECOVERY_REQUIRED`
reconciliation. Enabling the flag is a deliberate, reviewable source change —
not a configuration toggle.

## Live runtime adapter: built, still inert

`src/research_core/live_runtime.py` adapts the transport to `RuntimeExchange`. It
is a pure adapter: no resolution, connection, authorization, or scope logic of
its own. `execute` calls `require_dispatch_grant()`, reads
`current_operation_id()` (refusing when absent rather than inventing one), asks
the permit authority to `issue(operation_id, intent)`, and delegates to
`transport.fetch(intent, permit=permit)`.

Two properties are asserted rather than assumed. First, the adapter never
consumes the permit — consumption happens once, inside `fetch`, at the effect
boundary; a test proves the adapter's authority records zero `consume` calls and
that exactly one consumption occurs in total. Second, the adapter asserts the
permit and the result both carry the scoped `operation_id`, because a reused
intent object could otherwise pass the transport's fingerprint check while
belonging to a different operation.

The adapter refuses before sending when `LIVE_TRANSPORT_ENABLED` is false, and
`tests/test_live_runtime.py` (19 tests) additionally proves the real transport
cannot even be constructed in that state.

**What remains before a real target could be attempted:**

1. Flip `LIVE_TRANSPORT_ENABLED` — a review-gated one-line source edit.
2. Wire a resolver into the transport. A resolver implementation exists and is
   tested (`live_resolver.StrictResolver`), and `resolve_and_validate` produces
   pinned addresses; nothing supplies it on the product path yet.
3. Implement a sender that connects to pinned addresses, preserves TLS SNI and
   `Host`, verifies certificates, and honours the timeout. All network risk lives
   here and it does not exist.
4. Supply a real scope validator to the permit issuer from the policy layer.
5. Wire the adapter into the factory; it is unreachable from any product path.
6. Define TLS verification policy and OS/network isolation.
7. Persist `RECOVERY_REQUIRED` on uncertain effect; the transport poisons itself
   but writes no durable reconciliation record.
8. Bind `permit_id` durably to the operation record.
9. Decide durable-evidence redaction; the engine writes exchanges into evidence
   with no redaction hook, so a live response must not be persisted as-is.
10. Complete the separate safety review required by `AGENTS.md`.

## Capability vocabulary: two playbooks unblocked, six still blocked

Eight playbooks required capabilities the runtime vocabulary did not declare.
Two of those were a naming mismatch rather than a missing capability, and the
auth fixture genuinely implements them: MFA challenge/session enforcement
(`SyntheticAuthDomain.login` returns `MFA_REQUIRED`, rejects `INVALID_MFA`, and
sets `auth_level="MFA"`), and single-use reset tokens
(`request_password_reset` / `validate_reset_token` / `reset_password`, plus
`SyntheticMailbox.issue_verification`). `controlled_mfa` and
`controlled_mailbox` are now declared capabilities, so `PB-WSTG-ATHN-10-MFA` and
`PB-WSTG-ATHN-08-RESET` produce `READY_FOR_TESTING` candidates with precise
scopes. Verified by differential: withholding the declaration returns the same
candidate to `capability_gap`.

Six playbooks correctly stay blocked, because the capability genuinely does not
exist: `oauth_client_fixture` (no authorization server, client registry, PKCE,
or code redemption anywhere in `src/`; only a fixed `oauth_flaw` marker),
`browser_context` (the mock browser returns fixed DOM text), `oob_listener` (no
callback receiver), and `cache_probe` (no shared-cache model).

## Scope ambiguity: detected and enforced at the human boundary

`domain.scope_ambiguities()` and `domain.require_unambiguous_origin()` report a
specific, actionable reason for ambiguous origin input. The original thirteen
classes were: empty or padded input, missing or non-http(s) scheme, explicit
default port, a trailing dot, a wildcard over an IP literal, a wildcard that is
not the leftmost label, uppercase host, underscore in the host, userinfo, query
string, fragment, non-punycode IDN, and a path in an origin.

The coverage is now **wider than thirteen**: the module has 25 `reasons.append`
sites plus 3 `_split_authority` issue strings, and a 38-input probe produced 30
distinct reason strings. Additional categories include empty port, non-numeric
port, leading-zero port, out-of-range port, empty hostname label, percent sign,
malformed IPv6 forms, uppercase scheme, missing `//`, and multiple colons. Quote
a probe result rather than the "thirteen" figure, which is a floor, not the
current count.

Enforcement is wired into the two human entry points, not into
`ScopeRule.from_origin`:

- `EngagementConsoleService.parse_scope` validates each line before constructing
  a rule and reports the line number with every reason.
- `cli._run_engagement_command` (`engagement create`) prints the reason to stderr
  and a JSON error to stdout, returning exit 2 rather than a traceback.

`ScopeRule.from_origin` is deliberately unchanged, because existing fixtures use
edge spellings that are valid for internal construction. Verified that no
existing test created an ambiguous scope through the console, so the change is
backward compatible. A real CLI invocation confirms it:
`engagement create --scope-origin https://Example.COM` exits 2 with the uppercase
reason.

## Learning loop: feedback projection added

`TechniqueFeedbackService` projects per-technique outcomes from persisted state:
suggested, planned, executed, supported, not supported, inconclusive, blocked,
needs-context. A technique with no executions is reported `unproven` and can
never receive a positive usefulness score. The projection is read-only, makes no
model calls, and grants no authority. It was proven write-free by hashing every
relevant table before and after a projection run.

Attribution is durable. Technique-derived hypotheses now persist `technique_id`
and `playbook_id` columns on `hypotheses` (additive migration with
`NOT NULL DEFAULT ''`, so pre-existing rows keep working). The feedback service
reads those columns first and falls back to parsing the version-1 rationale only
for rows created before the columns existed. Verified: rewriting a hypothesis
rationale no longer loses its technique attribution, which it previously would
have.

Neither column is mutable through `update_hypothesis` or `conclude_hypothesis`,
so provenance cannot be edited after creation by accident.

## Provenance batches are now atomic

`PlaybookProvenanceService.record_batch()` inserts and integrity-checks every
record in a single write transaction, so a failure on any record rolls all of
them back. The orchestrator now uses it, which removes the previous limitation
that multi-record requests were refused outright. Rollback is proven by a test
that reaches past the first INSERT and then fails, asserting zero rows remain.

## Orchestration and playbook steps

A bounded orchestration stop now uses `BOUNDED_COMPLETION`; completing a bounded
pass is not a claim of scheduler exhaustion.

Implicit ordinal attribution of operations to playbook steps is disabled. Steps
remain inconclusive absent an explicit semantic mapping.

## Verification boundary

Attempt rationale is no longer discarded. `Store.complete_test_attempt` accepts a
`rationale` and records it on the `TEST_ATTEMPT_COMPLETED` audit event, so the
explanation for an `INCONCLUSIVE`, `INVALID_TEST`, or `BLOCKED_BY_POLICY`
outcome is readable. It is an event field rather than a column, so no migration
was required.

Resume is idempotent. `create_adaptive_action` previously inserted with
`INSERT OR IGNORE` and then looked the row up filtered to `status = 'PROPOSED'`.
A re-run after an action had been `APPLIED` therefore inserted nothing, found
nothing, and returned `None` from a non-optional signature, which failed the
`control_adaptive` task and left `control_finalize` queued. Creation is now
idempotent across every status, so a resumed engagement completes and reaches
`AWAITING_RESEARCHER`.

The verification attempt snapshot protects the read-to-write interval, and the
downstream **consumption** race is now narrowed as well. `record_conclusion`
re-reads the hypothesis claim fingerprint, the hypothesis version, and the full
attempt set inside the same immediate write transaction as the coverage write,
and refuses with `verification_became_stale` when any of them moved
(`tests/test_verification_consumption_race.py`,
`test_refuses_change_committed_before_final_recheck`). The residual window is
narrow but not zero: a change committed *after* that final re-read and before the
commit is still consumed, and the test's own docstring states that this is not
claimed as closed. So the accurate statement is "narrowed, with a documented
residual window", not "unprotected".

For a single provenance record, insertion and its integrity check now share one
write transaction, so a raised integrity failure rolls the insert back instead
of leaving a row.

**Correction (this pass).** An earlier version of this note said a request that
would create more than one provenance record was "still refused until the
service supports an atomic multi-record batch". That is no longer true:
`PlaybookProvenanceService.record_batch`
(`src/research_core/provenance.py:195`) inserts and verifies every record in one
write transaction, ownership and binding preconditions are checked for every
request before any `INSERT`, and failures are reported by request index
(`tests/test_provenance_batch.py`). The orchestrator's
`_record_playbook_provenance` calls that batch API. The single-record note above
is therefore describing the pre-batch behaviour and should be read as history,
not as a current limitation.

## Authorization slice

The secure-versus-vulnerable REST authorization test now authenticates with
real synthetic session tokens and supplies an `account_context` fallback label
that differs from the account associated with the token, so the resolved
session identity — not the fallback label — decides the outcome. It proves
runtime-level denial and exposure behavior under the mock. It does not prove the
full end-to-end policy and dispatch chain, and it is not live-target evidence.

## Execution boundary

The execution runtime remains mock-only.

## Coverage reporting (measured)

Before this change, a full mock run reported 152 coverage gaps, of which 111
were `HYPOTHESIS_WITHOUT_TEST_PLAN`. Twenty-four of those were `NEEDS_CONTEXT`
hypotheses, which by design can never receive a Test Plan, so a correct
behaviour was being reported as a defect. Those now carry their own
`HYPOTHESIS_NEEDS_CONTEXT` type, and in the measurement taken at the time of
this change the plan-gap count fell from 111 to 87.

That 87 is a **historical measurement, not a current expectation.** A later run
of the same full demo reports 157 gaps split across three types (74
`HYPOTHESIS_NEEDS_CONTEXT`, 42 `HYPOTHESIS_WITHOUT_TEST_PLAN`, 41
`TEST_PLAN_WITHOUT_ATTEMPT`). The counts move as fixtures and generation change;
quote the command output being cited rather than this paragraph.

Attempts that ended `INVALID_TEST`, `BLOCKED_BY_POLICY`, or `EXECUTION_ERROR`
were previously absent from the report entirely, which made a plan that failed
before execution look like ordinary history. They are now reported as
`ATTEMPT_NOT_EXECUTED`. `INCONCLUSIVE` remains its own type.

## Plan precision (measured)

`HypothesisEngine.create_test_plan` now refuses a claim scope that
`validate_claim_scope` reports as imprecise. Before this guard, a full mock run
produced 93 test plans of which 42 were imprecise compound scopes; none of the
42 ever received an attempt, because execution refuses imprecise scopes. They
counted as plans while being unable to conclude anything. With the guard the
same run produces 51 plans, 0 imprecise, and every remaining attempt is a
genuine `SUPPORTED` result.

The underlying generator (`_claim_scope_for_feature`) still emits a compound
scope that aggregates every endpoint of a feature. That behaviour is asserted as
intentional by an existing decomposition test, so it is unchanged; such scopes
are now simply not plannable until decomposed.

## Class fixture negative control (fixed)

Every synthetic class fixture was constructed with `secure=False`
(`factory.py`) and the orchestrator sent only `X-Mock-Class` and
`X-Mock-Payload`, never `X-Mock-Control`. The fixture runtime therefore always
returned the vulnerable observation, so a sweep reported 32 of 32 `CONFIRMED`
and 0 `DISPROVEN`.

Four changes close this:

1. `synthetic_class_claim_scope` now declares a `control` condition for **both**
   `CONFIRMED` and `DISPROVEN`. A control that does not block invalidates either
   conclusion, because the harness then cannot distinguish a vulnerable target
   from a broken control.
2. `map_attempt_evidence` recognises the `secure-control` variation and exposes
   it as a third `control` role instead of scoring it invalid.
3. `_conditions_match` evaluates the `control` condition when the scope declares
   one. Scopes without it (REST, GraphQL, auth, workflow, file) are unchanged.
4. `_execute_claim_probe` runs the third pass for `CLASS_FIXTURE` only and
   records `INCONCLUSIVE` if that pass produces no Evidence.

Measured: a sweep now writes three Evidence records per class
(`baseline`, `alternate-account`, `secure-control`). Classification refuses
`CONFIRMED` when the control fails to block, refuses both conclusions when no
control record exists, and `DISPROVEN` is reachable. A fixture still reports
`CONFIRMED` under the default vulnerable harness, which is correct: the fixture
models a deliberately failing control, and the result now depends on the control
actually blocking rather than on it never being checked.

## Declared capability that automatic generation cannot reach

`class_readiness` reports `claim_generation: PARTIAL` for **eight** classes:
AZ-04, AZ-05, AZ-06, BL-03, BL-05, BL-06, MIS-01, and MIS-03 (measured from
`ClassReadinessRegistry().all_statuses()`, which is the authority here — an
earlier version of this note listed six and omitted MIS-01/MIS-03).

Five of them have no scope builder at all, so generic inference collapses them
to AZ-01/BL-01: AZ-04, AZ-06, BL-03, BL-05, BL-06. **AZ-05 does have a builder**
(`technique_hypotheses.py:106`), but it produces a `STATE_CHANGING` claim that
the orchestrator refuses automatically. An earlier version of this note called
AZ-05 one of the five without a builder, which was wrong.

A precise scope can be authored by hand for any of them, but the mock runtimes do
not model tenant isolation, property authorization, races, replay, or multi-step
state, so even hand-authored execution would exercise AZ-01/BL-01 semantics under
a different label.

`MIS-01` remains `OBSERVATION_ONLY` with `runtime_supported=True`, which is
accurate: `SensitiveDataAnalyzer` records `sensitive_data_observations` and is
wired into the orchestrator. Its `claim_generation` is `PARTIAL`, because no
generator turns those observations into a testable scope. An earlier note here
claimed no producer existed; that was wrong and has been corrected. For the same
reason `MIS-01` is **not** one of the classes that "raise": it is a member of
`_SUPPORTED` and resolves as `OBSERVATION_ONLY`.

`ClassReadinessRegistry._taxonomy_ids()` previously fell back to
`set(_SUPPORTED)`, conflating "supported" with "registered". **Four** valid
taxonomy classes (INJ-03, INJ-10, BRW-03, BRW-05) raised
`UnknownVulnerabilityClass` when no store was attached. The fallback now uses the
static taxonomy, so all 53 classes resolve.

`MIS-01` is explicitly **not** in that list: it is a member of `_SUPPORTED`, so it
resolved to `OBSERVATION_ONLY` and did not raise. An earlier version of this
paragraph said five classes and included `MIS-01`, which contradicted the
paragraph above it.
