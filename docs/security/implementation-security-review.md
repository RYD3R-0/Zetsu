# Current implementation security review

## Review scope and conclusion

This is a code-level review of the current foundation only. Application code
was not changed. The review covered `src/research_core/`, `tests/`, SQLite
schema/persistence, and the CLI.

The original findings and line references describe the implementation at commit
`bc3949c` (`Initialize reviewed mock-only foundation`). The
“Hardening follow-up” below records later local changes; consult current source
and current tests for their updated line numbers and behavior.

Validation performed:

- `./scripts/test.sh`: 18 tests passed.
- Source search found no live HTTP, browser, socket, scanner, or external
  network client implementation.
- Reproductions used temporary local SQLite databases, synthetic `.test` and
  `.invalid` names, and the mock runtime only. No target or external network
  was contacted.

**Decision: not ready for any live HTTP/Browser runtime or Agent integration.**
The CLI's current demo does go through `ExecutionEngine` → Gateway → Policy
Engine → `MockRuntime`, and that runtime performs no network activity. However,
the gateway is not a structural boundary, policy decisions are not atomic with
dispatch, several ambiguous URLs receive `ALLOW`, and execution evidence can
fail to persist after a runtime has already run.

Those statements describe the reviewed snapshot at commit `bc3949c`. The
follow-up at the end of this file records subsequent local mitigations; it
does not withdraw the remaining live-runtime blockers.

No finding is classified CRITICAL because there is no live external runtime.
Several findings are **HIGH pre-live blockers**: their demonstrated current
effect is limited to the mock process, but they would undermine authorization
or evidence guarantees if a network-capable runtime were added as-is.

## Prioritized findings

| ID | Severity | Finding | Current impact |
|---|---|---|---|
| SR-01 | HIGH | Runtime/Gateway boundary is convention, not structural enforcement | Current runtime is mock-only; a caller can invoke it directly or inject another runtime |
| SR-02 | HIGH | Policy decision and dispatch are vulnerable to state-change races | Reproduced with the kill switch activated after `ALLOW`; the runtime still ran |
| SR-03 | HIGH | Non-canonical URLs can be classified `IN_SCOPE` and `ALLOW` | Reproduced for multiple trailing dots, empty port, malformed percent escapes, and double encoding |
| SR-13 | HIGH | “Read-only” classification is caller-asserted and method-only | A GET labelled `READ_ONLY` receives `ALLOW` without proving the target operation is non-mutating |
| SR-04 | HIGH | Runtime can run before evidence/operation persistence succeeds | Reproduced: runtime called, evidence save raised, and no execution row existed |
| SR-05 | MEDIUM | Evidence storage accepts path-traversing engagement IDs | Direct `EvidenceStore.save` wrote an artifact outside its root before the DB rejected it |
| SR-06 | MEDIUM | More than one Engagement can be active | Both independently scoped Engagements can be activated and receive `ALLOW` |
| SR-07 | MEDIUM | Execution records can link Evidence from another Engagement | SQLite accepts a mismatched engagement/evidence association |
| SR-08 | MEDIUM | Query-string secrets were copied into audit/state records | Reproduced in the initial review; ordinary metadata is now minimized |
| SR-09 | MEDIUM | Existing local database/directory permissions are not hardened | A pre-existing database with mode `0644` remains `0644`; existing directories are not corrected |
| SR-10 | MEDIUM | SQLite “immutability” is logical, not tamper-evident | A DB writer can drop triggers and rewrite evidence hashes or lifecycle state |
| SR-14 | MEDIUM | Policy decision is not bound to a versioned scope snapshot | Direct scope-rule change alters current evaluation without changing policy version |
| SR-11 | LOW | Approval is a safe hold state, not an implemented approval workflow | No operation-bound approval record, expiry, approver identity, or consume path exists |
| SR-12 | LOW | Pause/kill switch do not cancel already-running work | No live or asynchronous runtime exists; current controls only gate the next policy check |

### SR-01 — HIGH: Runtime/Gateway boundary is not structural

**References**

- `src/research_core/execution.py:26-41`: `ExecutionRuntime` is a public
  protocol; `MockRuntime.execute()` can be called directly.
- `src/research_core/execution.py:44-55`: `ExecutionEngine` accepts any object
  satisfying that protocol.
- `src/research_core/execution.py:57-85`: the engine calls the Gateway and
  then calls the injected runtime.
- `src/research_core/cli.py:223-245`: the only production CLI wiring uses
  `RequestPolicyGateway` and `MockRuntime`.

The CLI demo path is gated. But Python modules can call `MockRuntime.execute`
directly without a policy decision; the method returns a synthetic `200` for
an arbitrary intent. More importantly, `ExecutionEngine` accepts a caller-
provided runtime whose implementation could perform effects that are not
described by the single `OperationIntent`. There is no capability token,
private runtime factory, process boundary, or operating-system egress control.

There is **no current live-network bypass**, because no network runtime exists.
The current boundary is an application convention and is not sufficient for
future Agents, plugins, or network-capable adapters.

**Reproduction (mock only):**

```python
from research_core.domain import OperationClass, OperationIntent
from research_core.execution import MockRuntime

intent = OperationIntent(
    "not-a-real-engagement",
    "GET",
    "https://outside.invalid/",
    OperationClass.READ_ONLY,
    "direct-call review",
)
assert MockRuntime().execute(intent).response["status"] == 200
```

This proves only that the mock can be called without the Gateway; it does not
send a request.

**Required before real runtimes:** external-effect adapters must be isolated
from Agents and arbitrary in-process callers. Require a gateway-issued,
short-lived capability bound to the exact operation and policy version, and
enforce egress outside the Agent/runtime process (for example, a deny-by-
default network namespace whose only permitted route is a policy-aware
gateway). Every actual connection/request—including redirects, DNS results,
browser subresources, WebSockets, and tool-created traffic—must be checked at
the point of effect.

### SR-02 — HIGH: Policy check is not atomic with dispatch

**References**

- `src/research_core/policy.py:22-88`: state, rules, and kill-switch state are
  read in separate Store calls.
- `src/research_core/policy.py:147-162`: the Gateway returns a decision after
  writing an audit event.
- `src/research_core/execution.py:57-85`: `ExecutionEngine` invokes the runtime
  after that decision without a second check or reservation.
- `src/research_core/store.py:120-248`: lifecycle and kill-switch state can
  change independently.

A pause, completion, policy change, or kill-switch activation after
`authorize()` returns but before runtime dispatch does not revoke the already
returned `ALLOW`. There is also no shared snapshot: engagement, scope, and
global-control reads use separate SQLite connections.

**Reproduction result:** a review-only Gateway subclass called the normal
`authorize()`, enabled the kill switch, and returned the earlier decision.
`ExecutionEngine` still called the runtime once and returned `COMPLETED` while
the kill switch was active. This was performed with `MockRuntime` only.

**Required before real runtimes:** bind authorization to an operation
reservation/dispatch record, policy generation, and kill-switch generation;
revalidate immediately before effect. Use atomic approval consumption and
centralized serialization/leases for state changes. A network gateway must
also check each outbound request, since an application preflight cannot revoke
bytes already sent. Define how in-flight operations are stopped and recorded.

### SR-03 — HIGH: URL canonicalization accepts ambiguous destinations

**References**

- `src/research_core/domain.py:146-174`: URL parsing, hostname normalization,
  and default-port handling.
- `src/research_core/domain.py:177-188`: path checks and one-pass unquoting.
- `src/research_core/domain.py:89-102`: exact-origin and path-prefix match.
- `src/research_core/policy.py:42-68`: parsed destinations are passed to scope
  matching.

Confirmed with the current parser and Policy Engine:

| Input | Current behavior |
|---|---|
| `https://app.example.test../api/health` | `rstrip(".")` maps it to `app.example.test`; policy returns `ALLOW` |
| `https://app.example.test:/api/health` | Empty explicit port is treated as absent/default `443`; policy returns `ALLOW` |
| `https://app.example.test/api/%252e%252e/admin` | One decode leaves `%2e%2e`; path remains under `/api`; policy returns `ALLOW` |
| `https://app.example.test/api/%zz` | `urllib.parse.unquote()` tolerates malformed escapes; policy returns `ALLOW` |
| `https://app.example.test#` | Empty fragment delimiter is accepted because `parts.fragment` is empty |
| `https://127.0.0.1/` or `https://[::1]/` | IP literals are parsed as ordinary exact host strings; there is no separate IP/CIDR scope model |

Userinfo, non-empty fragments, unsupported schemes, wildcard hosts,
out-of-range ports, dot segments after one decode, encoded slash, and encoded
backslash are rejected. Default ports are normalized; explicit scheme and
port remain part of the exact match. These checks are useful but incomplete.

The accepted edge cases are not proof that a live request would escape scope:
there is no transport in this repository. They do show that the parser and a
future HTTP/proxy/browser stack could disagree about destination or path
canonicalization. Do not interpret current `ALLOW` as safe for real traffic.

**Required before real runtimes:** adopt one documented canonicalization
contract shared with the actual transport; reject empty explicit ports,
malformed percent escapes, multiple trailing dots, and ambiguous/double-
encoded path forms unless deliberately specified. Add differential tests
against the selected HTTP/proxy/browser URL parsers. Keep wildcard, DNS, IP,
and redirect semantics open; this review does not implement them.

### SR-13 — HIGH: “Read-only” classification is caller-asserted and method-only

**References**

- `src/research_core/domain.py:113-119`: `OperationIntent` accepts a caller-
  provided `operation_class` and contains no request headers/body or verified
  operation semantics.
- `src/research_core/policy.py:88-113`: `GET`/`HEAD` plus
  `OperationClass.READ_ONLY` is sufficient for `ALLOW`.

The Policy Engine does not establish that a target URL is semantically
read-only. A GET route may mutate state, and a request producer can set
`operation_class=READ_ONLY`; there is no evidence-backed classification or
independent validation. A future adapter may also introduce headers or method
overrides that the current intent cannot represent.

**Reproduction (policy evaluation only; mock/no network):**

```python
intent = OperationIntent(
    active_engagement_id,
    "GET",
    "https://app.example.test/api/action?mode=write",
    OperationClass.READ_ONLY,
    "synthetic review case",
)
assert policy.evaluate(intent).outcome is PolicyOutcome.ALLOW
```

This does not prove that the route mutates; it demonstrates that the Policy
Engine trusts the caller's label and method rather than verifying operation
semantics.

**Required before real runtimes:** treat operation class as untrusted input.
Require an evidence-backed classification and complete structured request
context. Unknown or possibly state-changing semantics must be denied or held.
Do not equate HTTP method with side-effect safety.

### SR-04 — HIGH: Runtime may execute without a durable operation/evidence record

**References**

- `src/research_core/execution.py:83-109`: runtime executes before evidence is
  saved.
- `src/research_core/execution.py:111-128`: evidence save and execution-row
  persistence occur afterward and are not protected by a fallback record.
- `src/research_core/store.py:477-513`: evidence file write and metadata
  registration are separate steps/transactions.

If evidence storage or database registration fails after runtime execution,
`execute()` raises. No `execution_operations` row is written. The policy event
does not contain an operation ID and cannot fully reconstruct the attempt.

**Reproduction result:** a runtime counter incremented once, a test Evidence
Store raised `OSError`, and SQLite contained zero execution rows but one
unlinked `POLICY_DECISION` event.

**Required before real runtimes:** persist a durable operation intent and
`STARTED` record before dispatch; make operation/evidence linkage explicit;
record completion, failure, cancellation, timeout, and partial-result states.
If durable preconditions cannot be established, do not invoke the runtime.
Design crash recovery and orphan-artifact reconciliation. Evidence capture
failure after an external effect must not erase the fact that the operation
was attempted.

### SR-05 — MEDIUM: Evidence write path is not confined to its root

**References**

- `src/research_core/store.py:477-490`: `engagement_id` is appended directly
  to the Evidence root before validation.
- `src/research_core/store.py:500-513`: the artifact is written before the
  database foreign key is checked.
- `src/research_core/store.py:521-530`: read-side path checks exist, but do
  not undo a write outside the root.

**Reproduction result:** calling
`EvidenceStore.save(engagement_id="../escaped", ...)` created a UUID-named
artifact under a sibling `escaped/` directory, then raised `sqlite3.IntegrityError`
because that engagement does not exist. The artifact remained outside the
Evidence root.

The normal `ExecutionEngine` path passes a generated Engagement ID, so this
was reproduced through the public EvidenceStore API, not through the CLI's
normal request path. It must be fixed before exposing storage calls to
Agents/plugins.

**Recommended fix:** validate that the Engagement exists; accept only canonical
opaque IDs; resolve and verify every destination remains beneath the resolved
root; reject symlinked path components; and avoid leaving artifacts on
registration failure (or journal and reconcile them safely).

### SR-06 — MEDIUM: Multiple active Engagements are permitted

**References**

- `src/research_core/store.py:81-118`: activation checks only that the chosen
  Engagement is draft and has a scope rule.
- `src/research_core/policy.py:70-88`: eligibility checks only the requested
  Engagement's state and global kill switch; it does not enforce a single
  active Engagement.

The approved strict-target-focus decision (v0.7 TF01 / v0.8 STF01) requires one
active Engagement at a time. Two distinct, scoped Engagements can both be
activated; policy evaluation then returns `ALLOW` for each. This is a current
state-model/architecture gap, though execution remains mock-only.

**Recommended fix:** enforce the invariant transactionally in persistence and
policy evaluation; test concurrent activation attempts as well as sequential
ones. Do not solve this by silently pausing or switching another Engagement.

### SR-07 — MEDIUM: Evidence links are not constrained to the operation’s Engagement

**References**

- `src/research_core/store.py:368-403`: Evidence registration stores an
  Engagement ID.
- `src/research_core/store.py:319-366`: execution records independently store
  an Engagement ID and Evidence ID.
- `src/research_core/store.py:575-598`: schema has separate foreign keys but
  no composite `(evidence_id, engagement_id)` constraint.

`Store.record_execution()` accepts Evidence belonging to Engagement A while
recording an operation for Engagement B. The standard `ExecutionEngine` passes
the same ID to both paths, but the persistence API does not enforce that
invariant. This can corrupt provenance and create cross-Engagement retrieval
risks as data access features are added.

**Recommended fix:** verify ownership in the Store transaction and add a
composite database constraint/relationship so the invariant does not depend on
call-site discipline.

### SR-08 — MEDIUM: Sensitive query values are persisted in ordinary records

**References**

- `src/research_core/policy.py:147-160`: complete `intent.url` is written into
  a general audit event.
- `src/research_core/store.py:319-366`: full `target_url` is persisted in the
  execution table.
- `src/research_core/execution.py:35-39, 85-93`: the mock exchange also
  records the complete URL in Raw Evidence.

A query parameter such as `?token=...` is stored verbatim. A temporary local
test with `?token=REVIEW_SECRET` found the value in `audit_events.details_json`.
No redaction or protected view is present. This conflicts with the approved
least-privilege/redacted-view direction if real secrets are ever submitted in
URLs.

**Recommended fix:** separate a canonical destination from sensitive query
material; redact ordinary audit/UI/Agent views by default; preserve original
Raw Evidence only in protected storage with access auditing. Do not silently
drop material evidence. Ensure error messages and headers receive the same
treatment.

### SR-09 — MEDIUM: Existing data paths may retain permissive permissions

**References**

- `src/research_core/store.py:28-36`: parent directories are created with
  `mode=0700`, but existing paths are not checked; only a newly created DB is
  chmodded to `0600`.
- `src/research_core/store.py:472-475`: Evidence root permissions are not
  tightened when the directory already exists.

With `umask 022`, a pre-created SQLite database remained mode `0644` when
opened by `Store` (`is_new` was false). A pre-existing data directory stayed
`0755`; a pre-existing Evidence directory also stays at its prior mode.
Newly created artifact files use `0600`, and newly created subdirectories
request `0700`, but the application does not validate those conditions for
existing storage.

**Recommended fix:** fail closed or explicitly require researcher remediation
when the data directory, database, Evidence root, or relevant sidecar files
are more permissive than policy allows. Evaluate SQLite WAL/SHM permissions
under supported OS/umask combinations. Avoid silently changing ownership or
permissions on arbitrary existing paths.

### SR-10 — MEDIUM: SQLite triggers provide logical, not adversarial immutability

**References**

- `src/research_core/store.py:600-612`: UPDATE/DELETE triggers protect
  `audit_events`, `evidence`, and `execution_operations`.
- `src/research_core/store.py:547-598`: Engagement, scope, and global-control
  rows remain directly mutable; no DB-level lifecycle/scope audit enforcement
  exists.
- `src/research_core/store.py:515-530`: read integrity compares file bytes to
  a hash stored in the same SQLite database.

The existing tests show that ordinary UPDATE/DELETE statements are rejected.
They do not prove tamper resistance. A process with write access to the
database can drop `evidence_no_update`, change the hash, and commit. It can
also update an Engagement directly to `ACTIVE`/`policy_approved=1` without the
Store transition API or its audit event. If the same writer changes the
artifact and DB hash, the hash check has no independent trust anchor.

The same class of direct SQL edit can change a `scope_rules.host`; policy then
uses the changed value while `engagement.policy_version` remains unchanged.
`scope_rules` rows have no policy-version field or immutability trigger. A
temporary test changed an active rule from `old.example.test` to
`new.example.test`; the old host then returned `DENY`, the new host returned
`ALLOW`, and the policy version stayed `2`.

**Recommended fix:** define the local attacker/threat model. For integrity
against a database-file writer, use an independently protected keyed/signature
or append-only external integrity anchor and strict process/file permissions;
database triggers alone cannot supply this property. If only accidental
application misuse is in scope, label the property “application-level
append-only” rather than tamper-proof.

### SR-11 — LOW: Approval is a hold status, not a workflow

**References**

- `src/research_core/policy.py:98-105`: a state-changing `POST` yields
  `REQUIRE_APPROVAL`.
- `src/research_core/execution.py:60-80`: it becomes
  `AWAITING_APPROVAL`, is recorded, and is not sent to the runtime.
- `src/research_core/store.py:534-598`: there is no approval-request table.
- `src/research_core/cli.py:25-97`: there is no approval command.

This is currently fail-closed: no code path approves or executes the held
operation. The limitation is that no operation-bound, expiring, single-use
approval can currently be represented or audited.

The engagement activation phrase is also a local confirmation convention, not
an authenticated researcher identity or proof that program scope/ROE was
reviewed: `Store.activate_engagement()` checks string equality and presence of
at least one scope rule.

**Design required before any approval-enabled operation:** create an immutable
approval request with a unique ID and a fingerprint covering Engagement,
policy version, method, canonical destination, operation class, all material
parameters/body digest, account/session reference, and originating Test Plan.
Record requester, approver identity, decision, rationale, creation/expiry, and
consumption. Consume atomically once at dispatch; re-evaluate current policy
and scope; reject expired, reused, modified, or cross-Engagement approvals.
Approval must never override `DENY`. Exact TTL, identity, and UX remain open
design decisions.

### SR-12 — LOW: Stop controls do not cancel in-flight work

**References**

- `src/research_core/store.py:120-248`: pause, await-researcher, completion,
  and kill-switch state changes.
- `src/research_core/execution.py:57-128`: synchronous dispatch has no
  `RUNNING` state, cancellation token, or post-dispatch stop monitoring.
- `tests/test_foundation.py:107-156`: tests change state before a new operation.

The next operation is blocked after pause/completion/kill-switch activation.
There is no asynchronous or live work to cancel today. A future long-running
HTTP/Browser/tool operation would not be interrupted by these methods without
runtime cancellation contracts and a monitored operation registry.

### SR-14 — MEDIUM: Policy decision is not bound to a versioned scope snapshot

**References**

- `src/research_core/policy.py:22-88`: the evaluator reads Engagement, rules,
  and kill-switch state separately.
- `src/research_core/domain.py:122-129`: a decision records a policy version
  but not a scope-rule snapshot or hash.
- `src/research_core/store.py:547-565`: scope rules have no policy-version
  column; `policy_version` increments on activation only.

The evaluator queries current rows rather than caching them, but the returned
version does not identify the exact rule set used. There is no supported
scope-update workflow that increments policy version, creates a reviewable
policy snapshot, invalidates pending decisions, and records the change. Direct
database changes alter evaluation without advancing the version or adding a
policy-change event (also demonstrated under SR-10).

**Recommended fix:** version immutable policy snapshots and scope rules.
Require re-review/activation for scope or ROE changes; bind each decision and
operation reservation to the snapshot ID/hash, and invalidate pending
approvals/authorizations when it changes.

## Request Gateway and current policy coverage

The only CLI path that constructs an engine is the synthetic demo. Its path is:

`cli._run_demo` → `ExecutionEngine.execute` → `RequestPolicyGateway.authorize`
→ `PolicyEngine.evaluate` → `MockRuntime.execute`.

The engine calls the Gateway for each `execute()` call, and a Gateway/audit
failure currently raises before runtime dispatch. The Policy Engine reads the
requested Engagement, its scope rules, lifecycle/approval state, global
kill-switch state, and method/operation class. It does **not** evaluate DNS/IP,
redirects, required program headers, rate/concurrency limits, approval
credentials, browser-generated requests, or current resolved destinations.
These are not implemented and must not be inferred from `ALLOW`.

The Gateway itself does not mediate arbitrary calls to runtime objects, does
not receive an `operation_id`, and does not issue a capability that the runtime
must consume. Policy events and execution rows are associated by Engagement,
not by a durable policy-decision ID. This weakens reconstruction and is a
required data-contract improvement before richer execution.

## Scope edge-case inventory

| Input class | Current handling | Review assessment |
|---|---|---|
| Non-absolute URL, unsupported scheme | Deny | Covered at a basic level |
| Userinfo | Deny | Covered by existing test |
| Non-empty fragment | Deny | Empty `#` delimiter is accepted |
| Invalid/out-of-range numeric port | `urlsplit().port` raises, then deny | Basic behavior; no transport differential test |
| Empty explicit port (`host:`) | Treated like absent/default port | Ambiguous; deny before real runtime |
| Default/leading-zero ports | Converted to integer/default | Exact-origin comparison after normalization |
| One trailing dot | Removed | Explicit normalization, but policy not documented |
| Multiple trailing dots | All removed with `rstrip(".")` | Confirmed scope-match ambiguity |
| Unicode hostname | Python built-in IDNA encoding | No IDNA profile/UTS #46 policy or differential tests |
| IPv4/IPv6 literal | Parsed as exact host string | No separate approved IP/CIDR scope semantics |
| Single-encoded dot segments | Decoded once and rejected if `.`/`..` segment | Basic defense |
| Encoded slash/backslash | Rejected once | Basic defense |
| Double-encoded delimiters/dot segments | Not recursively canonicalized/rejected | Confirmed accepted under `/api` |
| Malformed percent escapes | `unquote()` is permissive | Confirmed accepted |
| Query string | Not part of path matching; retained verbatim in logs/evidence | Secret leakage risk; query-scope semantics open |

## Reproduction cases

These are review-only local tests, not committed application tests. Run from
the project root with `PYTHONPATH=src python3`. The hosts use reserved
`.test`/`.invalid` names; all runtime calls below are mock-only.

### R1 — Scope parser accepts non-canonical destinations

```python
import tempfile
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.policy import PolicyEngine
from research_core.store import Store

with tempfile.TemporaryDirectory() as temp:
    store = Store(Path(temp) / "state.sqlite3")
    rule = ScopeRule.from_origin(
        "https://app.example.test",
        path_prefix="/api",
        source_reference="synthetic review fixture",
    )
    engagement = store.create_engagement("fixture", [rule])
    store.activate_engagement(
        engagement.engagement_id,
        f"ACTIVATE {engagement.engagement_id}",
    )
    policy = PolicyEngine(store)
    for url in (
        "https://app.example.test../api/health",
        "https://app.example.test:/api/health",
        "https://app.example.test/api/%252e%252e/admin",
        "https://app.example.test/api/%zz",
    ):
        intent = OperationIntent(
            engagement.engagement_id,
            "GET",
            url,
            OperationClass.READ_ONLY,
            "parser review",
        )
        decision = policy.evaluate(intent)
        print(url, decision.scope_status.value, decision.outcome.value)
```

Current result for each listed URL: `IN_SCOPE ALLOW`. This invokes no runtime.

### R2 — Kill switch changed between authorization and runtime call

```python
import tempfile
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.execution import ExecutionEngine, MockRuntime
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.store import EvidenceStore, Store

class CountingRuntime(MockRuntime):
    def __init__(self):
        self.calls = 0
    def execute(self, intent):
        self.calls += 1
        return super().execute(intent)

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    store = Store(root / "state.sqlite3")
    rule = ScopeRule.from_origin(
        "https://app.example.test", source_reference="synthetic fixture"
    )
    engagement = store.create_engagement("fixture", [rule])
    store.activate_engagement(
        engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
    )
    policy = PolicyEngine(store)

    class SwitchAfterAllowGateway(RequestPolicyGateway):
        def authorize(self, intent):
            decision = super().authorize(intent)
            store.set_global_kill_switch(True, reason="local race reproduction")
            return decision

    runtime = CountingRuntime()
    engine = ExecutionEngine(
        store,
        EvidenceStore(root / "evidence", store),
        SwitchAfterAllowGateway(store, policy),
        runtime,
    )
    result = engine.execute(OperationIntent(
        engagement.engagement_id,
        "GET",
        "https://app.example.test/",
        OperationClass.READ_ONLY,
        "synthetic race",
    ))
    assert store.is_global_kill_switch_active()
    assert result.status.value == "COMPLETED"
    assert runtime.calls == 1
```

This injects a local state change at the Gateway return boundary. The runtime
is only `MockRuntime`.

### R3 — Evidence persistence failure after runtime invocation

```python
import sqlite3
import tempfile
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.execution import ExecutionEngine, MockRuntime
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.store import Store

class CountingRuntime(MockRuntime):
    def __init__(self):
        self.calls = 0
    def execute(self, intent):
        self.calls += 1
        return super().execute(intent)

class FailingEvidenceStore:
    def save(self, **kwargs):
        raise OSError("synthetic evidence storage failure")

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    store = Store(root / "state.sqlite3")
    rule = ScopeRule.from_origin(
        "https://app.example.test", source_reference="synthetic fixture"
    )
    engagement = store.create_engagement("fixture", [rule])
    store.activate_engagement(
        engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
    )
    policy = PolicyEngine(store)
    intent = OperationIntent(
        engagement.engagement_id,
        "GET",
        "https://app.example.test/",
        OperationClass.READ_ONLY,
        "evidence failure review",
    )
    runtime = CountingRuntime()
    engine = ExecutionEngine(
        store,
        FailingEvidenceStore(),
        RequestPolicyGateway(store, policy),
        runtime,
    )
    try:
        engine.execute(intent)
    except OSError:
        pass

    with sqlite3.connect(root / "state.sqlite3") as db:
        operation_rows = db.execute(
            "SELECT COUNT(*) FROM execution_operations"
        ).fetchone()[0]
    assert runtime.calls == 1
    assert operation_rows == 0
```

The Gateway decision event exists, but the operation row does not.

### R4 — EvidenceStore path escape

```python
import tempfile
from pathlib import Path
from research_core.store import EvidenceStore, Store

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    store = Store(root / "state.sqlite3")
    evidence = EvidenceStore(root / "evidence", store)
    try:
        evidence.save(
            engagement_id="../escaped",
            evidence_type="LOCAL_REVIEW",
            raw_bytes=b"synthetic fixture",
            metadata={},
        )
    except Exception as exc:
        print(type(exc).__name__)
    print(list((root / "escaped").glob("*.bin")))
```

Current behavior: a UUID-named file exists under `root/escaped/`; subsequent
SQLite registration raises because the Engagement foreign key is invalid.

### R5 — Multiple active Engagements and cross-Engagement evidence association

```python
import sqlite3
import tempfile
from pathlib import Path

from research_core.domain import (
    ExecutionStatus, OperationClass, OperationIntent, PolicyOutcome, ScopeRule
)
from research_core.policy import PolicyEngine
from research_core.store import EvidenceStore, Store

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    store = Store(root / "state.sqlite3")
    engagement_a = store.create_engagement("A", [
        ScopeRule.from_origin("https://a.example.test", source_reference="fixture")
    ])
    engagement_b = store.create_engagement("B", [
        ScopeRule.from_origin("https://b.example.test", source_reference="fixture")
    ])
    for engagement in (engagement_a, engagement_b):
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )

    policy = PolicyEngine(store)
    decisions = [
        policy.evaluate(OperationIntent(
            engagement_a.engagement_id, "GET", "https://a.example.test/",
            OperationClass.READ_ONLY, "local fixture",
        )).outcome.value,
        policy.evaluate(OperationIntent(
            engagement_b.engagement_id, "GET", "https://b.example.test/",
            OperationClass.READ_ONLY, "local fixture",
        )).outcome.value,
    ]
    evidence = EvidenceStore(root / "evidence", store)
    evidence_id, _ = evidence.save(
        engagement_id=engagement_a.engagement_id,
        evidence_type="LOCAL_REVIEW",
        raw_bytes=b"fixture belonging to A",
        metadata={},
    )
    store.record_execution(
        operation_id="local-cross-link-review",
        intent={
            "engagement_id": engagement_b.engagement_id,
            "method": "GET",
            "url": "https://b.example.test/",
            "operation_class": "READ_ONLY",
        },
        status=ExecutionStatus.BLOCKED_BY_POLICY,
        policy_outcome=PolicyOutcome.DENY,
        reason="synthetic review record",
        evidence_id=evidence_id,
    )
    with sqlite3.connect(root / "state.sqlite3") as db:
        link = db.execute(
            "SELECT operations.engagement_id, evidence.engagement_id "
            "FROM execution_operations AS operations "
            "JOIN evidence USING(evidence_id) "
            "WHERE operation_id='local-cross-link-review'"
        ).fetchone()
    print(decisions, link)
```

Current output shows two `ALLOW` decisions and different Engagement IDs in
`link`. Use only a temporary database.

### R6 — SQLite trigger removal and query-string retention

```python
import sqlite3
import tempfile
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.store import EvidenceStore, Store

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    store = Store(root / "state.sqlite3")
    rule = ScopeRule.from_origin(
        "https://app.example.test", source_reference="synthetic fixture"
    )
    engagement = store.create_engagement("fixture", [rule])
    store.activate_engagement(
        engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
    )
    evidence = EvidenceStore(root / "evidence", store)
    evidence_id, _ = evidence.save(
        engagement_id=engagement.engagement_id,
        evidence_type="LOCAL_REVIEW",
        raw_bytes=b"original fixture",
        metadata={},
    )

    with sqlite3.connect(root / "state.sqlite3") as db:
        db.execute("DROP TRIGGER evidence_no_update")
        db.execute(
            "UPDATE evidence SET sha256 = ? WHERE evidence_id = ?",
            ("0" * 64, evidence_id),
        )

    gateway = RequestPolicyGateway(store, PolicyEngine(store))
    gateway.authorize(OperationIntent(
        engagement.engagement_id,
        "GET",
        "https://app.example.test/status?token=REVIEW_SECRET",
        OperationClass.READ_ONLY,
        "query redaction review",
    ))
    with sqlite3.connect(root / "state.sqlite3") as db:
        matches = db.execute(
            "SELECT COUNT(*) FROM audit_events "
            "WHERE details_json LIKE '%REVIEW_SECRET%'"
        ).fetchone()[0]
    assert matches == 1
```

This operates only on the temporary SQLite file. The ordinary UPDATE is
blocked before the trigger is dropped; afterward it succeeds. The synthetic
query marker is retained verbatim in an audit event.

## Existing test coverage and what it establishes

All tests are in `tests/test_foundation.py`. The 18 tests passed in this review.

| Test(s) | Property actually tested | Not established |
|---|---|---|
| `test_activation_requires_engagement_bound_confirmation` | Wrong phrase rejected; explicit phrase activates one draft | Researcher identity, policy-source review, one-active invariant |
| `test_engagement_and_scope_persist_separately_from_eligibility` | Draft scope can be `IN_SCOPE` while testing eligibility is false | Full scope/eligibility model |
| `test_cli_creates_draft_and_requires_explicit_activation_confirmation` | CLI creates a draft and accepts its exact confirmation string | Human-authenticated approval |
| `test_pause_resume_and_awaiting_researcher_states_gate_execution` | Pre-dispatch pause blocks; wait state differs from completed; resume permits mock call | Concurrent state change/in-flight cancellation |
| `test_completed_engagement_is_terminal` | Store API refuses resume after completion; later mock attempt is blocked | Direct DB modification resistance |
| `test_global_kill_switch_blocks_and_requires_confirmation_to_disable` | Pre-dispatch enabled switch blocks; missing disable phrase rejected | Race after authorization or cancellation after dispatch |
| `test_in_scope_read_only_operation_reaches_only_mock_runtime` | Authorized test fixture reaches the injected mock and stores fixture evidence | All possible runtime paths go through Gateway; route is actually read-only |
| `test_out_of_scope_destination_is_denied_before_runtime` | Exact other host blocked by engine path | DNS, redirect, browser-resource, IP, or proxy enforcement |
| `test_unresolved_destination_is_denied_before_runtime` and `test_no_scope_rules_means_unresolved_not_in_scope` | Malformed URL/no rules are blocked in those cases | All ambiguous URLs fail closed |
| `test_state_change_requires_approval_and_never_reaches_runtime` | This POST class is held and runtime call count remains zero | An approval lifecycle or safe approved execution |
| `test_unsupported_destructive_method_is_denied` | DELETE is denied | Exhaustive verb/method-override policy |
| `test_scope_matching_is_exact_origin_and_path_segment_bounded` | Normal origin, wrong port, and sibling path behavior | URL canonicalization equivalence across transports |
| `test_ambiguous_urls_fail_closed` | Userinfo, literal dot segment, encoded slash, and wildcard examples block | Trailing dots, empty port, malformed escapes, double encoding, IDNA/IP forms |
| `test_evidence_is_hash_checked_and_metadata_is_immutable` | Simple metadata UPDATE trigger rejects; changed artifact fails hash check | Trigger removal, DB/hash rewrite, filesystem permissions, encryption |
| `test_audit_events_are_append_only` | Simple DELETE trigger rejects | Trigger removal or independent tamper evidence |
| `test_failed_runtime_preserves_failure_evidence_and_execution_record` | Mock exception is converted to error evidence and stored | Evidence-store/database failure after runtime has run |
| `test_unknown_engagement_denial_is_audited_without_runtime_access` | Unknown ID produces deny and no mock call | Availability when audit storage itself is unavailable |

No test currently asserts that exactly one Engagement may be active, that
operation/evidence Engagement IDs must match, that URL query secrets are
redacted, or that permissions on pre-existing paths are safe.

## Mandatory foundational fixes before live execution or Agent tools

These are blockers, not authorization to add a live runtime:

1. Replace the in-process convention with a structurally enforced,
   deny-by-default egress boundary; prevent Agents from directly constructing
   or invoking effect-capable runtimes.
2. Make authorization and dispatch race-safe; bind policy/scope versions and
   stop-state generation to a one-operation reservation and recheck at effect.
3. Tighten URL canonicalization and add parser/transport differential tests for
   all confirmed edge cases.
4. Persist the operation before runtime entry; record partial/failed evidence
   capture and operation status durably.
5. Confine Evidence writes to their root and validate ownership/IDs.
6. Enforce the single-active-Engagement invariant in persistence and policy.
7. Enforce same-Engagement evidence/operation links.
8. Redact/minimize secrets in audit and normal views while preserving protected
   original evidence.
9. Validate existing DB, directory, artifact, and SQLite sidecar permissions.
10. Define the threat model for local database writers; do not describe SQLite
    triggers as tamper-proof immutability.
11. Stop treating caller-supplied `READ_ONLY` plus GET/HEAD as proof of
    non-mutating behavior; unknown operation semantics must remain held.
12. Bind policy decisions to immutable, versioned scope/ROE snapshots and
    invalidate decisions when the active policy changes.

## Future design work (not implemented in this review)

- Scope language, exclusions, wildcard, IP/CIDR, DNS, redirects, rebinding, and
  path-normalization rules.
- HTTP/Browser/tool gateway contracts and OS/container network isolation.
- Approval request/decision/expiry/consume schemas and researcher identity.
- In-flight cancellation, execution operation lifecycle, rate/concurrency
  limits, idempotency, and recovery.
- Evidence encryption, key management, secret vault, retention, backup, export,
  deletion, and access audit.
- Complete event/entity contracts, migrations, relationship graph, Agent
  context isolation, dashboard, Recon/Hunting, verification, critic, learning,
  and reporting.

These design items remain open in the cumulative architecture. At the time of
the initial review, no code-level fix had been applied; the following section
records the subsequent researcher-approved mock-only hardening work.

## Hardening follow-up — 2026-12-01

The local foundation was subsequently hardened for six findings. This section
does not replace the original review or claim the remaining findings are fixed.

| Finding | Follow-up | Evidence |
|---|---|---|
| SR-03 URL canonicalization | Reject multiple trailing dots, explicit empty ports, empty query/fragment delimiters, raw whitespace/control characters, malformed percent escapes, nested path percent encodings, encoded path separators, and dot segments. One trailing DNS root dot remains normalized. | `test_ambiguous_urls_fail_closed`, `test_one_trailing_dot_is_normalized_but_double_dot_is_rejected`, and `test_scope_matching_is_exact_origin_and_path_segment_bounded` |
| SR-05 Evidence path escape | Require canonical UUID and existing Engagement; reject symlinked Engagement directories and resolved paths outside the Evidence root. | `test_evidence_store_rejects_path_traversal_and_unknown_engagement`, `test_evidence_store_rejects_symlinked_engagement_directory` |
| SR-06 multiple active Engagements | Serialize activation/resumption to `ACTIVE` with `BEGIN IMMEDIATE`, reject a second active Engagement, and fail policy closed if persisted state contains more than one. | `test_only_one_engagement_can_be_active`, `test_concurrent_activation_attempts_leave_exactly_one_active`, `test_resume_rejected_when_another_engagement_is_active`, `test_policy_denies_if_persisted_state_has_multiple_active_engagements` |
| SR-07 cross-Engagement Evidence relation | `Store.record_execution()` verifies Evidence ownership in the same SQLite transaction and rejects mismatches. | `test_execution_evidence_must_belong_to_same_engagement` |
| SR-09 permissive existing paths | On POSIX, Store/Evidence initialization fails closed on group/other-accessible pre-existing DB/directories; it does not silently chmod them. | `test_new_local_database_and_evidence_paths_are_owner_only`, `test_store_rejects_preexisting_permissive_database`, `test_store_rejects_preexisting_permissive_database_directory`, `test_evidence_store_rejects_preexisting_permissive_directories` |
| SR-08 query value disclosure | Policy audit and execution rows now retain origin-only redacted URL metadata and omit free-form purpose; raw full URL remains in local Raw Evidence. | `test_persisted_metadata_redacts_url_path_and_query_but_raw_evidence_keeps_them`, `test_cli_operation_history_is_read_only_and_omits_raw_url` |
| SR-04 post-runtime persistence gap | Persist immutable operation intent and PREPARED/STARTED events before runtime entry; append final/EVIDENCE_CAPTURE_FAILED states. Policy audit events carry operation IDs. Additive v2 migration preserves legacy rows, seeds baseline events, and fails closed on missing v2 history. | `test_write_ahead_state_is_persisted_before_runtime_entry`, `test_evidence_persistence_failure_leaves_durable_operation_state`, `test_execution_operation_intent_and_history_are_append_only`, `test_stale_operation_transition_is_rejected`, `test_legacy_execution_records_migrate_to_append_only_event_log`, `test_v2_operation_row_missing_lifecycle_history_fails_closed` |

Latest validation after these changes: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
reported **39 tests passed**. All new tests use temporary local fixtures and
the mock runtime; no live network calls were made.

These are application/Store API controls, not protection against a local writer
who directly edits SQLite. There is still no composite database constraint for
Evidence ownership. SR-01, SR-02, residual SR-04, and SR-08–SR-14 (except the
listed partial mitigations), live-runtime isolation, approvals, and in-flight
cancellation remain unaddressed. For SR-04, state-store failure after runtime entry can still
leave the durable latest state at `STARTED`; recovery/reconciliation is not
implemented. The approved URL/scope grammar, policy snapshots, and transport
differential behavior remain open.
