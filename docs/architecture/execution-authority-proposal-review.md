# Execution Authority Proposal Review

**Status: REVIEW COMPLETE — IMPLEMENTATION NOT APPROVED BY THIS DOCUMENT**

This review evaluates `docs/architecture/execution-authority-design-proposal.md`
against the cumulative v0.7/v0.8 decisions. It does not change those
specifications or add execution capability. It is based on the code currently
in the repository and the current 39-test suite. All validation remains local
and mock-only.

## Executive assessment

The proposal is directionally aligned with EA03/EA05 and EE01–EE13: it
separates proposals from authorization, makes the Egress Broker the only
network route, and describes operation-bound one-use capabilities. It is not
yet a complete implementation specification. In particular:

1. **The current runtime boundary remains bypassable at the Python API level.**
   There is no live runtime today, so no external request bypass is possible in
   the current package; a future network runtime must not rely on the current
   in-process convention.
2. **The current operation lifecycle is now write-ahead, but policy-to-effect
   atomicity remains unresolved.** A capability generation/check is a useful
   proposal, but a database check followed by a later network send still has a
   race unless the effect boundary itself validates/consumes it.
3. **Operation risk remains caller-asserted.** `GET`/`HEAD` plus
   `READ_ONLY` can receive `ALLOW`; method alone does not establish that a
   route is non-mutating.
4. **No OS-enforced egress boundary exists.** The current code has no network
   client at all. The proposal names an isolated Runtime and Broker, but does
   not choose or validate the operating-system isolation mechanism.
5. **The proposal leaves important contracts open**, including identity and
   authentication between Runtime/Authority/Broker, operation fingerprint
   canonicalization, approval representation, state-store outage behavior,
   limits, and recovery.

No CRITICAL finding is assigned because the current runtime is mock-only and
there is no live network client. The live-runtime blockers remain HIGH priority.

## Decision-by-decision review

| Approved decision | Proposal alignment | Review conclusion / gap |
|---|---|---|
| **EA03 — Independent Policy Engine** (`v0.7_architecture.md:590-595`) | The proposal says the Policy Engine evaluates and the Authority issues a handle. | Keep these responsibilities distinct. The Policy Engine alone returns `ALLOW`/`REQUIRE_APPROVAL`/`DENY`; the Authority may materialize only an `ALLOW` into a constrained execution capability and must not reinterpret a denial. The proposal’s combined heading “Policy Engine / Execution Authority” needs an explicit contract to avoid creating a second policy authority. |
| **EA05 — Mandatory Request Policy Gateway** (`v0.7_architecture.md:608-617`) | The Egress Broker is described as the only network route and as checking each request. | Directionally aligned. Define whether the Broker *is* the Gateway's enforcement adapter or is a runtime behind a separately named Gateway interface. There must be one policy decision path; redirects, DNS results, browser subresources, WebSockets, and tool-created network activity must all traverse it. |
| **EE01 — Centralized Execution Control** (`v0.8_architecture_addendum.md:16-25`) | Proposal keeps operation orchestration in the Execution Engine and moves network effects to a Broker. | Compatible only if the Broker is a narrowly scoped effect adapter under Execution Engine control—not a second Orchestrator or an independent source of permission. Every operation must retain the originating Agent/Investigation/Test Plan/Test Attempt references. |
| **EE02 — Specialized Runtimes** (`v0.8_architecture_addendum.md:27-37`) | Proposal isolates effect-capable runtimes and mentions HTTP, Browser, Tool, and Script. | Needs a shared Runtime contract for policy, capabilities, Evidence, audit, cancellation, and limits. Local scripts and tools that create filesystem/application effects need controls too, not only network mediation. No Runtime contract is implemented by this proposal. |
| **EE03 — Capability-Based Execution** (`v0.8_architecture_addendum.md:39-47`) | Proposal introduces a one-operation handle. | Good per-operation authorization primitive, but it is not the whole approved capability model. Distinguish Agent/task capabilities (what classes may be requested) from a one-use operation authorization (permission for this exact request). A capability must not expand Policy Engine permission. |
| **EE04 — Plan/Attempt/Operation Separation** (`v0.8_architecture_addendum.md:49-58`) | Proposal binds the operation ID but does not define Test Plan/Test Attempt references. | Incomplete. The capability, operation record, and Evidence events must link to the originating Test Plan and Test Attempt without collapsing their separate state/results. This schema is open and must be designed before implementation. |
| **EE10 — Per-Operation Policy Check** (`v0.8_architecture_addendum.md:107-114`) | Proposal has the Broker recheck policy at each effect. | Correct direction. Define the authoritative policy snapshot, canonical request fingerprint, and atomic consume/dispatch contract. A prior decision/approval must not authorize changed destinations or parameters. |
| **EE11 — Risk-Based Approval** (`v0.8_architecture_addendum.md:116-124`) | Proposal mentions a bound approval record and says approval cannot override DENY. | Partially aligned. The proposal must also carry approved request context: risk, alternatives, expected outcome/impact, evidence, and cleanup/rollback where applicable. Expiry is approved; the exact duration and identity assurance remain open. No approval execution is implemented. |
| **EE12 — Limits and Stop Conditions** (`v0.8_architecture_addendum.md:126-134`) | Proposal binds a stop-state generation and mentions revocation. | Incomplete. Define centrally enforced global/Engagement/Asset/Host/Agent/account/operation limits, cancellations, and behavior for work already in progress. Generation checks must happen at the effect boundary. |
| **EE13 — Mandatory Evidence Capture** (`v0.8_architecture_addendum.md:136-144`) | Proposal records Evidence after effects and recognizes Evidence failure. | Directionally aligned. Ensure blocked, failed, timed-out, partial, response-missing, and Evidence-persistence-failed attempts remain durable and linked to operation IDs. A state-database failure after an effect must be handled as unknown/incomplete, never as success. |

## Blocker analysis

### 1. Direct or injectable Runtime access — HIGH pre-live blocker

**Current code path**

- `ExecutionEngine.__init__()` accepts any `ExecutionRuntime` implementation:
  `src/research_core/execution.py:44-55`.
- `ExecutionEngine.execute()` invokes `self.runtime.execute(intent)`:
  `src/research_core/execution.py:57-102`.
- `MockRuntime.execute()` is public and independently callable:
  `src/research_core/execution.py:30-41`.
- The CLI's normal demo is wired through the Gateway:
  `src/research_core/cli.py:325-372`.

**Failure scenario:** a future Agent/plugin imports or instantiates an
effect-capable Runtime directly, or supplies a custom Runtime to
`ExecutionEngine`. It may perform effects not represented by the single
`OperationIntent`. A direct call to today's MockRuntime returns only a fixture;
there is no current external effect.

**Why current code does not prevent it:** Python visibility and constructor
dependency injection are conventions, not isolation. There is no OS process
boundary or network denial.

**Proposed control:** Agents and proposers receive no Runtime object. The
Execution Engine/Authority owns the Runtime dispatcher; effect-capable
processes have no direct egress, and the Broker is the only permitted route.
The Runtime accepts only a capability issued for the exact operation. Keep
MockRuntime behind the same contract.

**Mock validation:** direct invocation without a capability is rejected;
forged, expired, reused, modified, and cross-Engagement handles are rejected;
policy denial never reaches the Runtime. A local sandbox test should confirm
that a Runtime process cannot connect even to a controlled loopback sink except
through its Broker IPC. Such a loopback test is a local mock test, not a live
target request.

**Decision status:** Centralized execution and capability-based execution are
approved (EE01/EE03). Choosing process topology, IPC authentication, and
OS-level isolation is open and requires researcher approval. This review does
not implement it.

### 2. Policy-to-dispatch TOCTOU — HIGH pre-live blocker

**Current code path**

- Policy evaluation reads Engagement, rules, active count, and kill switch in
  separate Store calls: `src/research_core/policy.py:23-97`.
- Gateway evaluates and records an audit event, then returns:
  `src/research_core/policy.py:157-181`.
- Engine later persists PREPARED/STARTED, then invokes Runtime:
  `src/research_core/execution.py:57-101`.
- Kill switch and Engagement state can change through Store methods:
  `src/research_core/store.py:340-474`.

**Failure scenario:** after Gateway `ALLOW`, a researcher pauses/completes the
Engagement, policy changes, or the kill switch activates before the Runtime
effect. The Engine does not revalidate the state at dispatch. The existing
PREPARED/STARTED event log improves durability but does not close this race.

**Why current code does not prevent it:** the policy snapshot and subsequent
runtime call are separate operations. `policy_version` is not a hash of an
immutable policy snapshot, and no one-use reservation is consumed at the point
of effect.

**Proposed control:** bind a one-use operation authorization to the policy
snapshot/generation, Engagement ID, exact operation fingerprint, approval
record, and kill-switch generation. The Authority/Broker must consume it
atomically at the effect boundary and recheck current state. A database
transaction must not be held across potentially long network work; the
effect-enforcing Broker must own the final check. In mock-only tests, inject
state changes between preparation, authorization, and dispatch and assert the
Runtime is not called when the authorization is stale.

**Decision status:** EE10/EE12 require current per-operation checks and stop
controls. The reservation/generation protocol and transaction boundary are
not specified in approved detail; researcher approval is required before
implementation.

### 3. Caller-asserted read-only classification — HIGH pre-live blocker

**Current code path**

- `OperationIntent` accepts `operation_class` from its caller:
  `src/research_core/domain.py:118-123`.
- Policy allows GET/HEAD if the caller labels it `READ_ONLY`:
  `src/research_core/policy.py:98-131`.

**Failure scenario:** a caller labels an operation `READ_ONLY`, but its target
route or request semantics are state-changing. GET can be mutating; request
headers, method overrides, GraphQL payloads, and application semantics are not
represented by the current `OperationIntent`.

**Why current code does not prevent it:** Policy checks the claimed enum and
method, not an independently derived risk classification. The current mock
does not mutate target state, but that does not validate the classification
contract.

**Proposed control:** represent requested class separately from the Policy
Engine's assessed class. Require complete structured request context and a
deterministic, evidence-backed classification. Unknown or possibly
state-changing operations remain `REQUIRE_APPROVAL` or `DENY`. Do not equate
GET/HEAD with read-only.

**Mock validation:** give a synthetic fixture endpoint a state-changing
semantic label, submit it with a caller-provided `READ_ONLY` claim, and assert
the Policy Engine rejects/holds it; test safe GET behavior only when the
fixture/classification record is trusted.

**Decision status:** Operation/request classification is part of approved
EA03/EE10/EE11 responsibility. The classification source/taxonomy and state
mapping are open; approval is required before defining them.

### 4. Future independently enforced OS egress boundary — HIGH pre-live blocker

**Current code path:** no network client or socket code exists in
`src/research_core/`. `MockRuntime` returns a fixed response. The absence of
network code is a verified current restriction, not proof that future code
will be isolated.

**Failure scenario:** a future Browser, HTTP, Tool, or Script Runtime obtains
direct network access and bypasses a Python Policy Gateway by using another
client, DNS/UDP, subprocess, Browser subsystem, or plugin.

**Why current code does not prevent it:** the Gateway is in-process; no
namespace/firewall/OS restriction exists. The current Python module graph
cannot enforce the host's network policy.

**Proposed control:** an isolated Runtime has no external route. Only a
separate policy-aware Broker can connect out. Deny by default at the OS layer;
route each HTTP, Browser, redirect, resource, WebSocket, and integrated-tool
request through the Broker. Do not start a live Runtime until isolation is
proved on the supported host platform.

**Mock validation:** test the Runtime/Broker protocol with deterministic
in-memory transports; separately test sandbox denial against a local-only
controlled sink. An in-memory test validates the contract but **cannot prove
OS-level egress isolation**. OS-specific isolation tests are required before
any future live-readiness phase.

**Decision status:** EA05/RE09 require mandatory request enforcement and
controlled Browser traffic. RA42 leaves the OS/isolation technology open.
Selecting sandbox, IPC authentication, Broker deployment, and supported
platforms requires researcher approval. No such boundary is implemented.

## Approval, operation lifecycle, and Evidence integration

The proposal correctly says an approval must be one-use/context-bound and
cannot override DENY, but it does not yet satisfy RA14/EE11's complete
approval-request context or define an approver identity/expiry implementation.
The current code safely holds state-changing POST as `AWAITING_APPROVAL`; it
has no approval-grant path.

The current v2 operation event log records PREPARED/STARTED/result and links
Evidence by event. It does not yet link to Test Plan/Test Attempt/Agent task
objects because those entities are not implemented. Evidence and operation
state transactions are separate. If the state database fails after runtime
entry, latest durable status may remain STARTED; no recovery worker exists.

The proposal must preserve EE04's Test Plan → Test Attempt → Execution
Operation separation, EE13's failed/blocked/incomplete Evidence records, and
EE15's no-blind-retry rule when these entities are introduced.

## Current mock validation coverage

The current 39 tests establish specific local behaviors only:

- Direct/out-of-scope/pause/kill/approval checks on the Engine path.
- Concurrent activation and one-active Engagement state.
- URL parser edge cases documented in the tests.
- Evidence path containment, ownership, local permissions, and hash mismatch
  detection.
- PREPARED/STARTED/result event ordering before Runtime entry.
- `EVIDENCE_CAPTURE_FAILED` persistence when the state database remains
  available.
- Legacy v1 operation-row preservation and v2 baseline event migration.
- Operation/audit CLI views omit URL path/query values.

They do **not** establish: resistance to arbitrary code in the same process;
TOCTOU closure at a real effect boundary; semantic read-only classification;
OS-level egress isolation; Browser mediation; approval reuse/expiry (no approval
grant exists); concurrent runtime scheduling; rate-limit enforcement; or
in-flight cancellation.

## Prioritized implementation plan

### A. Mandatory fixes within approved decisions

1. Continue to keep all Runtime work mock-only.
2. Add adversarial tests for stale policy/kill-switch state around the existing
   operation lifecycle; do not claim these close the real effect-boundary race.
3. Keep operation approval held; do not add an approval execution path until
   RA14/EE11 details are approved.
4. Add explicit data contracts for Test Plan/Test Attempt/Execution Operation
   only after their approved responsibilities are mapped and state dimensions
   remain separate.
5. Keep current Evidence, migration, and redaction limitations visible in
   traceability.

### B. Requires explicit researcher approval

1. Process topology and OS sandbox/network namespace/firewall model for the
   Execution Authority and Egress Broker.
2. IPC identity and one-use operation capability format/consumption semantics.
3. Policy snapshot/generation model and atomic per-effect validation protocol.
4. Independent source/taxonomy for operation risk classification.
5. Complete approval request/identity/expiry/consume schema.
6. Cancellation semantics for in-flight operations and scheduler/limit state.

### C. Deferred

- Any live HTTP, Browser, Tool, or Script Runtime.
- Recon, crawling, Hunting, vulnerability-class test planning, autonomous
  Agents, and target-facing execution.
- DNS/IP/CIDR, wildcard, redirect, shared-host, and transport-specific scope
  semantics.
- Full dashboard, Evidence viewer/access controls, encryption/key management,
  and comprehensive secret classification.

The next step should be researcher review of this proposal and approval of the
new trust-boundary details before any implementation of an isolated Authority
or Broker. No implementation change is made by this review document.
