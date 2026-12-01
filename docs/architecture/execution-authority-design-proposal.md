# Execution Authority and Egress Boundary — Design Proposal

**Status: PROPOSED — NOT APPROVED.**

This proposal responds to review findings SR-01/SR-02 and the user's direction
to design an isolated authority before implementing any external-effect
runtime. It does not modify the approved v0.7/v0.8 specifications, select
unresolved scope semantics, or authorize live execution.

## 1. Decision requested

Approve or revise a design direction in which:

1. Agents and application components may submit structured operation
   instructions, but cannot open network connections.
2. A dedicated Execution Authority evaluates and binds a single operation to
   the active Engagement, policy snapshot, approval state, operation
   fingerprint, and stop-state generation.
3. A separately isolated Egress Broker is the only process permitted to create
   external network traffic.
4. Every HTTP/Browser/tool-created request is checked at the point of effect;
   the Egress Broker rejects requests without a current one-use authorization.
5. Runtime processes have no direct DNS, socket, UDP, or alternate network
   route. If this isolation cannot be established, the operation remains
   blocked.

The recommended direction is **a separate, deny-by-default authority and
egress boundary**, not merely another in-process Python service. Opaque
operation-bound authorization handles are useful inside the design, but are
not sufficient without OS-level isolation.

## 2. Current implementation boundary

The current CLI demo calls:

`cli._run_demo()` → `ExecutionEngine.execute()` →
`RequestPolicyGateway.authorize()` → `PolicyEngine.evaluate()` →
`MockRuntime.execute()`.

The current runtime is mock-only, but:

- `MockRuntime.execute()` is directly callable.
- `ExecutionEngine` accepts any implementation of `ExecutionRuntime`.
- A Python module in the same process can replace the runtime or call it
  directly.
- The policy decision is not atomically bound to dispatch; Engagement state or
  the kill switch can change after `ALLOW`.
- The existing operation lifecycle now durably records `PREPARED`,
  `STARTED`, and a terminal/result state, but it does not resolve SR-01/SR-02.

Therefore the present Gateway is a useful deterministic policy module for
mock tests, **not an enforceable network boundary**.

## 3. Proposed logical components

### 3.1 Operation Proposer

An Agent, researcher command, or deterministic subsystem submits a structured
`ExecutionInstruction`. The proposer has no credentials, sockets, browser
egress, DNS, shell-based networking, or access to the Egress Broker's internal
grant store.

The instruction should reference an existing operation/test plan and include
the requested method, destination, operation class, account/session context,
parameters/body digest, purpose, and evidence requirements. The operation
class remains a claim until validated; `GET` alone is not proof of read-only
behavior (SR-13).

### 3.2 Execution Orchestrator

The Orchestrator creates the immutable operation intent in persistent storage
as `PREPARED`, associates it with its Engagement and policy snapshot, and
coordinates approvals and execution state. It does not grant network
permission.

The current `PREPARED → STARTED → final` event log is the local foundation for
this lifecycle. The detailed set of future operation states and recovery
transitions remains open.

### 3.3 Policy Engine / Execution Authority

The Policy Engine evaluates an operation against the current approved
Engagement policy. The Execution Authority provides a narrow dispatch
interface and issues an opaque, one-operation authorization handle only after
the relevant policy checks succeed.

The handle is a reference to server-side authorization state, not a secret
that grants general network access. The Authority binds the handle to:

- A unique operation ID and active Engagement ID.
- A specific immutable policy/scope snapshot ID or digest.
- A canonical operation fingerprint (method, destination representation,
  operation class, relevant request parameters/body digest, and account/session
  context).
- The relevant approval record, if policy requires approval.
- A unique nonce and an expiry/validity interval.
- The current kill-switch/stop-state generation.

Exact TTL, policy snapshot schema, signing/storage mechanism, and identity
assurance are **open design decisions**. A handle must be single-use and
non-transferable. Material request changes require a new policy evaluation and
new handle. `DENY` cannot be overridden by approval.

### 3.4 Isolated Runtime

An HTTP, Browser, Tool, or Script Runtime runs in a separate constrained
execution environment. It receives only the data and opaque operation handle
needed for its task. It cannot reach the public network directly.

The exact sandbox/container/VM mechanism and supported platforms are open.
The host operating system is part of the trust base; this design does not claim
protection against a compromised host administrator.

### 3.5 Egress Broker

The Egress Broker is the sole component with a network route. The runtime
communicates with it over a restricted local IPC channel. For every attempted
request, the Broker:

1. Authenticates the IPC caller/runtime identity.
2. Resolves the operation handle and verifies it is unconsumed and unexpired.
3. Rechecks current Engagement lifecycle, policy snapshot, approval state,
   operation fingerprint, and kill-switch generation.
4. Evaluates that specific destination and request under the active policy.
5. Applies applicable request restrictions and operational limits.
6. Consumes/records the authorization in a race-safe manner before performing
   the effect.
7. Returns a structured allow/block result linked to the operation ID.

The Broker must mediate redirects, DNS results, browser navigation and
subresources, WebSockets, and all integrated tools that create network
activity. Details such as DNS pinning, redirect rules, IP/CIDR scope, browser
proxying, and permitted request properties remain open; no semantics are
approved by this proposal.

## 4. Policy-to-effect sequence

1. Persist the operation intent and initial `PREPARED` event. If persistence
   fails, do not request authorization.
2. Evaluate against the current active Engagement and its approved policy
   snapshot.
3. If denied, append a blocked state/event. Do not issue an authorization
   handle.
4. If approval is required, persist a context-bound approval request and keep
   execution held. The approval model requires its own approved design.
5. Issue a one-operation handle bound to the exact instruction and policy
   generation.
6. Transition the operation to `STARTED` when the Authority/Broker accepts the
   first authorized effect, not merely when an Agent proposes it.
7. Route every actual network request through the isolated Egress Broker.
8. Capture request/response/result evidence and append operation lifecycle
   events.
9. If evidence persistence fails after an effect, record
   `EVIDENCE_CAPTURE_FAILED` if the state service remains available. If the
   state service is unavailable, the last durable state remains visible; do
   not present it as a completed operation.
10. On Engagement pause/completion, policy change, approval expiry, or kill
    switch, reject new broker calls and revoke/expire unconsumed handles.
    In-flight cancellation is best-effort and cannot undo already-transmitted
    bytes; cancellation state and partial effects must be recorded.

## 5. Race and revocation model

The current Store check reduces neither the entire time-of-check/time-of-use
window nor direct runtime invocation. In the proposed model:

- Every authorization is version-bound and single-use.
- The Authority tracks a monotonically increasing stop/policy generation.
- The Broker checks generation at each effect boundary, not just at initial
  operation planning.
- A state transition that invalidates a handle prevents future broker calls
  using it.
- The Broker records an effect-start event before transmitting.
- Cancellation of in-flight work is a separate Runtime contract and must
  expose whether cancellation succeeded, failed, or was impossible.

This does not make an already-sent request reversible. Exactly how to
coordinate the Authority, persistent state store, and Broker so a kill-switch
change cannot race a request is a key design decision requiring adversarial
tests and researcher review.

## 6. Isolation requirements

Before any effect-capable runtime is implemented, demonstrate in a controlled
local environment that:

- A runtime cannot create a direct outbound connection when the Broker is
  unavailable.
- A runtime cannot bypass the Broker with direct socket APIs, alternate
  DNS/UDP, subprocess tools, or browser networking.
- The Broker rejects unknown, expired, replayed, modified, cross-Engagement,
  and stale-policy handles.
- Policy denial and kill-switch activation cannot be overridden by the
  runtime, Agent, Orchestrator, or approval record.
- Every Browser-generated destination is independently authorized, including
  redirects and subresources.
- Tool/MCP network activity cannot escape the isolated path.
- Runtime/process restart cannot replay a consumed handle.

These are future acceptance criteria, not properties established by the
current 36-test suite.

## 7. Required decisions and dependencies

| Decision | Status | Why it matters |
|---|---|---|
| Separate process/service boundary and IPC authentication | OPEN | Determines who can call the Authority/Broker |
| OS sandbox/network namespace/firewall model | OPEN | Required to make direct runtime egress impossible |
| Policy snapshot/version and invalidation model | OPEN | Current policy rows are mutable and decisions are not snapshot-bound |
| Canonical destination format and URL/IDNA profile | OPEN | Must match the eventual HTTP/Browser transport |
| DNS, IP/CIDR, redirects, rebinding, and shared-host rules | OPEN | Required before destination authorization can be complete |
| Operation fingerprint fields, nonce and expiration bounds | OPEN | Required for replay-resistant, one-use authorization |
| Approval identity, request, expiry, consumption and audit model | OPEN | No approval execution path currently exists |
| Kill-switch and in-flight cancellation protocol | OPEN | A new stop state cannot undo already-sent traffic |
| Evidence durability and recovery after external effects | OPEN | Current local operation log cannot guarantee recovery if its database fails |
| Multi-platform sandbox support | OPEN | POSIX permission checks do not define the complete isolation model |

## 8. Alternatives considered

### A. Keep an in-process Gateway only

Rejected as sufficient for live use. Same-process Python code can call a
runtime directly or replace the injected implementation.

### B. Pass a signed/opaque capability but leave runtime network access enabled

Rejected as sufficient by itself. A runtime that can open arbitrary sockets
can bypass code that expects it to present the capability.

### C. Separate Authority plus OS-enforced egress Broker

Recommended for detailed design. It adds complexity and requires platform
choices, but is the only option here that addresses both application-level
authorization and direct-runtime network bypass.

## 9. Scope of this proposal

This document is a proposal only. It adds no code, runtime, network access,
scope semantics, or approval workflow. Researcher approval is requested before
turning this proposal into an implementation specification or adding an
effect-capable runtime.
