# Execution security boundaries

## Enforced in the current slice

1. Calls made through `ExecutionEngine.execute()` call
   `RequestPolicyGateway.authorize()` before invoking the configured runtime.
2. The gateway records the policy result before returning to the Engine.
3. `PolicyEngine` denies unknown engagements, inactive/unapproved policy,
   unresolved/out-of-scope targets, and the malformed cases covered by its
   parser/tests. It does **not** reject all ambiguous URL forms; see SR-03.
4. Only intents labelled `READ_ONLY` using `GET`/`HEAD` can receive `ALLOW`;
   the Engine does not prove that the target route is semantically read-only
   (SR-13).
5. State-changing `POST` requests return `REQUIRE_APPROVAL`; there is no
   approval executor, so they cannot reach a runtime.
6. The only bundled runtime is `MockRuntime`, which returns a fixed fixture and
   does not use a socket or network library.
7. Runtime exceptions become local error evidence. If evidence persistence
   itself fails after runtime invocation, no execution row is guaranteed; see
   SR-04.

## Not claimed

- This gateway does not enforce DNS/IP checks, redirect checks, browser
  subresource checks, proxy isolation, or OS-level egress controls.
- Direct Python code can call `MockRuntime.execute()` without the gateway, and
  `ExecutionEngine` accepts any implementation of `ExecutionRuntime`; see
  SR-01. The design is not a security sandbox.
- A pause or kill-switch change after Gateway authorization does not revoke the
  returned decision; see SR-02. Stop controls do not cancel in-flight work.
- Exact-origin matching is not a complete interpretation of any Bug Bounty
  program's scope.
- An `ALLOW` means “permitted to the mock runtime in this prototype,” not
  “authorized to contact this host.”

No live external runtime should be added until the mandatory fixes in
`implementation-security-review.md` are reviewed and addressed, and gateway
architecture, redirect/DNS policy, browser mediation, approval semantics,
limits, and bypass tests are specified and independently reviewed.
