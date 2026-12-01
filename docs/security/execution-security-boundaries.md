# Execution security boundaries

## Enforced in the current slice

1. Calls made through `ExecutionEngine.execute()` call
   `RequestPolicyGateway.authorize()` before runtime entry and associate the
   policy decision with an operation ID.
2. The gateway records the policy result before returning to the Engine.
3. `PolicyEngine` denies unknown engagements, inactive/unapproved policy,
   unresolved/out-of-scope targets, and malformed/non-canonical URL cases
   covered by the strict parser/tests. It does **not** establish equivalence
   with a future transport's parser or resolve open DNS/IDNA semantics.
4. Only intents labelled `READ_ONLY` using `GET`/`HEAD` can receive `ALLOW`;
   the Engine does not prove that the target route is semantically read-only
   (SR-13).
5. State-changing `POST` requests return `REQUIRE_APPROVAL`; there is no
   approval executor, so they cannot reach a runtime.
6. The only bundled runtime is `MockRuntime`, which returns a fixed fixture and
   does not use a socket or network library.
7. An allowed operation persists immutable intent and `PREPARED`, then
   `STARTED`, lifecycle events before runtime entry. Runtime exceptions become
   error Evidence when storage succeeds. Evidence persistence failure is
   recorded as `EVIDENCE_CAPTURE_FAILED` if the state store remains available.
   Missing lifecycle history in a v2 database causes startup to fail closed.
8. On POSIX, Store/Evidence initialization rejects permissive existing data
   directories, database files, and Evidence directories rather than silently
   changing their permissions.

## Not claimed

- This gateway does not enforce DNS/IP checks, redirect checks, browser
  subresource checks, proxy isolation, or OS-level egress controls.
- Direct Python code can call `MockRuntime.execute()` without the gateway, and
  `ExecutionEngine` accepts any implementation of `ExecutionRuntime`; see
  SR-01. The design is not a security sandbox.
- A pause or kill-switch change after Gateway authorization does not revoke the
  returned decision; see SR-02. Stop controls do not cancel in-flight work.
- If the state database fails after runtime entry, the latest durable event may
  remain `STARTED`; this is an unresolved recovery condition, not a confirmed
  execution result.
- The one-active-Engagement rule is serialized in the Store API and checked by
  policy; it is not protected against direct database-owner modification.
- The one-active-Engagement rule is serialized in the Store API and checked by
  policy; it is not protected against direct database-owner modification.
- Exact-origin matching is not a complete interpretation of any Bug Bounty
  program's scope.
- An `ALLOW` means “permitted to the mock runtime in this prototype,” not
  “authorized to contact this host.”

No live external runtime should be added until the mandatory fixes in
`implementation-security-review.md` are reviewed and addressed, and gateway
architecture, redirect/DNS policy, browser mediation, approval semantics,
limits, and bypass tests are specified and independently reviewed.
