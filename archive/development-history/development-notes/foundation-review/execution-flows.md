# Execution flow traces

These traces describe the current code, not future architecture. The only
runtime supplied by the project is `MockRuntime`; none of the traces contacts
an external system.

## Scenario 1 — Allowed mock operation

**Entry point:** `source/src/research_core/cli.py`

1. `main()` dispatches the `demo` command to `_run_demo()` (`cli.py:99-108`).
2. `_run_demo()` creates a local SQLite `Store`, synthetic exact-origin scope
   for `https://app.example.test`, and a synthetic Engagement
   (`cli.py:223-234`).
3. The demo activates that synthetic Engagement with its explicit string
   confirmation (`cli.py:230-234`). This is not real program authorization.
4. It constructs `PolicyEngine`, `RequestPolicyGateway`, `EvidenceStore`,
   `ExecutionEngine`, and `MockRuntime` (`cli.py:236-245`).
5. It creates a structured read-only `GET` `OperationIntent`
   (`cli.py:245-253`).
6. `ExecutionEngine.execute()` assigns an operation ID and calls
   `RequestPolicyGateway.authorize()` (`execution.py:57-60`).
7. `RequestPolicyGateway.authorize()` calls `PolicyEngine.evaluate()`, then
   stores a `POLICY_DECISION` event before returning (`policy.py:147-162`).
8. The Policy Engine reads the requested Engagement, parses the destination,
   loads current scope rules, checks scope, lifecycle/approval, kill switch,
   method, and caller-supplied operation class (`policy.py:22-121`).
9. If the result is `ALLOW`, `ExecutionEngine` calls its injected runtime
   (`execution.py:83-85`). In the CLI wiring this is `MockRuntime`, which
   returns a fixed fixture and opens no network connection
   (`execution.py:30-41`).
10. The Engine serializes the mock exchange, then `EvidenceStore.save()` writes
    a create-exclusive artifact and registers its SHA-256 metadata
    (`execution.py:83-121`, `store.py:477-513`).
11. The Engine records an `execution_operations` row and an
    `EXECUTION_OPERATION_RECORDED` event (`execution.py:122-128`,
    `store.py:319-366`).

**Important ordering:** the policy-decision event is durable before runtime
entry; the execution row and Evidence record are written afterward in separate
transactions. If post-runtime Evidence persistence fails, the operation row
may be absent (SR-04).

## Scenario 2 — Out-of-scope operation

1. The intent enters through `ExecutionEngine.execute()` and reaches the
   Gateway (`execution.py:57-60`).
2. The Policy Engine parses the URL and loads the Engagement's current rules
   (`policy.py:42-59`).
3. If no exact-origin/path rule matches, `scope_status` becomes
   `OUT_OF_SCOPE`; the result is `DENY` (`policy.py:61-68`).
4. The Gateway records the decision (`policy.py:147-162`).
5. The Engine maps non-approval denial to `BLOCKED_BY_POLICY`, records the
   operation with no Evidence ID, and returns before the runtime call
   (`execution.py:60-81`).

For the normal Engine path, the runtime cannot be reached after this denial.
This does not make the Gateway a structural boundary: callers may invoke a
runtime directly, and the Engine accepts an arbitrary runtime implementation
(SR-01).

## Scenario 3 — Engagement lifecycle

`PolicyEngine.evaluate()` checks the requested Engagement's current state and
`policy_approved` flag (`policy.py:70-77`). It allows only `ACTIVE`.

- `DRAFT`: denied.
- `PAUSED`: denied.
- `AWAITING_RESEARCHER`: denied, distinct from completion.
- `COMPLETED`: denied; Store transition API does not permit resuming a
  completed Engagement.
- `ACTIVE` but not approved: denied.

The Store transition methods and allowed prior states are in
`store.py:81-192`. Tests exercise pre-dispatch blocking and terminal-state
behavior (`source/tests/test_foundation.py:107-172`). These controls gate a
new operation; they do not interrupt a runtime that is already executing
(SR-12).

## Scenario 4 — Global kill switch

After confirming the Engagement is active and its scope matches, the Policy
Engine queries `is_global_kill_switch_active()` (`policy.py:79-87`).
An active switch produces `DENY`; the Gateway records it and the Engine returns
`BLOCKED_BY_POLICY` before runtime dispatch (`execution.py:60-81`).

The switch is persisted and audited by `Store.set_global_kill_switch()`
(`store.py:194-248`). Its test enables it before an operation and verifies
zero mock runtime calls (`source/tests/test_foundation.py:134-156`).

A switch activated after `authorize()` returns does not revoke the already
issued decision. That race was reproduced with the mock runtime (SR-02).

## Scenario 5 — State-changing operation requiring approval

For an in-scope active Engagement, a `POST` with
`OperationClass.STATE_CHANGING` returns `REQUIRE_APPROVAL`
(`policy.py:98-105`). The Engine maps this to `AWAITING_APPROVAL`, records an
execution row with no Evidence ID, and returns without calling the runtime
(`execution.py:60-81`).

This is a safe hold, not an implemented approval workflow. There is no
approval-request table, approval command, approver identity, expiry, or
consume-once operation. No code path currently releases the held request.
`DELETE`, `PUT`, `PATCH`, `TRACE`, and `CONNECT` are denied. A caller-supplied
`READ_ONLY` label plus `GET`/`HEAD` is not proof of read-only semantics (SR-13).

## Scenario 6 — Runtime failure

`ExecutionEngine.execute()` catches an exception raised by the runtime
(`execution.py:97-109`), serializes a synthetic runtime-error record, saves it
as `MOCK_EXECUTION_ERROR`, then records an `EXECUTION_ERROR` operation
(`execution.py:111-137`). The existing failure test verifies this path for a
mock exception (`source/tests/test_foundation.py:305-314`).

If `EvidenceStore.save()` or database registration itself fails after runtime
entry, that failure is not caught by the runtime-exception handler. The caller
gets an exception, and a durable execution row is not guaranteed (SR-04).
There is no asynchronous `RUNNING` state, checkpoint, or recovery mechanism.
No live or state-changing runtime exists to assess partial external effects.
