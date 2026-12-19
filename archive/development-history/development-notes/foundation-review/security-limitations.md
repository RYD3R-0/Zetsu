# Security limitations

This document separates locally reproduced weaknesses from risks that cannot
be validated until a real transport or Agent exists. The detailed findings,
source references, and reproduction cases are in
`architecture/docs/security/implementation-security-review.md`.

## Confirmed in the current code or reproduced locally

- **Gateway is not structural (HIGH / pre-live blocker):** the CLI demo uses
  the Gateway, but `MockRuntime.execute()` is public and callable directly;
  `ExecutionEngine` accepts any runtime implementation. No live runtime exists.
- **Policy/dispatch race (HIGH / pre-live blocker):** a kill switch enabled
  after `authorize()` returned did not prevent the Engine from calling the
  mock runtime.
- **Scope normalization gaps (HIGH / pre-live blocker):** multiple trailing
  dots, an empty explicit port, malformed percent escapes, and double-encoded
  path segments were parsed as `IN_SCOPE` and `ALLOW` under the fixture rule.
- **Caller-asserted operation class (HIGH / pre-live blocker):** GET/HEAD plus
  `READ_ONLY` receives `ALLOW`; semantic read-only behavior is not established.
- **Evidence failure after runtime (HIGH / pre-live blocker):** a synthetic
  Evidence Store failure occurred after one runtime call; no execution row was
  persisted.
- **Evidence root path traversal (MEDIUM):** direct `EvidenceStore.save()` with
  `engagement_id="../escaped"` wrote a UUID artifact outside the Evidence root
  before SQLite rejected registration. The normal Engine path uses generated
  IDs, but the public storage API does not validate them.
- **Multiple active Engagements (MEDIUM):** two individually scoped
  Engagements were activated and both received policy `ALLOW`, contrary to
  strict one-active-Engagement focus.
- **Cross-Engagement Evidence relation (MEDIUM):** `Store.record_execution()`
  and current foreign keys accept an operation in B referencing Evidence in A.
- **Sensitive query value logging (MEDIUM):** a synthetic `?token=...` value
  appeared verbatim in `audit_events.details_json`.
- **Pre-existing permission gap (MEDIUM):** a pre-existing SQLite file with
  mode `0644` remained `0644` when opened by Store; existing directories are
  not checked.
- **Logical-only immutability (MEDIUM):** dropping an SQLite trigger and
  changing the stored evidence hash is possible for a database writer. Direct
  SQL can also change Engagement/scope rows without transition audit or policy
  version changes.
- **Approval and cancellation are incomplete (LOW):** state-changing POST is
  safely held with `AWAITING_APPROVAL`, but no approval record/consume workflow
  exists. Pause and kill switch gate subsequent policy checks; they do not
  cancel an in-flight runtime.

## Verified current restrictions

- No live HTTP client, Browser runtime, scanner, or socket-based external
  execution path is included in `source/src/research_core/`.
- The CLI demo calls only `MockRuntime`, which returns a fixed local fixture.
- The tested state-changing POST path returns `AWAITING_APPROVAL` and does not
  call the runtime.
- Policy denial paths exercised by tests do not reach the injected mock.
- The latest test run passed 18 tests; see `tests/test-run-output.txt`.

These statements apply to the code copied into this package, not to arbitrary
Python code added by a future integrator.

## Unverified or future-runtime risks

- No HTTP client/parser exists to compare with `parse_target_url`; actual
  proxy, DNS, IPv6, redirect, TLS, IDNA, browser, and subresource behavior
  cannot be assessed here.
- No Agent exists, so prompt-injection isolation, tool privilege, direct file
  access, and cross-Agent state access are untested.
- There is no asynchronous runtime, so in-flight cancellation, rate limits,
  concurrency, request timeouts, retries, and state-changing partial effects
  are untested.
- SQLite WAL/SHM file permissions were not verified across platforms, process
  umasks, and concurrent access modes.
- Current DB-file integrity assumes the local OS account/process is trusted;
  no protection against a local writer is established.

## Review blockers before external-effect capabilities

See the review report's “Mandatory foundational fixes” section. In summary:
structural egress isolation; atomic policy-to-dispatch binding; strict URL
canonicalization and operation classification; durable pre-dispatch operation
records; Evidence path confinement and same-Engagement constraints; one-active
Engagement enforcement; secret redaction and storage permission validation;
and a defined threat model for database/evidence tampering.

No limitations above were fixed during package preparation.
