# Technology decisions

## ADR-001: Python 3.12 modular monolith with SQLite

- **Status:** Accepted for the reversible first slice.
- **Context:** The environment has Python 3.12 and Git. The project needs
  deterministic policy logic, local persistence, testability, and low setup
  cost before any complex Agent or browser integration.
- **Decision:** Use Python 3.12, standard-library `sqlite3`, and
  `unittest`. Organize core responsibilities as modules in one process.
- **Alternatives:** Node/TypeScript would align with browser tooling but adds
  dependency/setup choices before the browser boundary is designed. A server
  framework and external database are unnecessary for this CLI-only slice.
- **Trade-offs:** SQLite is simple and durable locally, but does not yet solve
  concurrency, encryption, multi-user access, or full-text/semantic retrieval.
- **Execution:** Only a synchronous mock runtime is included. No live HTTP or
  browser runtime has been selected.
- **Open:** Later dashboard, Browser Runtime, evidence encryption/key
  management, concurrency, and OpenCode contracts need separate decisions.

## Initial stack summary

- **Language:** Python 3.12.
- **Application shape:** Modular monolith and researcher-invoked CLI; no server
  framework in this slice.
- **Persistence:** Python standard-library `sqlite3`.
- **Raw artifact storage:** Separate local files under the configured data
  directory, with SHA-256 metadata and restrictive file modes.
- **Task/event coordination:** Synchronous execution and append-only SQLite
  audit events; no background queue or broker yet.
- **HTTP/browser execution:** None. A future adapter must not be added until
  the gateway, redirect/DNS checks, browser mediation, approval semantics,
  limits, and bypass tests are designed.
- **Testing:** Standard-library `unittest`.
- **OpenCode:** Keep the core provider/runtime agnostic. A future adapter may
  translate structured task inputs and outputs to OpenCode, but must not own
  policy or gain an execution path around the centralized engine. No OpenCode
  integration is implemented in this slice.

## ADR-002: Mock-only execution boundary

- **Status:** Accepted for the first slice.
- **Decision:** The first executable path returns synthetic responses only.
  All calls still traverse the policy gateway, demonstrating ordering and
  audit/evidence handling without contacting a real system.
- **Reason:** Authorization enforcement and evidence foundations must precede
  live testing; detailed production gateway design remains open.
- **Reversibility:** High for the mock adapter; any external adapter requires
  a separate security review and decision.

## ADR-003: Local SQLite state and separate artifact directory

- **Status:** Accepted for the first slice.
- **Decision:** Keep SQLite state and evidence under a configurable local data
  directory outside the source tree. Store raw artifacts in create-only files
  with restrictive permissions and SHA-256 references.
- **Limitations:** This is not encryption or a complete secret vault.

## ADR-004: Serialize Engagement activation

- **Status:** Accepted implementation detail for approved STF01.
- **Decision:** Acquire a SQLite `BEGIN IMMEDIATE` transaction before
  activation or resumption to `ACTIVE`; reject the transition when another
  active Engagement exists. Also fail closed in policy evaluation unless
  exactly one Engagement is active.
- **Reason:** Sequential checks alone allow competing activations to observe
  the same pre-activation state. SQLite writer serialization makes the
  application activation path deterministic without adding a database
  migration.
- **Limitations:** Raw SQL can still modify lifecycle rows; policy evaluation
  blocks the inconsistent multiple-active state, but SQLite has no partial
  unique index. This is not protection against a local database writer.
- **Reversibility:** High. A partial unique index can be considered after a
  migration/recovery policy for existing inconsistent databases is approved.

## ADR-005: Reject ambiguous URL representations

- **Status:** Accepted implementation detail under fail-closed authorization.
- **Decision:** Reject multiple trailing dots, explicit empty ports, empty
  query/fragment delimiters, raw whitespace/control characters, malformed
  percent escapes, nested path percent encodings, encoded path separators,
  and dot segments. Preserve one trailing DNS root dot as normalization.
- **Reason:** The prototype does not have a selected HTTP/browser transport
  whose URL canonicalization can be proven equivalent. Conservative rejection
  avoids widening authorization on ambiguous input.
- **Limitations:** This is not a complete URL/IDNA/DNS canonicalization
  contract and has not been differential-tested against a live transport.
  Wildcard, DNS, IP/CIDR, and redirect semantics remain open.
- **Reversibility:** High.

## ADR-006: Validate Evidence ownership and directory confinement in Store API

- **Status:** Accepted implementation hardening under EA02/DA06.
- **Decision:** Evidence writes require a canonical UUID for an existing
  Engagement, reject a symlinked Engagement artifact directory, and verify
  directory resolution remains beneath the Evidence root. Execution records
  reject Evidence from another Engagement within the Store transaction.
- **Reason:** These checks enforce provenance and storage boundaries at the
  shared persistence API rather than relying only on the current Engine
  call-site.
- **Limitations:** The relationship is checked in application code, not by a
  composite SQLite foreign key. A local database writer can bypass it.
- **Reversibility:** High; a future schema migration may add a composite
  database constraint.

## ADR-007: Fail closed on permissive existing POSIX data paths

- **Status:** Accepted implementation detail for the local Evidence/data
  confidentiality baseline.
- **Decision:** On POSIX, validate that the SQLite parent directory, existing
  database file, Evidence root, and Engagement artifact directory grant no
  group/other access and provide required owner access. Newly created database
  and artifact paths keep their restricted modes. Do not silently chmod or
  change ownership of existing paths.
- **Reason:** The previous behavior left an existing `0644` database or
  `0755` data directory untouched.
- **Limitations:** Non-POSIX permission semantics are not enforced by this
  check. This does not provide encryption, protection from the owning OS
  account, or independent WAL/SHM access control beyond their private parent
  directory.
- **Reversibility:** High; researchers can secure existing paths and retry.

## ADR-008: Append-only Execution Operation lifecycle events

- **Status:** Approved by the researcher for a mock-only foundation lifecycle.
- **Decision:** Preserve `execution_operations` as an immutable operation
  intent/initial-state row and append lifecycle changes to
  `execution_operation_events`. The current state is derived from the latest
  sequence. Persist `PREPARED` and then `STARTED` before calling the runtime.
  Persist final status and Evidence reference in a later append-only event.
- **Migration:** Add the event table and an index without rewriting legacy
  operation rows; seed one event from each legacy row's existing status and
  Evidence ID. Use SQLite `PRAGMA user_version = 2`; fail closed if a v2
  operation is missing its lifecycle history.
- **Reason:** The runtime must not be entered before a durable operation record
  exists; status history should remain reconstructible without mutating the
  operation intent.
- **Limitations:** A database/storage failure after runtime entry can still
  leave the last durable state as `STARTED`. Evidence persistence failure is
  recorded as `EVIDENCE_CAPTURE_FAILED` when the state store remains available.
  This does not resolve the policy-to-dispatch race or create a live-runtime
  authorization boundary.
- **Reversibility:** Moderate; additive table and migration preserve existing
  operation rows.

## ADR-009: Minimize URL details in ordinary operation metadata

- **Status:** Accepted implementation detail under EA02/EA07 redacted-view
  requirements.
- **Decision:** Policy audit events and execution-operation rows store only a
  normalized destination origin plus a redaction marker; they omit path,
  query, and free-form purpose text. The operation-history CLI omits raw URLs.
  Complete URLs remain in Raw Evidence for allowed mock exchanges.
- **Reason:** URL paths and query parameters can contain reset tokens, session
  material, or other sensitive values. Ordinary audit metadata should not
  duplicate them.
- **Limitations:** Raw Evidence is still plaintext in local owner-only files;
  no encryption, key management, protected Evidence viewer, or complete
  sensitive-data classifier exists. Blocked requests retain only minimized
  destination metadata.
- **Reversibility:** High.
