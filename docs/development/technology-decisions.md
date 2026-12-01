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
