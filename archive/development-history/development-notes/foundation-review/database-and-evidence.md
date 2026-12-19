# Database and Evidence details

## Source and migration status

The complete current schema is embedded as `_SCHEMA` in
`source/src/research_core/store.py` (original:
`src/research_core/store.py:534-612`). There is **no standalone schema file,
migration directory, or schema-version table**. Initialization uses
`CREATE TABLE IF NOT EXISTS`, trigger creation, and an initial singleton
control row. This is not a versioned migration system.

## Complete current SQLite schema

The following is copied from the current `_SCHEMA` definition:

```sql
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS global_controls (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    kill_switch_active INTEGER NOT NULL CHECK (kill_switch_active IN (0, 1)),
    reason TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO global_controls
    (singleton_id, kill_switch_active, reason, updated_at)
VALUES (1, 0, 'Initial local-only state', '1970-01-01T00:00:00+00:00');

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    policy_approved INTEGER NOT NULL CHECK (policy_approved IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    rule_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    path_prefix TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    event_type TEXT NOT NULL,
    details_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    artifact_path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    evidence_type TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_operations (
    operation_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    requested_engagement_id TEXT NOT NULL,
    method TEXT NOT NULL,
    target_url TEXT NOT NULL,
    operation_class TEXT NOT NULL,
    execution_status TEXT NOT NULL,
    policy_outcome TEXT NOT NULL,
    decision_reason TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(evidence_id),
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_update
BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete
BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER IF NOT EXISTS operations_no_update
BEFORE UPDATE ON execution_operations BEGIN SELECT RAISE(ABORT, 'execution records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS operations_no_delete
BEFORE DELETE ON execution_operations BEGIN SELECT RAISE(ABORT, 'execution records are append-only'); END;
```

There are no explicit indexes.

## Relationships and constraints

- `scope_rules.engagement_id` → `engagements.engagement_id`.
- `audit_events.engagement_id` → `engagements.engagement_id`, nullable for
  system-level events such as kill-switch changes and unknown-ID denials.
- `evidence.engagement_id` → `engagements.engagement_id`.
- `execution_operations.engagement_id` → `engagements.engagement_id`, nullable
  for unknown requested IDs; `requested_engagement_id` is separately retained.
- `execution_operations.evidence_id` → `evidence.evidence_id`.
- SQLite foreign-key enforcement is enabled per Store connection at
  `store.py:39-43`.

The schema does **not** enforce that an operation and its linked Evidence share
the same Engagement. This mismatch was reproduced. There is also no FK from an
operation to its policy-decision audit event, and no policy snapshot FK or
hash. Direct SQL can update Engagement and scope rows without application
transition/audit logic.

## Transaction boundaries

`Store._connect()` opens a SQLite connection with foreign keys enabled and
commits on normal exit or rolls back on an exception (`store.py:38-50`).

- `create_engagement()`: inserts Engagement, initial scope rules, and creation
  audit event in one connection/transaction (`store.py:52-79`).
- `activate_engagement()` and lifecycle transitions: update Engagement and
  append an event in one transaction (`store.py:81-192`).
- `set_global_kill_switch()`: updates the singleton and writes a global audit
  event in one transaction (`store.py:213-248`).
- `record_policy_decision()`: a separate audit transaction
  (`store.py:300-317`).
- `EvidenceStore.save()`: writes and fsyncs a file first, then calls
  `register_evidence()` in a separate SQLite transaction (`store.py:477-513`,
  `store.py:368-403`).
- `ExecutionEngine.execute()`: calls the runtime before evidence registration,
  then calls `record_execution()` in another transaction
  (`execution.py:57-137`, `store.py:319-366`).

Consequences: Evidence file, Evidence row, operation row, and policy event do
not form a single atomic record. Failure after runtime invocation can leave
untracked or orphaned work. `fsync()` is called on the artifact file, but no
parent-directory fsync or crash-reconciliation journal is implemented.

## Artifact layout and handling

The CLI default data root is `~/.local/share/zetsu`; `--data-dir` can override
it. The demo does not place data under the project. Expected artifact layout:

```text
<data-dir>/
├── state.sqlite3
└── evidence/
    └── <engagement_id>/
        └── <evidence_id>.bin
```

SQLite WAL/SHM sidecars may be created while the database is in use. No local
database, Evidence artifact, or demo output is included in this package.

`EvidenceStore.save()` uses create-exclusive `os.open()` with requested
`0600` file mode and creates new directories with requested `0700` mode
(`store.py:472-495`). The database is chmodded to `0600` only when it did not
exist at Store initialization (`store.py:28-36`). Existing file/directory
permissions are not validated or corrected. The write path directly appends
the supplied Engagement ID before validation, so a traversal value can write
outside the Evidence root (SR-05).

## Hashing, verification, and immutability

- `EvidenceStore.save()` computes SHA-256 over the bytes written and stores the
  digest, length, path, type, metadata, and timestamp (`store.py:500-513`).
- `read_verified()` resolves the registered relative path, rejects absolute
  paths/`..` and resolved paths outside the root, reads bytes, and compares
  SHA-256 with the digest in SQLite (`store.py:515-531`).
- Ordinary SQL UPDATE/DELETE of `audit_events`, `evidence`, and
  `execution_operations` is blocked by triggers (`store.py:600-612`).
- No encryption, key management, signature, external hash anchor, database
  authorizer, or protected evidence service exists.

These are application-level integrity checks, **not tamper-proof storage**.
A process that can write the SQLite file can drop triggers and alter metadata;
if it can also alter the artifact and stored hash, the digest has no independent
trust anchor. Query strings are stored verbatim in policy audit details,
execution `target_url`, and mock raw exchange evidence. See SR-08 through SR-10
in the copied security review.
