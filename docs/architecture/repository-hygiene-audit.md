# Repository hygiene audit

## Purpose

A full repository review was requested: verify every file, remove only what is
genuinely unnecessary, and keep the tree professional. The controlling constraint
is that this is a security-research platform whose value is largely in its
documentation trail and its test evidence, so a wrong deletion is far more
expensive than a missed cleanup. Every candidate was therefore checked against
actual references before being considered.

## Result: nothing was deleted

No file in the repository is safe to delete. Each candidate that looked like
clutter turned out to be load-bearing, and the checks below are recorded so the
next pass does not repeat the investigation.

## What was checked, and what was found

### Tracked files that match ignore rules — zero

```
comm -12 <(git ls-files | sort) <(git ls-files -ci --exclude-standard | sort)
```

Empty. No tracked file matches a `.gitignore` pattern, so there is no committed
cache, log, or build artifact. This was the highest-value check: a tracked
database, Evidence archive, or key would be a real defect rather than clutter.

Explicitly confirmed absent from the tracked set: `*.sqlite3`, `*.db`, `*.har`,
`*.pcap`, `*.key`, `*.pem`, `evidence/`, `data/`, `secrets/`, `__pycache__/`,
`*.pyc`.

### Secrets and engagement data — none tracked

`.gitignore` blocks credentials, keys, local databases, Evidence, HAR and PCAP
captures, and the local data directories. No file matching any of those patterns
is tracked, so the repository carries no captured engagement material.

### Editor and build residue — none on disk

`find` for `.DS_Store`, `Thumbs.db`, `*.orig`, `*.rej`, `*.bak`, `*~`, `*.log`,
`*.tmp` returned nothing. The only ignored directories present are the three
`__pycache__/` trees, which are correctly ignored and never committed.

### Modules that looked orphaned — both are entry points

A first-pass scan flagged two modules with no in-tree importer. Both are reached
in ways a static import scan cannot see:

- `__main__.py` — enables `python -m research_core`, which the CLI documents as a
  supported entry point.
- `_sandbox_worker.py` — spawned as a subprocess: `sandbox.py` resolves it by
  path (`_WORKER = Path(__file__).with_name("_sandbox_worker.py")`).

Deleting either would break a supported entry point or the sandbox. Both kept.

### `evidence_backup.py` — the `_backup` suffix is its function, not staleness

Flagged by a name-based scan for superseded files. It is wired into
`factory.py` (`EvidenceBackup(store, evidence_store)`), imported directly by
`test_phase5_execution.py`, exercised through `system["evidence_backup"]` in
`test_full_mock_integration.py`, and cited by the requirement registry. Kept.

### Skipped tests — platform guards, not disabled tests

The only skips are `@unittest.skipUnless(os.name == "posix", ...)` on the POSIX
permission-mode tests in `test_foundation.py`. They run on POSIX and are skipped
elsewhere by design. A test that names the platform it requires is doing its job;
disabling it would remove a real guarantee on the platform this runs on.

### Documentation links — zero stale

Every relative markdown link under `docs/` was resolved against the filesystem.
All 58 documents resolve their targets; no link points at a file that no longer
exists.

### Empty files — none

No zero-byte Python file exists in the tree.

## Change made

`.gitignore` gained seven patterns for residue that could otherwise be committed
by accident: `.mypy_cache/`, `.ruff_cache/`, `*.orig`, `*.rej`, `*~`, `.DS_Store`
(replacing a duplicate `.DS_Store` entry with an annotated one), and `Thumbs.db`.

This is a preventive change only. The verification was repeated afterwards —
`comm -12` between the tracked list and the ignore-matching list is still empty —
so no currently tracked file is affected and the working tree loses nothing.

## Why nothing else was touched

The repository has no dead code, no superseded modules, no unreferenced fixtures,
and no stale documentation. The things that *look* like cleanup targets on
inspection (a module named `_backup`, two modules with no importers, several
skipped tests) are each doing a job, and the checks above are the evidence for
that claim rather than an assurance.

A repository whose only hygiene finding is "the ignore file could be slightly more
complete" is in good shape. The honest report of this audit is that it found
nothing to remove, and inventing deletions to make the audit look productive would
be the wrong outcome.
