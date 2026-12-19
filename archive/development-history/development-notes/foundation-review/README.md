# Zetsu Foundation Review Package

## Purpose and capture context

This package is an independent-review handoff of the current Zetsu foundation.
It preserves copies of the implementation, tests, architecture references, and
current technical documentation, plus generated explanatory materials about
execution flows, persistence, test coverage, and known limitations.

The package is located at:

`/home/ryder/Desktop/Zetsu/foundation-review/`

The project itself is at:

`/home/ryder/Desktop/Zetsu/Zetsu/`

These are siblings. The package is outside the Zetsu repository and was not
added to or pushed with that repository.

## Review scope

The current implementation is a local-only, mock-runtime foundation. It does
not include a live HTTP client, Browser runtime, scanner, Recon, Hunting, Agent
runtime, or external network execution. The review material does not imply
those components are implemented or safe.

The source and architecture copies under this package are preserved from the
project at capture time. Explanatory documents in this package are generated
for review and are clearly marked in `manifest.md`.

## Package guide

- `project-tree.txt` — tracked project tree; Git internals, Python caches,
  temporary artifacts, and local data are excluded.
- `architecture/docs/` — byte-for-byte copies of the project's current docs,
  including both cumulative architecture specifications.
- `architecture/requirement-status-overlay.md` — review-oriented status mapping
  using the requested status vocabulary and precise source/test references.
- `source/` — copies of the implementation, configuration, scripts, and tests
  at their project-relative paths.
- `tests/` — convenient copies of the test suite and runner plus the complete
  output from the latest successful test run.
- `execution-flows.md` — traces of the six requested runtime scenarios.
- `database-and-evidence.md` — schema, foreign keys, transactions, artifacts,
  hashing, and integrity limitations.
- `security-limitations.md` — confirmed findings separated from unverified or
  future-runtime risks.
- `manifest.md` — complete package inventory, original paths, and hashes for
  copied files.

## Reproduction and test instructions

From the project directory:

```bash
cd /home/ryder/Desktop/Zetsu/Zetsu
PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh
```

The latest successful run reported **18 tests passed**. Its complete captured
output is in `tests/test-run-output.txt`. Tests use temporary local fixtures;
they do not contact external targets.

The standard mock demo can be run with:

```bash
PYTHONPATH=src python3 -m research_core demo --data-dir /tmp/zetsu-demo
```

It uses a synthetic `.test` scope and `MockRuntime`; it does not send network
traffic. Do not treat its `ALLOW` result as authorization for a real host.

## Git state at capture

- Branch: `main`
- Commit: `bc3949c` (`Initialize reviewed mock-only foundation`)
- Working tree: clean at capture (ignored Python cache directories excluded)
- GitHub repository: private `https://github.com/RYD3R-0/Zetsu`

No commit, push, Git configuration, or implementation change was made while
assembling this external review package.
