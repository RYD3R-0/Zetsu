# Zetsu

Zetsu is a local-first foundation for an evidence-driven Web Bug Bounty
research system. This repository currently contains only a **mock-only
foundation slice**: persisted engagement and exact-origin scope records,
fail-closed policy decisions, a mandatory in-process policy gateway, a mock
execution runtime, append-only audit records, and hash-checked evidence files.

**It does not send network requests, crawl targets, scan assets, or perform
security tests against live systems.** A policy `ALLOW` in this slice only
permits execution against the bundled mock runtime; it is not authorization to
contact a real destination.

## Requirements

- Python 3.12+
- Git

The first slice uses only Python's standard library at runtime.

## Run the tests

```bash
./scripts/test.sh
```

## Run the local demonstration

```bash
PYTHONPATH=src python -m research_core demo --data-dir /tmp/zetsu-demo
```

The demonstration creates a synthetic engagement and scope rule, then routes a
mock `GET` operation through the policy gateway. It makes no external network
connection. The selected data directory contains local SQLite state and
mock-evidence files; do not point it at a Git-tracked location.

## Local engagement controls

The CLI can also create a **draft** with an exact-origin scope rule, inspect
engagements, and manage lifecycle/kill-switch state. These commands do not
perform target requests:

```bash
PYTHONPATH=src python -m research_core engagement create \
  --name "Local review" \
  --scope-origin "https://app.example.test" \
  --source-reference "researcher-reviewed program scope" \
  --data-dir /tmp/zetsu-local

PYTHONPATH=src python -m research_core engagement list --data-dir /tmp/zetsu-local
PYTHONPATH=src python -m research_core control status --data-dir /tmp/zetsu-local
```

Activation is an explicit, engagement-bound confirmation and should only be
used after reviewing the actual program scope. In this prototype, activation
still enables only the mock runtime.

## Current limitations

- Exact-origin allow rules only; wildcard, IP/CIDR, exclusions, path
  canonicalization policy, DNS/IP validation, and program-rule parsing remain
  open design work.
- There is no live HTTP, browser, tool, or script runtime.
- The gateway is an application-level mock boundary, not an OS/network sandbox.
- Approval requests are classified but cannot be approved or executed.
- Evidence file permissions and hashes provide a local foundation, not
  encryption, key management, backup, or a complete secret vault.
- No Agents, autonomous recon/hunting, dashboard, report generation, or
  external model-provider integration are implemented.

See `docs/implementation-status.md`, `docs/architecture/open-design-decisions.md`,
and `docs/security/execution-security-boundaries.md` for details.

## Project layout

```text
src/research_core/  Core domain, persistence, policy, execution, and CLI
tests/              Deterministic local tests
docs/               Architecture references, security and development records
scripts/            Reproducible local developer commands
```

Architecture sources are copied unchanged to `docs/architecture/`. Their
original parent-directory files are not modified.
