# Zetsu Repository Cleanup Report

**Date:** 2026-12-19  
**Scope:** final release professionalization before the authorized Bug Bounty
launch, preserving history, normative architecture and accepted decisions.

## 1. Baseline inventory

At mission start (verified from Git and the working tree, not assumed from
history):

- Branch `main`, HEAD `b5367e822cd6a9e80a0b416c156506d945f996fe`, clean working
  tree, 0 behind / 27 ahead of `origin/main`, no release tags.
- 433 tracked files: production package under `src/research_core/`, 183 test
  modules plus labs/scripts, requirements/qualification documentation, and
  reproducible qualification JSON/Markdown artifacts.
- `reports/msrc-portal-submission.md` was **absent** from the working tree and
  tracked tree; it was not created, modified or deleted during this mission.
- Local ignored Python cache directories (`__pycache__/`) existed under `lab/`,
  `scripts/`, `src/` and `tests/`; no tracked cache, database, credential,
  evidence or secret-bearing artifact was present.
- The previous full regression baseline on the untouched working tree was
  verified: **2,733 tests OK (skipped=1)** (`scripts/run_tests.py`, 313 jobs,
  4 workers, 1206.059s). Its baseline log is kept outside Git as historical
  verification evidence only.

The repository was already structurally modular; stable source, test, lab,
script and packaging directories were not moved for cosmetic reasons.

## 2. Development-history archive

Created [`archive/development-history/`](../../archive/development-history/README.md)
with an index explaining contents, provenance, historical status, and how to
locate archived material. Normative architecture/decisions were not archived.

### Moved historical repository material (Git moves preserve history)

| Archived path | Original path | Reason |
|---|---|---|
| `archive/development-history/phase-reports/competitor-capability-acquisition-final-report.md` | `reports/` | Completed phase report; superseded by later qualification artifacts |
| `archive/development-history/phase-reports/operational-capability-completion-final-report.md` | `reports/` | Completed phase report |
| `archive/development-history/phase-reports/zetsu-complete-operational-capability-and-competitive-benchmark-report.md` | `reports/` | Completed phase report |
| `archive/development-history/phase-reports/zetsu-final-operational-readiness-report.md` | `reports/` | Superseded intermediate **NOT READY** verdict |
| `archive/development-history/phase-reports/competitive-reassessment-final-2026-12-19.md` | `docs/architecture/` | Historical competitive reassessment used to plan convergence work |
| `archive/development-history/superseded-documents/competitive-capability-matrix.md` | `docs/architecture/` | Earlier comparison matrix superseded by the active convergence ledger |
| `archive/development-history/development-notes/competitor-capability-convergence-progress.md` | `docs/architecture/` | Completed mission progress/restart note |

Active documentation references that pointed to these moves were updated so no
link or decision becomes silently inaccessible.

### Copied historical material from the project-planning workspace

These files were outside the tracked repository and are now preserved in the
archive with provenance recorded in its index; originals were left untouched:

| Archived path | Source |
|---|---|
| `archive/development-history/prompts/master-project-initialization-prompt.md` | Master initialization/build prompt from the project-planning workspace |
| `archive/development-history/planning/architecture-review-and-build-plan.md` | Early architecture review and build plan |
| `archive/development-history/planning/architecture-review-and-build-plan-update.md` | Progress addendum to the early build plan |
| `archive/development-history/development-notes/foundation-review/` | Selected explanatory/review documents (README, manifest, security limitations, execution flows, database/evidence notes, requirement overlay, project tree, test-run output) from the external foundation-review package |

The external foundation-review package's duplicate early source snapshots and
duplicate v0.7/v0.8 architecture copies were not imported: the authoritative
architecture copies are already preserved under `docs/architecture/` and the
v0.7/v0.8 originals in the planning workspace were verified byte-identical to
those repository copies (`cmp` exit 0 for both). Machine-local home/project path
prefixes in archived historical documents were normalized to
`<home>`/`<project-root>` for portability; no technical finding or decision was
altered.

## 3. Preserved normative and evidence material

The following remained active and discoverable (not archived or rewritten):

- `docs/ZETSU_v1.0_ARCHITECTURE.md` (current release-status note added at top to
  direct readers to current qualification evidence without rewriting preserved
  historical specification parts).
- `docs/architecture/v0.7_architecture.md`,
  `docs/architecture/v0.8_architecture_addendum.md`, ADR-010..ADR-014,
  `docs/development/technology-decisions.md` (ADR-001..ADR-009),
  `docs/architecture/decisions/phase0-ddr-review.md`,
  `docs/architecture/live-capability-design-and-review.md`.
- Machine-checked registry/audit inputs: requirement registry,
  feature-implementation matrix, phase10 ledger/CSV/component inventory,
  remaining-work analysis, final gap ledger, convergence ledger.
- Current reproducible qualification evidence: `reports/*.json`,
  `reports/vulnerability-coverage-matrix.md`, full-class/operational/convergence
  qualification reports, and the new `reports/opencode-plugin-qualification-results.json`
  and `reports/release-loopback-qualification.json`.
- All tests and controlled qualification labs (`tests/`, `lab/`); none were
  removed or weakened to reduce size.

A current-status note was also added at the top of
`docs/architecture/live-capability-design-and-review.md` to reconcile historical
snapshot counts with the current 42-class live matrix (30 read-only + 12
approval-bound) while preserving the reviewed controls and decision text.

## 4. Cleanup actions and files removed

- Removed only local ignored Python bytecode cache directories (`__pycache__/`)
  under `lab/`, `scripts/`, `src/` and `tests/`. No tracked file was deleted.
- Strengthened `.gitignore` for Node/plugin local dependency installs
  (`node_modules/`, `opencode-plugin/node_modules/`), build cache artifacts and
  duplicated tooling cache entries while retaining all reproducible
  qualification evidence in version control.
- Updated packaging metadata in `pyproject.toml` from the historical
  "mock-only foundation" identity to the release package `zetsu` version
  `1.0.0` with accurate description/readme, Python 3.12+ requirement and
  `cryptography>=42` dependency; updated `research_core.__version__` to match.
- `reports/` now contains current reproducible qualification/coverage artifacts
  only; historical phase reports live in the archive.

### Files removed

| Removed item | Reason |
|---|---|
| Ignored `**/__pycache__/` directories and `.pyc` files | Local Python caches; regenerated on demand and never source |
| None tracked | All historical tracked documents were preserved by archive move; no source, test, lab or decision record was deleted |

### Security/leak review

- Tracked-file secret scan found only intentional synthetic fixture patterns in
  `lab/precision_lab.py` and tests (for example `AKIAIOSFODNN7EXAMPLE` and
  private-key test markers); no real API keys, provider credentials, private
  keys, cookies, session secrets, local databases or evidence payloads are
  tracked.
- No `.env`, `.sqlite`, `.har`, `state.sqlite3`, `console-link.txt`, evidence
  directory, key file or runtime state was present in the outgoing tree.
- `.env.example` contains placeholders only.
- `reports/msrc-portal-submission.md` remains absent and untouched.

## 5. Final repository structure

The release keeps stable production directories in place and separates:

| Area | Location |
|---|---|
| Production source | `src/research_core/` |
| OpenCode integration | `opencode-plugin/` plus `src/research_core/opencode_integration.py`, `opencode_bridge.py`, CLI `opencode` commands |
| Tests | `tests/` |
| Controlled qualification labs | `lab/` |
| Entry points and release/qualification scripts | `scripts/` |
| Packaging/release metadata | `pyproject.toml`, `.env.example`, `.gitignore` |
| User documentation | `README.md`, `opencode-plugin/README.md`, `docs/README.md`, `docs/index.md` |
| Normative architecture/decisions | `docs/ZETSU_v1.0_ARCHITECTURE.md`, `docs/architecture/` (excluding archive), `docs/development/` |
| Historical archive | `archive/development-history/` with index |
| Reproducible qualification evidence | `reports/` |

## 6. Verification

After cleanup and integration:

- Documentation index/navigation/link tests and remaining-work documentation
  tests pass (see [final-release-certification.md](final-release-certification.md)
  for the final run details).
- Architecture registry check passes: 355 entries (20 complete / 334 partial / 1
  missing), no stale registry after moves.
- Class acceptance matrix check passes: 53 canonical, 53
  accepted-with-restrictions, 0 not accepted, 17 candidate dispositions.
- Full regression, release gate, controlled qualifications and clean-install
  checks were rerun after cleanup; results are recorded in
  [final-release-certification.md](final-release-certification.md).
- No history was rewritten or force-pushed; archive moves preserve file history
  through Git rename tracking.
