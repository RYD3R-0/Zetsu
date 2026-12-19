# Zetsu development-history archive

This directory preserves historical development material that is no longer the
primary entry point for operating, installing, or maintaining Zetsu. Nothing
here is deleted history: documents were moved or copied from earlier project
phases, and the original commit history remains intact in Git.

**Normative material has not been archived.** The approved architecture,
consolidated v1.0 reference, requirement registry inputs, ADRs/DDRs, live
capability safety review, and current qualification evidence remain active:

- Active architecture and decisions: [`docs/ZETSU_v1.0_ARCHITECTURE.md`](../../docs/ZETSU_v1.0_ARCHITECTURE.md), [`docs/architecture/`](../../docs/architecture/), [`docs/development/`](../../docs/development/)
- Current documentation index: [`docs/README.md`](../../docs/README.md)
- Current release and qualification evidence: [`reports/`](../../reports/), [`docs/architecture/final-release-certification.md`](../../docs/architecture/final-release-certification.md)
- Repository cleanup details: [`docs/architecture/repository-cleanup-report.md`](../../docs/architecture/repository-cleanup-report.md)

## Contents

| Path | Historical material | Original location / provenance | Status |
|---|---|---|---|
| `prompts/master-project-initialization-prompt.md` | Original master project initialization and implementation prompt (v0.7/v0.8 build phase) | Copied from the project-planning workspace (`Desktop/Zetsu/prompt`) | Superseded by `AGENTS.md`, the architecture reference, and the current README |
| `planning/architecture-review-and-build-plan.md` | Early architecture review and build plan for the mock-only foundation | Copied from `Desktop/Zetsu/Zetsu-build-plan/` | Completed/superseded planning document |
| `planning/architecture-review-and-build-plan-update.md` | Progress addendum to the early build plan after Phase 12–14 | Copied from the OpenCode plan directory | Superseded historical review |
| `phase-reports/competitor-capability-acquisition-final-report.md` | Phase report: four-project capability audit and integration benchmark | Moved from `reports/` | Historical evidence; quantitative conclusions superseded by later qualification reports |
| `phase-reports/operational-capability-completion-final-report.md` | Phase report: vulnerability coverage and operational capability completion | Moved from `reports/` | Historical evidence; superseded by the final gap ledger and current qualification artifacts |
| `phase-reports/zetsu-complete-operational-capability-and-competitive-benchmark-report.md` | Phase report: capability coverage and competitive benchmark | Moved from `reports/` | Historical evidence |
| `phase-reports/zetsu-final-operational-readiness-report.md` | Phase report with the earlier **NOT READY** verdict at an intermediate commit | Moved from `reports/` | Superseded historical verdict; see the current final release certification |
| `phase-reports/competitive-reassessment-final-2026-12-19.md` | Post-completion competitive reassessment and prioritization | Moved from `docs/architecture/` | Historical analysis used to plan convergence work |
| `superseded-documents/competitive-capability-matrix.md` | Earlier four-repository comparison matrix | Moved from `docs/architecture/` | Superseded by the active convergence ledger and qualification artifacts |
| `development-notes/competitor-capability-convergence-progress.md` | Convergence mission progress, batch notes and restart position | Moved from `docs/architecture/` | Completed historical mission note |
| `development-notes/foundation-review/` | Selected explanatory documents from the early foundation review package (README, manifest, security limitations, execution flows, database/evidence notes, requirement overlay, test-run output) | Copied from the external `foundation-review` sibling package | Historical review at early commit `bc3949c`; duplicate source snapshots and duplicate architecture copies were not imported |

## Provenance and reading guidance

- The v0.7 and v0.8 architecture originals were verified byte-identical to the
  copies preserved in `docs/architecture/v0.7_architecture.md` and
  `docs/architecture/v0.8_architecture_addendum.md`; they were therefore not
  duplicated here. The consolidated reference remains
  `docs/ZETSU_v1.0_ARCHITECTURE.md`.
- The historical phase reports describe repository states and test counts at
  their generation commits. They are not current installation instructions and
  should not be used to infer current support counts or readiness.
- The current OpenCode integration qualification, release certification and
  cleanup report live under `docs/architecture/` and supersede any historical
  status claims in this archive.
- Path references inside archived documents reflect the time they were written;
  where a document names an old `reports/` or `docs/architecture/` path, use this
  index to locate its archived copy. Machine-local home/project prefixes in the
  archived documents were normalized to `<home>`/`<project-root>` for portability
  without changing any technical finding or decision.
