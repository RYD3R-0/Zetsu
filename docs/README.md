# Zetsu documentation

The documentation is intentionally compact. Start with the primary Zetsu v1.0 documents:

- [README.md](../README.md) — public overview, quick start, dashboard, live path, safety and status.
- [ZETSU_v1.0_ARCHITECTURE.md](ZETSU_v1.0_ARCHITECTURE.md) — the single consolidated Zetsu v1.0 architecture reference: implemented system, original v0.7/v0.8 specifications, ADRs and technology decisions, researcher decisions, live safety review and reference ledgers.
- [ARCHITECTURE.md](ARCHITECTURE.md) — stable compatibility pointer to the consolidated v1.0 architecture file.
- [competitor-capability-acquisition-final-report.md](../reports/competitor-capability-acquisition-final-report.md) — four-project capability audit, integration work, benchmarks and verification results.
- [architecture/competitor-capability-convergence-ledger.md](architecture/competitor-capability-convergence-ledger.md) — exhaustive competitor capability inventory, native convergence decisions, statuses and remaining blockers.
- [architecture/competitor-capability-convergence-progress.md](architecture/competitor-capability-convergence-progress.md) — completed convergence batches, implementation commits, verification results and exact restart position.
- [architecture/capability-convergence-qualification-report.md](architecture/capability-convergence-qualification-report.md) — controlled-loopback practical qualification of converged capabilities (9/9 qualifiers plus black-box reference).

## Preserved specifications, registry inputs and analyses

These source files remain in the repository because the requirement registry, tests,
`scripts/architecture_registry.py` and `scripts/phase10_audit.py` validate their
paths, headings and line anchors. They are also consolidated into
[ZETSU_v1.0_ARCHITECTURE.md](ZETSU_v1.0_ARCHITECTURE.md).

| File | Purpose |
|---|---|
| [architecture/v0.7_architecture.md](architecture/v0.7_architecture.md) | Original cumulative architecture specification (preserved) |
| [architecture/v0.8_architecture_addendum.md](architecture/v0.8_architecture_addendum.md) | Cumulative execution/verification/orchestration addendum (preserved) |
| [architecture/architecture-requirement-registry.json](architecture/architecture-requirement-registry.json) | Generated status of all 353 requirements |
| [architecture/feature-implementation-matrix.md](architecture/feature-implementation-matrix.md) | Requirement matrix used by the registry |
| [architecture/remaining-work-analysis.md](architecture/remaining-work-analysis.md) | Registry-derived remaining-work analysis |
| [architecture/final-gap-closure-ledger.md](architecture/final-gap-closure-ledger.md) | Final subsystem/capability gap dispositions, integration map and blockers |
| [architecture/adr/](architecture/adr/) | Implementation decision records (ADR-010..ADR-014) |
| [architecture/live-capability-design-and-review.md](architecture/live-capability-design-and-review.md) | Reviewed live-capability design, controls and sign-off |
| [architecture/decisions/phase0-ddr-review.md](architecture/decisions/phase0-ddr-review.md) | Researcher decision review |
| [development/technology-decisions.md](development/technology-decisions.md) | Approved technology decisions (ADR-001..ADR-009) |
| [architecture/phase10-requirement-ledger.md](architecture/phase10-requirement-ledger.md), [phase10-requirement-ledger.csv](architecture/phase10-requirement-ledger.csv), [phase10-component-inventory.md](architecture/phase10-component-inventory.md) | Inputs for the `scripts/phase10_audit.py` audit utility |
