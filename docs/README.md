# Zetsu documentation

The documentation is intentionally small. Start with the two primary documents:

- [README.md](../README.md) — public overview, quick start, safety and status.
- [ARCHITECTURE.md](ARCHITECTURE.md) — the complete architecture reference:
  engines, authority model, live path, data model, console, testing, operations
  and roadmap.

## Preserved specifications, registry inputs and analyses

These files are retained because the requirement registry, tests or original
architecture-specification rule depend on them; they are not the primary
reading path. Some are machine-validated inputs, while others are preserved
analyses/specifications.

| File | Purpose |
|---|---|
| [architecture/v0.7_architecture.md](architecture/v0.7_architecture.md) | Original architecture specification (preserved) |
| [architecture/v0.8_architecture_addendum.md](architecture/v0.8_architecture_addendum.md) | Cumulative addendum (preserved) |
| [architecture/architecture-requirement-registry.json](architecture/architecture-requirement-registry.json) | Generated status of all 353 requirements |
| [architecture/feature-implementation-matrix.md](architecture/feature-implementation-matrix.md) | Requirement matrix used by the registry |
| [architecture/remaining-work-analysis.md](architecture/remaining-work-analysis.md) | Registry-derived remaining-work analysis |
| [architecture/adr/](architecture/adr/) | Implementation decision records |
| [architecture/live-capability-design-and-review.md](architecture/live-capability-design-and-review.md) | Reviewed live-capability design, controls and sign-off |
| [architecture/decisions/phase0-ddr-review.md](architecture/decisions/phase0-ddr-review.md) | Researcher decision review |
| [development/technology-decisions.md](development/technology-decisions.md) | Approved technology decisions |
| [architecture/phase10-requirement-ledger.md](architecture/phase10-requirement-ledger.md), [phase10-requirement-ledger.csv](architecture/phase10-requirement-ledger.csv), [phase10-component-inventory.md](architecture/phase10-component-inventory.md) | Inputs for the `scripts/phase10_audit.py` audit utility |
