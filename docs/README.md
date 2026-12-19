# Zetsu documentation index

Start with the primary Zetsu v1.0 documents:

- [../README.md](../README.md) — product overview, installation, OpenCode integration, CLI, onboarding, security model, limitations and testing.
- [ZETSU_v1.0_ARCHITECTURE.md](ZETSU_v1.0_ARCHITECTURE.md) — the single consolidated Zetsu v1.0 architecture reference: implemented system, preserved v0.7/v0.8 specifications, technology decisions and ADRs, researcher decisions, live safety review and reference ledgers.
- [ARCHITECTURE.md](ARCHITECTURE.md) — stable compatibility pointer to the consolidated v1.0 architecture file.
- [index.md](index.md) — compatibility documentation index pointing at this navigation and the current release/architecture references.

## Release certification and current qualifications

- [architecture/final-completion-matrix.md](architecture/final-completion-matrix.md) — final mission architecture-to-implementation matrix, specialist status matrix, newly closed gaps, competitor re-review and exact external dependencies; machine-readable companion in [reports/final-completion-matrix.json](../reports/final-completion-matrix.json).
- [architecture/final-completion-verification.md](architecture/final-completion-verification.md) — post-change verification commands, release gate, OpenCode/Dashboard qualification and Git/remote evidence for the final-completion mission.
- [architecture/final-release-certification.md](architecture/final-release-certification.md) — final release verdict, baseline/final repository state, operational/security/evidence/plugin qualification evidence and remaining limitations.
- [architecture/opencode-plugin-qualification.md](architecture/opencode-plugin-qualification.md) — clean-profile OpenCode plugin discovery, command/tool invocation, session binding, governance, model/provider and restart qualification.
- [architecture/opencode-primary-agent.md](architecture/opencode-primary-agent.md) — complete native OpenCode Primary Agent research workflow, tool reference, dashboard integration and qualification.
- [architecture/repository-cleanup-report.md](architecture/repository-cleanup-report.md) — repository inventory, development-history archive, cleanup actions and structural verification.
- [architecture/full-class-qualification-report.md](architecture/full-class-qualification-report.md) — controlled 53-class qualification (42-class live matrix + 11 specialized workflows).
- [architecture/operational-qualification-report.md](architecture/operational-qualification-report.md) — unfamiliar-application black-box operational qualification (two loopback applications).
- [architecture/capability-convergence-qualification-report.md](architecture/capability-convergence-qualification-report.md) — controlled-loopback qualification of converged capabilities (9/9 qualifiers).
- [architecture/specialist-agent-audit.md](architecture/specialist-agent-audit.md) — complete specialist/sub-agent inventory, implementation/runtime status, architecture assessment, defects and prioritized remediation; machine-readable results in [reports/specialist-agent-audit-results.json](../reports/specialist-agent-audit-results.json).
- [architecture/competitor-capability-convergence-ledger.md](architecture/competitor-capability-convergence-ledger.md) — authoritative convergence inventory, native decisions, statuses and remaining limits.
- [architecture/live-capability-design-and-review.md](architecture/live-capability-design-and-review.md) — reviewed live-capability design, controls and safety sign-off.

## Normative architecture, decisions and reference ledgers

These files are preserved, machine-checked sources also consolidated into
[ZETSU_v1.0_ARCHITECTURE.md](ZETSU_v1.0_ARCHITECTURE.md). They are not competing
primary reading paths.

| File | Purpose |
|---|---|
| [architecture/v0.7_architecture.md](architecture/v0.7_architecture.md) | Original cumulative architecture specification (preserved) |
| [architecture/v0.8_architecture_addendum.md](architecture/v0.8_architecture_addendum.md) | Cumulative execution/verification/orchestration addendum (preserved) |
| [architecture/architecture-requirement-registry.json](architecture/architecture-requirement-registry.json) | Generated status of all 355 requirements |
| [architecture/feature-implementation-matrix.md](architecture/feature-implementation-matrix.md) | Requirement matrix used by the registry |
| [architecture/remaining-work-analysis.md](architecture/remaining-work-analysis.md) | Registry-derived remaining-work analysis |
| [architecture/final-gap-closure-ledger.md](architecture/final-gap-closure-ledger.md) | Final subsystem/capability gap dispositions, integration map and blockers |
| [architecture/adr/](architecture/adr/) | Implementation decision records (ADR-010..ADR-014) |
| [architecture/live-capability-design-and-review.md](architecture/live-capability-design-and-review.md) | Reviewed live-capability design, controls and reviewer sign-off |
| [architecture/decisions/phase0-ddr-review.md](architecture/decisions/phase0-ddr-review.md) | Researcher decision review |
| [development/technology-decisions.md](development/technology-decisions.md) | Approved technology decisions (ADR-001..ADR-009) |
| [architecture/phase10-requirement-ledger.md](architecture/phase10-requirement-ledger.md), [phase10-requirement-ledger.csv](architecture/phase10-requirement-ledger.csv), [phase10-component-inventory.md](architecture/phase10-component-inventory.md) | Inputs for the `scripts/phase10_audit.py` audit utility |

## OpenCode integration and operational references

- [../opencode-plugin/README.md](../opencode-plugin/README.md) — native OpenCode plugin installation, commands, tools and security notes.
- [../reports/vulnerability-coverage-matrix.md](../reports/vulnerability-coverage-matrix.md) — canonical vulnerability coverage map and support states.
- [../archive/development-history/README.md](../archive/development-history/README.md) — indexed historical prompts, plans, phase reports and superseded documents (non-normative).
