# Playbook System (Phase 8)

The Playbook subsystem is implemented in `src/research_core/playbooks.py` and
integrated into `hunting.create_test_plan`.

## Sources

Nine approved source references are registered in `SOURCES`:

- OWASP WSTG
- PortSwigger Web Security Academy
- OWASP API Security Project
- IETF RFCs
- GraphQL Security Guidance
- MITRE CWE
- MITRE CAPEC
- OWASP ASVS
- OWASP Cheat Sheet Series

Registration records identity, publisher, URI, source type, quality,
verification state, and explicit `external_access = 0`. It does not claim that
the external content was fetched or reviewed. Local captured content can be
stored through `add_source_snapshot` with a SHA-256, version, section, retrieval
time, review state, and provenance. No external retrieval is performed in this
phase.

## Lifecycle

`DRAFT → PROPOSED → REVIEWED → APPROVED → DEPRECATED/SUPERSEDED`.

Only an `APPROVER` role can approve or deprecate. Only `APPROVED` versions are
returned by `trusted_versions()` and can be selected. Every transition is
recorded in `playbook_reviews`; versions are immutable and content-hashed.
Target-specific fields are rejected from global Playbooks.

## Test Plan translation

Approved selection guidance is converted by `playbook_plan_instructions` into:

- ordered plan steps with
  `authorization: POLICY_AND_EXECUTION_ENGINE_REQUIRED`;
- positive, negative, invalid, and false-positive acceptance conditions;
- Evidence requirements.

`hunting.create_test_plan` adds those steps to the Test Plan variations and
stores the complete translation under `coverage.playbook_plan`. It never grants
execution authority. The Policy Engine, Execution Engine, capability, broker,
and approval lifecycle remain mandatory.

## Quality checks

The registry validates taxonomy dimensions, source registration, local snapshot
hashes, target-data isolation, duplicate content, integrity, lifecycle roles,
and applicability. Source snapshots are separated from synthesized instructions.

## Current limitation

No external source content is fetched under Mock-Only. No Playbook is
auto-approved. The seed candidates remain draft/untrusted until a researcher
approves them. The integration test creates and approves a local synthetic
Playbook through the authorized lifecycle to prove the end-to-end translation.
