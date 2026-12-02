# ADR-013 — Phase 2 Authentication, REST, GraphQL, and Sensitive-Data Capabilities

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** ADR-010, ADR-011, ADR-012, v0.7 EA07/RA17/RW31, v0.8 EE09

## Decision

1. Add a deterministic local authentication and session domain with:
   - synthetic accounts, roles, tenants, and emails;
   - hashed synthetic credentials and MFA codes;
   - login, failed-login, account-state, and enumeration behavior;
   - password-reset initiation, token binding, expiry, reuse, and password reset;
   - MFA-required and MFA-bypass fixture behavior;
   - session creation, expiry, rotation/fixation behavior, logout, revocation,
     and concurrent sessions.
2. Raw credentials, MFA codes, session tokens, and reset tokens are never stored
   as plaintext at rest and are not placed in ordinary Evidence metadata or
   researcher views. Only hashes and redacted references are persisted.
3. REST and GraphQL are modeled as attack surfaces. Underlying weaknesses retain
   their taxonomy classes such as AZ-01, AZ-02, AZ-04, AZ-05, and AUTH-*.
4. Build deterministic REST and GraphQL runtimes sharing the same synthetic
   identity, session, role, tenant, ownership, file, and workflow services.
5. REST supports object-level, function-level, tenant, sensitive-field, and
   processing-result authorization scenarios. GraphQL supports object, function,
   property/mass-assignment, nested-path, depth/complexity, batching, and
   introspection scenarios.
6. GraphQL queries remain read-only despite using HTTP POST. A dedicated
   `OperationIntent.protocol = "GRAPHQL_QUERY"` and policy rule allow a
   semantically read-only POST query only at the `/graphql` path. The broker
   intent reconstruction and fingerprint include the protocol field.
7. Add class-specific Claim Scope builders for authentication, REST authorization,
   and GraphQL authorization. `owner_context`, actor/principal, tenant, object,
   function/property, auth stage, factors, tokens, and protocol dimensions are
   explicit and mapped to Evidence.
8. Authentication/API claims can produce class-specific Test Plans, independent
   verification, consequential findings, and exact subclass coverage.
9. The Orchestrator generates and executes read-only REST and GraphQL claims for
   the synthetic features. State-changing authentication/REST/GraphQL operations
   still require explicit operation-specific approval; no self-approval path is
   introduced.
10. Extend the sensitive-data analyzer with context-aware observations:
    - category and value hash only;
    - source/destination Evidence and context;
    - object owner versus requesting account;
    - conservative `OBSERVED_VALUE`, `OBSERVED_FLOW`, and
      `OBSERVED_EXPOSURE` statuses;
    - no raw value in observations, dashboards, or general-purpose contexts.
11. Preserve the existing sensitive-data Lead creation behavior as a compatibility
    path; contextual analysis is additional and Evidence-backed.
12. Coverage remains subclass-level and Evidence-backed. Authentication success,
    one REST endpoint, or one GraphQL resolver does not imply coverage of siblings
    or unrelated classes.

## Consequences

- Zetsu now has coherent synthetic authentication/session, REST, and GraphQL
  investigation slices rather than disconnected fixtures.
- Identity, role, tenant, and ownership authorization semantics are shared between
  REST and GraphQL where the underlying weakness is the same.
- GraphQL read-only query execution has an explicit policy/broker path and does not
  make arbitrary POST read-only.
- Sensitive-data observations are context-aware but remain observations, not
  confirmed vulnerabilities.
- Authentication and API state-changing execution remains approval-gated.
- No live identity provider, real GraphQL server, external parser, SSRF, XXE,
  deserialization, injection, or production capability is introduced.
