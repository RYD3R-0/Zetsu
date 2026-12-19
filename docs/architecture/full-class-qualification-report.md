# Zetsu Full 53-Class Operational Qualification Report

Generated: 2026-12-19T00:09:25Z
Delivery commit: `77c38e075a2f663d5f68d3d644fac98923c763c8` (`77c38e0`) on top of `255f53d`; no push performed.

## Executive Summary

**Verdict: FULL 53-CLASS CONTROLLED QUALIFICATION COMPLETE**

This qualification exercises all 53 canonical classes in controlled loopback labs. It does not replace the separate unfamiliar black-box discovery qualification or an authorized external-target benchmark.

- Canonical classes exercised: **53 / 53** (`{'LIVE_SWEEP_CONFIRMED': 42, 'SPECIALIZED_WORKFLOW_CONFIRMED': 11}`)
- 42-class live matrix: **42** classes, seeds **55/55**, controls tested **54/54**, controls confirmed **0**
- 11 specialized governed workflows: **11** classes, status `{'COMPLETED': 11}`
- Combined positive controls confirmed: **66/66**; negative-control confirmations: **0**
- Exact approvals created: **122**; approvals consumed: **121**
- Encrypted Evidence integrity: **2659/2659** verified; failures: **0**
- Multi-identity real-browser session check: **COMPLETED**
- Reliability soak: **OK** (2 cycle(s))
- Wall time: **195.864s**; child max RSS: 197624 KB
- Failures: **0**

## Methodology & Reproduction

Layer 1 runs the enabled 42 live classes through the real live pipeline (deep live recon → hypotheses → methodology live engine → policy gateway/permit/effect path → live-class executor → deterministic verifiers) against the 55-seed / 54-control precision lab. State-changing probes are sent only after exact operation-fingerprint approvals are decided between passes; approval reuse and missing approvals are enforced by the product path.

Layer 2 exercises the 11 specialized governed workflows through their real service/CLI entry points with positive and negative controls: AUTH-05 cookie session lifecycle, INJ-03 real Playwright DOM probe, INJ-10 real Playwright client-flow probe, SRF-02 approval-bound OAST XXE body, BRW-05 native loopback CL.TE parser pair, and BL-01..BL-06 governed scenario runner.

Layer 3 runs a real Playwright MCP two-identity session check and an optional local mock soak for multi-cycle reliability/growth measurement.

```bash
PYTHONPATH=src python3 scripts/run_full_class_qualification.py --soak-cycles 2
PYTHONPATH=src python3 -m unittest tests.test_precision_matrix tests.test_scenario_runner tests.test_session_lifecycle tests.test_request_smuggling_attempt tests.test_oast_body_probe tests.test_browser_dom_attempt tests.test_client_flow_attempt -v
```

## Live 42-Class Matrix

- Status: **COMPLETED**; duration: 157.092s; approval-loop passes: 6
- Seeds confirmed: **55/55**; controls tested: **54/54**; controls confirmed: **0**
- Attempt results: `{'BLOCKED_BY_POLICY': 96, 'INCONCLUSIVE': 200, 'NOT_SUPPORTED': 422, 'SUPPORTED': 55}`
- Approvals: `{'APPROVED': 1, 'CONSUMED': 95}`; effect authorisations: 0; operations: 2680 `{'READ_ONLY': 2585, 'STATE_CHANGING': 95}` `{'ALLOW': 2518, 'DENY': 162}` `{'BLOCKED_BY_POLICY': 162, 'COMPLETED': 2518}`
- Evidence: 2606/2606 verified, 0 failure(s)

| Subclass | Positive seed paths | Negative control paths | Seed confirmed | Control failures | Approval-bound |
| --- | --- | --- | --- | --- | --- |
| AUTH-01 | `/matrix/private/seed` | `/matrix/private/safe` | 1/1 | 0 | False |
| AUTH-02 | `/matrix/profile/email` | `/matrix/profile/email/safe` | 1/1 | 0 | True |
| AUTH-03 | `/matrix/recover/seed` | `/matrix/recover/safe` | 1/1 | 0 | True |
| AUTH-04 | `/matrix/account/mfa` | `/matrix/account/mfa/safe` | 1/1 | 0 | False |
| AUTH-06 | `/matrix/oauth/seed` | `/matrix/oauth/safe` | 1/1 | 0 | False |
| AUTH-07 | `/matrix/register/seed` | `/matrix/register/safe` | 1/1 | 0 | True |
| AZ-01 | `/matrix/orders/7001`, `/matrix/orders/7010`, `/matrix/files/6001` | `/matrix/orders/7011`, `/matrix/files/6011` | 3/3 | 0 | False |
| AZ-02 | `/admin/matrix-seed`, `/admin/matrix-seed-b` | `/admin/matrix-safe` | 2/2 | 0 | False |
| AZ-03 | `/matrix/profile/role` | `/matrix/profile/role/safe` | 1/1 | 0 | True |
| AZ-04 | `/matrix/orders/7001`, `/matrix/orders/7010`, `/matrix/files/6001` | `/matrix/orders/7011`, `/matrix/tenants/7211`, `/matrix/files/6011` | 3/3 | 0 | False |
| AZ-05 | `/matrix/profile/role` | `/matrix/profile/role/safe` | 1/1 | 0 | True |
| AZ-06 | `/matrix/orders/7001`, `/matrix/orders/7010`, `/matrix/files/6001` | `/matrix/orders/7011`, `/matrix/tenants/7211`, `/matrix/files/6011` | 3/3 | 0 | False |
| AZ-07 | `/matrix/orders/9001`, `/matrix/v2/orders/9001` | `/matrix/orders/9002`, `/matrix/v2/orders/9002` | 2/2 | 0 | False |
| BRW-01 | `/matrix/preferences/csrf` | `/matrix/preferences/csrf/safe` | 1/1 | 0 | True |
| BRW-02 | `/matrix/cors-seed` | `/matrix/cors-safe` | 1/1 | 0 | False |
| BRW-03 | `/matrix/settings/seed` | `/matrix/settings/safe` | 1/1 | 0 | False |
| BRW-04 | `/matrix/redirect-seed`, `/matrix/redirect-seed-b` | `/matrix/redirect-safe` | 2/2 | 0 | False |
| BRW-06 | `/matrix/doc/brw06` | `/matrix/doc/safe`, `/matrix/doc/safe-b` | 1/1 | 0 | False |
| BRW-07 | `/matrix/doc/brw07` | `/matrix/doc/safe` | 1/1 | 0 | False |
| BRW-08 | `/matrix/doc/brw08` | `/matrix/doc/safe` | 1/1 | 0 | False |
| BRW-09 | `/matrix/preferences/origin` | `/matrix/preferences/origin/safe` | 1/1 | 0 | True |
| INJ-01 | `/matrix/doc/inj09`, `/matrix/doc/inj09-b` | `/matrix/doc/safe`, `/matrix/doc/safe-b` | 2/2 | 0 | False |
| INJ-02 | `/matrix/comments/seed` | `/matrix/comments/safe` | 1/1 | 0 | True |
| INJ-04 | `/matrix/sqli/seed` | `/matrix/sqli/safe` | 1/1 | 0 | False |
| INJ-05 | `/matrix/doc/inj05` | `/matrix/doc/safe`, `/matrix/doc/safe-b` | 1/1 | 0 | False |
| INJ-06 | `/matrix/cmd/seed` | `/matrix/cmd/safe` | 1/1 | 0 | False |
| INJ-07 | `/matrix/doc/inj07` | `/matrix/doc/safe`, `/matrix/doc/safe-b` | 1/1 | 0 | False |
| INJ-08 | `/matrix/ldap/seed` | `/matrix/ldap/safe` | 1/1 | 0 | False |
| INJ-09 | `/matrix/doc/inj09`, `/matrix/doc/inj09-b` | `/matrix/doc/safe`, `/matrix/doc/safe-b` | 2/2 | 0 | False |
| MIS-01 | `/matrix/secrets/seed` | `/matrix/secrets/safe` | 1/1 | 0 | False |
| MIS-02 | `/matrix/debug/seed` | `/matrix/debug/safe` | 1/1 | 0 | False |
| MIS-03 | `/matrix/storage/seed` | `/matrix/storage/safe` | 1/1 | 0 | False |
| MIS-04 | `/matrix/doc/mis04`, `/matrix/doc/mis04-b`, `/matrix/settings/seed` | `/matrix/doc/safe`, `/matrix/doc/safe-b` | 3/3 | 0 | False |
| MIS-05 | `/matrix/backup-seed.sql` | `/matrix/backup-safe.sql` | 1/1 | 0 | False |
| MIS-06 | `/matrix/login/seed` | `/matrix/login/safe` | 1/1 | 0 | True |
| MIS-07 | `/matrix/profile/seed` | `/matrix/profile/safe` | 1/1 | 0 | False |
| SRF-01 | `/matrix/ssrf/seed` | `/matrix/ssrf/safe` | 1/1 | 0 | False |
| SRF-03 | `/matrix/file/seed` | `/matrix/file/safe` | 1/1 | 0 | False |
| SRF-04 | `/matrix/upload/seed` | `/matrix/upload/safe` | 1/1 | 0 | True |
| SRF-05 | `/matrix/files/6001` | `/matrix/files/6011` | 1/1 | 0 | False |
| SRF-06 | `/matrix/parser/seed` | `/matrix/parser/safe` | 1/1 | 0 | True |
| SRF-07 | `/matrix/deserialize/seed` | `/matrix/deserialize/safe` | 1/1 | 0 | True |

## Specialized 11-Class Workflows

| Subclass | Workflow | Positive verdict | Negative verdict | Approvals created/consumed | Evidence verified | Status |
| --- | --- | --- | --- | --- | --- | --- |
| AUTH-05 | GOVERNED_COOKIE_SESSION_LIFECYCLE | VULNERABLE | NOT_VULNERABLE | 4 / 4 | 10/10 | COMPLETED |
| BL-01 | GOVERNED_LOOPBACK_SCENARIO | VULNERABLE | NOT_VULNERABLE | 2 / 2 | 2/2 | COMPLETED |
| BL-02 | GOVERNED_LOOPBACK_SCENARIO | VULNERABLE | INCONCLUSIVE | 2 / 2 | 2/2 | COMPLETED |
| BL-03 | GOVERNED_LOOPBACK_SCENARIO | VULNERABLE | NOT_VULNERABLE | 4 / 4 | 4/4 | COMPLETED |
| BL-04 | GOVERNED_LOOPBACK_SCENARIO | VULNERABLE | NOT_VULNERABLE | 2 / 2 | 6/6 | COMPLETED |
| BL-05 | GOVERNED_LOOPBACK_SCENARIO | VULNERABLE | NOT_VULNERABLE | 4 / 4 | 4/4 | COMPLETED |
| BL-06 | GOVERNED_LOOPBACK_SCENARIO | VULNERABLE | INCONCLUSIVE | 4 / 4 | 4/4 | COMPLETED |
| BRW-05 | NATIVE_LOOPBACK_PARSER_PAIR | VULNERABLE | NOT_VULNERABLE | 2 / 2 | 4/4 | COMPLETED |
| INJ-03 | REAL_BROWSER_DOM_PROBE | VULNERABLE | NOT_VULNERABLE | 0 / 0 | 6/6 | COMPLETED |
| INJ-10 | REAL_BROWSER_CLIENT_FLOW_PROBE | VULNERABLE | NOT_VULNERABLE | 0 / 0 | 6/6 | COMPLETED |
| SRF-02 | APPROVAL_BOUND_OAST_XXE_BODY | VULNERABLE | NOT_VULNERABLE | 2 / 2 | 3/3 | COMPLETED |

## Combined 53-Class Coverage

| Class | Family | Name | Qualification status | Workflow source | Positive | Negative |
| --- | --- | --- | --- | --- | --- | --- |
| AUTH-01 | AUTH | Authentication bypass | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AUTH-02 | AUTH | Account takeover | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AUTH-03 | AUTH | Password reset/recovery flaw | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AUTH-04 | AUTH | MFA/2FA weakness | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AUTH-05 | AUTH | Session management flaw | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| AUTH-06 | AUTH | OAuth/OIDC flaw | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AUTH-07 | AUTH | Registration/lifecycle flaw | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AZ-01 | AZ | IDOR/BOLA | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 3/3 | 2/2 |
| AZ-02 | AZ | BFLA | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 2/2 | 1/1 |
| AZ-03 | AZ | Horizontal/vertical privilege escalation | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AZ-04 | AZ | Tenant isolation failure | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 3/3 | 3/3 |
| AZ-05 | AZ | Mass assignment/property authorization | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| AZ-06 | AZ | Object/function/property authorization | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 3/3 | 3/3 |
| AZ-07 | AZ | Cross-API authorization inconsistency | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 2/2 | 2/2 |
| INJ-01 | INJ | Reflected XSS | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 2/2 | 2/2 |
| INJ-02 | INJ | Stored XSS | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| INJ-03 | INJ | DOM XSS | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| INJ-04 | INJ | SQL injection | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| INJ-05 | INJ | NoSQL injection | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 2/2 |
| INJ-06 | INJ | OS command injection | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| INJ-07 | INJ | Server-side template injection | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 2/2 |
| INJ-08 | INJ | LDAP/XPath injection | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| INJ-09 | INJ | HTML injection | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 2/2 | 2/2 |
| INJ-10 | INJ | Client-side data-flow/DOM security | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| SRF-01 | SRF | SSRF | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| SRF-02 | SRF | XXE | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| SRF-03 | SRF | Path traversal | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| SRF-04 | SRF | Unsafe file upload | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| SRF-05 | SRF | File retrieval/ownership flaw | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| SRF-06 | SRF | File processing/parser flaw | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| SRF-07 | SRF | Insecure deserialization | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BRW-01 | BRW | CSRF | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BRW-02 | BRW | CORS misconfiguration | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BRW-03 | BRW | Clickjacking | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BRW-04 | BRW | Open redirect | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 2/2 | 1/1 |
| BRW-05 | BRW | HTTP request smuggling | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| BRW-06 | BRW | Host header vulnerability | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 2/2 |
| BRW-07 | BRW | Cache poisoning | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BRW-08 | BRW | Cache deception | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BRW-09 | BRW | Origin/Referer validation flaw | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| BL-01 | BL | Workflow bypass | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| BL-02 | BL | Price/quantity/transaction manipulation | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| BL-03 | BL | Race condition | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| BL-04 | BL | TOCTOU | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| BL-05 | BL | Replay/token reuse | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| BL-06 | BL | State-transition/multi-step authorization flaw | SPECIALIZED_WORKFLOW_CONFIRMED | specialized governed loopback workflow | 1/1 | 1/1 |
| MIS-01 | MIS | Sensitive information disclosure | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| MIS-02 | MIS | Debug/administrative exposure | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| MIS-03 | MIS | Insecure cloud/storage configuration | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| MIS-04 | MIS | Security header/browser policy weakness | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 3/3 | 2/2 |
| MIS-05 | MIS | Backup/sensitive file exposure | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| MIS-06 | MIS | Authentication/configuration mistake | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |
| MIS-07 | MIS | Caching/infrastructure misconfiguration | LIVE_SWEEP_CONFIRMED | 42-class live matrix (live stack + exact approval loop) | 1/1 | 1/1 |

## Multi-Identity Browser Session Evidence

- Status: **COMPLETED**; adapter: `real-browser-mcp`
- Identity `ops-alpha`: sees own **True**, sees other **False**
- Identity `ops-beta`: sees own **True**, sees other **False**

## Reliability Soak

- Status: **OK**; cycles: 2; duration: 19.186s
- Cycle 1: 9.661s, 9782284 bytes, 4412520 allocated, RSS 192012 KB, findings 10
- Cycle 2: 9.274s, 9831604 bytes, 4444080 allocated, RSS 192012 KB, findings 10

## Failures & Honest Scope Limits

- No qualification failures recorded in either layer.

This full-class qualification runs only against ephemeral loopback labs. External-target benchmarking and direct five-system competitor execution remain dependency- and authorization-gated (no authorized external target was supplied; competitor provider/LLM keys, Docker/graph stack, generated build assets and runtime credentials are not configured). Direct report submission and unrestricted active browser/DAST behavior remain intentional governance restrictions, not defects.

