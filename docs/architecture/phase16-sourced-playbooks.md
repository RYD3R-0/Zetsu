# Phase 16 — sourced playbooks, authorization slice, step records

This phase delivers three things: real playbooks grounded in verified public
methodology, one end-to-end vulnerability slice, and derived (not asserted)
playbook step records.

Verification: `set -o pipefail; ./scripts/test.sh` → **588 tests, exit 0**
(4,974 s). Exit status is the test process's.

## 1. Sourced playbooks (25)

### Where the content came from

Three public, commonly-trusted sources were used, and their pages were actually
retrieved during this phase:

| Source | Registry id | Licence / status | Citations |
|---|---|---|---|
| OWASP Web Security Testing Guide | `SRC-OWASP-WSTG` | OWASP flagship, CC BY-SA 4.0 | 25 |
| MITRE CWE | `SRC-MITRE-CWE` | Public weakness definitions | 19 |
| PortSwigger Web Security Academy | `SRC-PORTSWIGGER-ACADEMY` | Public education content | 8 |

The OWASP site is JavaScript-rendered, so the rendered pages did not yield body
text. The WSTG methodology was therefore read from the project's own repository
(`raw.githubusercontent.com/OWASP/wstg`), which is the authoritative source for
the same text. No excerpt was invented: each `SourceCitation.excerpt` is a short
faithful summary of the section that was retrieved.

### How provenance is enforced

`import_sourced_playbooks()`:

1. Seeds the registered sources (a citation to an unregistered source fails).
2. For every citation, stores a local snapshot of the cited section
   (`[REFERENCE] URL` + excerpt) with its SHA-256.
3. Binds each playbook's `sources` to those snapshot hashes before creation.

A playbook therefore cannot exist without captured provenance, and editing the
stored source text later breaks the binding. Tests assert these properties.

### What was created

**25 playbooks, all created as `DRAFT`** — a human `APPROVER` must review and
promote them. They are not auto-trusted and are not executable.

## 2. The 25 playbooks and their sources

| Playbook | Class(es) | Sources |
|---|---|---|
| `PB-WSTG-ATHZ-04-IDOR` | AZ-01, AZ-06 | WSTG-ATHZ-04; CWE-639 |
| `PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS` | AZ-02, AZ-03 | WSTG-ATHZ-02; CWE-863 |
| `PB-WSTG-ATHZ-03-PRIV-ESC` | AZ-03, AZ-04 | WSTG-ATHZ-03; CWE-269 |
| `PB-WSTG-INPV-04-SQLI` | INJ-04 | WSTG-INPV-05; CWE-89 |
| `PB-WSTG-INPV-01-REFLECTED-XSS` | INJ-01, INJ-09 | WSTG-INPV-01; PortSwigger XSS |
| `PB-WSTG-INPV-18-SSRF` | SRF-01 | WSTG-INPV-19; PortSwigger SSRF; CWE-918 |
| `PB-WSTG-INPV-17-SSTI` | INJ-07 | WSTG-INPV-18; PortSwigger SSTI |
| `PB-WSTG-INPV-22-DESERIALIZATION` | SRF-07 | WSTG-INPV-23; CWE-502 |
| `PB-WSTG-INPV-16-HOST-HEADER` | BRW-06 | WSTG-INPV-17; CWE-644 |
| `PB-WSTG-INPV-19-MASS-ASSIGNMENT` | AZ-05 | WSTG-INPV-20; CWE-915 |
| `PB-WSTG-INPV-21-PROTOTYPE-POLLUTION` | INJ-05, INJ-10 | WSTG-INPV-22; CWE-1321 |
| `PB-WSTG-INPV-11-CMDI` | INJ-06 | WSTG-INPV-12; CWE-78 |
| `PB-WSTG-INPV-05-LDAP` | INJ-08 | WSTG-INPV-06; CWE-90 |
| `PB-WSTG-CLNT-07-CORS` | BRW-02 | WSTG-CLNT-07; CWE-942 |
| `PB-WSTG-SESS-05-CSRF` | BRW-01 | WSTG-SESS-05; CWE-352 |
| `PB-WSTG-SESS-10-JWT` | AUTH-06, AUTH-01 | WSTG-SESS-10; PortSwigger JWT; CWE-347 |
| `PB-WSTG-CONFIG-14-CACHE-POISON` | BRW-07, BRW-08, MIS-07 | WSTG-CONFIG-14; PortSwigger cache poisoning |
| `PB-WSTG-CONFIG-03-BACKUP` | MIS-05, MIS-01 | WSTG-CONF-04; CWE-530 |
| `PB-WSTG-CONFIG-05-METHODS` | MIS-06, AZ-02 | WSTG-CONF-06; CWE-650 |
| `PB-WSTG-BUSLOGIC-06-WORKFLOW` | BL-01, BL-06 | WSTG-BUSL-06; CWE-841 |
| `PB-WSTG-ATHN-08-RESET` | AUTH-03, AUTH-02 | WSTG-ATHN-09; CWE-640 |
| `PB-WSTG-ATHN-10-MFA` | AUTH-04 | WSTG-ATHN-11; CWE-287 |
| `PB-WSTG-APIT-02-BOLA` | AZ-01, AZ-06, AZ-07 | WSTG-APIT-02; PortSwigger API testing |
| `PB-WSTG-GRAPHQL` | AZ-02, AZ-06, MIS-01 | WSTG-APIT-99; PortSwigger GraphQL |
| `PB-WSTG-ATHZ-05-OAUTH` | AUTH-06, AUTH-02 | WSTG-ATHZ-05; PortSwigger OAuth |

Plus the seven previously authored class drafts (`PB-AZ-04-TENANT-ISOLATION`,
`PB-AUTH-05-SESSION-LIFECYCLE`, `PB-INJ-01-REFLECTED-CONTEXT`,
`PB-BRW-02-CORS-CREDENTIALED-READ`, and the three original seeds).

Citation totals: **52** (25 WSTG, 19 CWE, 8 PortSwigger).

Each playbook has its own investigative steps, preconditions, positive/negative/
invalid conditions, false-positive checks, and stop conditions — not one template
renamed. A test asserts that no two playbooks share an identical methodology.

## 3. Authorization vertical slice (AZ-01)

`tests/test_authorization_slice.py` drives a real class through the whole system:

sourced playbook selection → hypothesis with precise claim scope → Test Plan with
playbook steps → baseline + alternate-context attempt → Execution Engine →
Evidence → conclusion → dashboard.

It asserts:

- the vulnerable variant records `SUPPORTED` with engagement-owned evidence;
- plan steps carry `POLICY_AND_EXECUTION_ENGINE_REQUIRED` and
  `execution_authorized: false`;
- a blocked attempt stays `UNRESOLVED`;
- the dashboard shows the attempt and a capability matrix with `live_capable: 0`;
- an approved sourced playbook is selected and its guidance is populated.

## 4. Playbook step records (derived, not asserted)

`src/research_core/playbook_steps.py` records what happened to each step:
`PERFORMED`, `NOT_EXECUTED`, `BLOCKED`, `FAILED`, `INCONCLUSIVE`.

A step is `PERFORMED` only when the attempt completed with a recorded execution
operation traceable through its evidence. A plan-only step is `NOT_EXECUTED`; a
policy-blocked attempt yields `BLOCKED`; an invalid attempt yields
`INCONCLUSIVE`. Records are persisted as a `PLAYBOOK_STEPS_EVALUATED` event.

## 5. Unknown-class playbook default removed (recap)

Already landed in Phase 15: an unmapped class publishes
`PLAYBOOK_NOT_APPLICABLE` and selects no playbook instead of defaulting to IDOR.

## 6. Verification

- `tests/test_sourced_playbooks.py` (8)
- `tests/test_authorization_slice.py` (6)
- `tests/test_playbook_steps.py` (4)
- Full suite: **588 tests, exit 0**

## 7. Still open

- All 25 sourced playbooks are `DRAFT`; review/approval is a human step.
- The 19 remaining taxonomy subclasses without a dedicated playbook are visible
  as gaps in `zetsu capability matrix`, not hidden.
- Server-side trusted-guidance resolution still relies on the registry binding
  rather than a fully independent re-fetch at plan time.
- No class is lab- or live-validated. `live_capable` remains 0 everywhere.
- Tool-authority/verification-snapshot/stop-reason findings from the earlier
  review are unchanged by this phase.
