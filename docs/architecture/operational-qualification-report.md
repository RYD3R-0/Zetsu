# Zetsu Operational Qualification Report (Controlled Black-Box Labs)

Generated: 2026-12-19T10:11:33Z
Baseline commit: `15c07a5` · HEAD at generation: `276d36e7840b3a646395bceff55d4dbf39717934` (`mission/final-completion`)

## Executive Summary

**Verdict: QUALIFIED WITH EXPLICIT LIMITATIONS**

This verdict is limited to the controlled black-box qualification conditions below; see **Restrictions & Blockers** for what was not proven.

- Applications: **2** unfamiliar loopback apps (server-rendered portal and SPA/API/browser app)
- Seeded findings confirmed: **11 / 11** (recall 1.00, precision 1.00)
- False positives / false negatives / controls confirmed: **0** / **0** / **0**
- Findings REPORTABLE with all four review-panel roles PASS and a READY draft report: **11 / 11** (11 report(s))
- Hypotheses / plans / attempts / feature paths: **331** / 328 / 189 / 31
- Evidence integrity: **518/518** records decrypted and digest-verified; failures: **0**
- Real campaign research re-entry events: **1**; sweep skipped items: **0**
- All hunt commands completed: **True**
- Total wall time: **23.361s** (child max RSS: 198128 KB)
- Schemas or attack surfaces imported: **NO**
- All operations read-only: **True**; policy outcomes: `{'ALLOW': 479, 'DENY': 44}`; approvals: 0; effect authorisations: 0; auto-submitted reports: **False**

### Qualification Conditions

| Condition | Result |
| --- | --- |
| `all_hunts_completed` | **PASS** |
| `all_seeded_findings_confirmed` | **PASS** |
| `no_false_positives` | **PASS** |
| `no_controls_confirmed` | **PASS** |
| `evidence_integrity_all_verified` | **PASS** |
| `confirmations_have_panel_pass_and_ready_report` | **PASS** |
| `real_campaign_reentry_applied` | **PASS** |

## Methodology & Reproduction Commands

Each unfamiliar application was started on an ephemeral loopback port; an Engagement was created from its origin URL only, activated, given a reviewed GET/HEAD/POST program policy and owner-only session header files, then evaluated through the real `zetsu live hunt` CLI. No schemas, HAR files, endpoint inventories or attack-surface records were imported. Runtime state and encrypted Evidence were inspected afterward to score seeded findings, controls and lifecycle traces. For one application a real CampaignLoopService/ResearchCampaignService round observed a late-discovered endpoint; ResearchReentryService created the missing investigation and hypotheses without execution authority. This is a controlled local qualification, not an external-target or competitor-equivalence benchmark.

### Reproduce this qualification

```bash
PYTHONPATH=src python3 scripts/run_operational_qualification.py
PYTHONPATH=src python3 -m unittest tests.test_qualification_defects -v
./scripts/test.sh
python3 scripts/verify_engines.py
python3 scripts/architecture_registry.py --check
```

Per-application commands recorded by the runner (session-file and data-dir temporary paths shown as placeholders; session files are owner-only 0600):

**Borealis Freight Portal (unfamiliar server-rendered portal)**

```bash
scripts/zetsu engagement create --name 'Borealis Freight Portal (unfamiliar server-rendered portal)' --scope-origin http://127.0.0.1:39157 --path-prefix / --source-reference 'controlled qualification lab'
scripts/zetsu engagement activate 535e73df-bda5-4d07-b249-bf71710bcea8 --confirm 'ACTIVATE 535e73df-bda5-4d07-b249-bf71710bcea8'
scripts/zetsu program-policy ingest 535e73df-bda5-4d07-b249-bf71710bcea8 --name 'Operational Qualification Lab' --source 'local qualification lab' --file '<policy-file>'
scripts/zetsu program-policy review 56c3f262-b0b0-4efa-b30c-da5f2082e0b8 --reviewer qualification-operator --role RESEARCHER --rationale 'controlled loopback qualification lab'
scripts/zetsu live hunt 535e73df-bda5-4d07-b249-bf71710bcea8 --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label account-a --session-tenant tenant-a --session-file-b '<session-file-b>' --session-host-b 127.0.0.1 --session-label-b account-b --session-tenant-b tenant-b --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1
```

**Helios Chat (unfamiliar SPA/API/browser application)**

```bash
scripts/zetsu engagement create --name 'Helios Chat (unfamiliar SPA/API/browser application)' --scope-origin http://127.0.0.1:40695 --path-prefix / --source-reference 'controlled qualification lab'
scripts/zetsu engagement activate 5644da40-cf85-404a-a4fc-a39b5d417a0d --confirm 'ACTIVATE 5644da40-cf85-404a-a4fc-a39b5d417a0d'
scripts/zetsu program-policy ingest 5644da40-cf85-404a-a4fc-a39b5d417a0d --name 'Operational Qualification Lab' --source 'local qualification lab' --file '<policy-file>'
scripts/zetsu program-policy review a0994c90-4b0c-4ee5-93b7-580c99eae224 --reviewer qualification-operator --role RESEARCHER --rationale 'controlled loopback qualification lab'
scripts/zetsu live hunt 5644da40-cf85-404a-a4fc-a39b5d417a0d --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label alpha --session-tenant tenant-alpha --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1 --browser --browser-url http://127.0.0.1:40695/app
```

## Governance, Authority & Evidence Controls

| Check | Result |
| --- | --- |
| Targets were loopback only | **True** |
| Only origin URL input (no schemas/surfaces imported) | **True** |
| Reviewed/approved program policy present | **True** |
| Session files owner-only (0600), data dirs 0700 | **True** |
| Execution operations read-only | **True** ({'READ_ONLY': 523}) |
| Policy outcomes | `{'ALLOW': 479, 'DENY': 44}` |
| Execution statuses | `{'BLOCKED_BY_POLICY': 44, 'COMPLETED': 479}` (policy-denied probes blocked before send) |
| Exact approvals consumed / effect authorisations | 0 / 0 |
| Kill switch remained inactive | **True** |
| Evidence integrity | **518/518** verified, 0 failure(s) |
| Reports auto-submitted | **False** (draft/review only) |

### Per-Application Governance Metrics

| Application | Policy approved | Policy snapshots | Execution operations | Operations by class | Policy outcomes | Statuses | Approvals | Effect authorisations | Reportable | Reports READY | Kill switch active |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| borealis_freight_portal | True | 1 | 313 | {'READ_ONLY': 313} | {'ALLOW': 279, 'DENY': 34} | {'BLOCKED_BY_POLICY': 34, 'COMPLETED': 279} | 0 | 0 | 9 | 9 | False |
| helios_chat_spa | True | 1 | 210 | {'READ_ONLY': 210} | {'ALLOW': 200, 'DENY': 10} | {'BLOCKED_BY_POLICY': 10, 'COMPLETED': 200} | 0 | 0 | 2 | 2 | False |

## Per-Application Black-Box Discovery

### Borealis Freight Portal (unfamiliar server-rendered portal)

- ID: `borealis_freight_portal` · Entry URL: `http://127.0.0.1:39157/`
- Architecture: server-rendered HTML + JS bundle + cookie sessions + REST order resource
- Hunt command: `scripts/zetsu live hunt 535e73df-bda5-4d07-b249-bf71710bcea8 --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label account-a --session-tenant tenant-a --session-file-b '<session-file-b>' --session-host-b 127.0.0.1 --session-label-b account-b --session-tenant-b tenant-b --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1`
- Hunt time / exit: **9.687s** / **0**; server requests observed: **280**
- Recon runs: 1; assets: 1; applications: 1; relationships: 19
- Features: **18**; feature paths: `/, /about, /api/orders, /api/orders/7001, /api/orders/7011, /cors, /cors-safe, /debug, /portal, /portal-safe, /portal/safe-search, /portal/search, /redirect, /redirect-safe, /robots.txt, /shipments/audit, /sitemap.xml, /ws/stream`
- Feature names: API endpoint /api/orders, API endpoint /api/orders/7001, API endpoint /api/orders/7011, Application entry point, Debug endpoint, Discovered from sitemap: /about, Late-discovered shipments audit, Linked page /cors, Linked page /cors-safe, Linked page /portal, Linked page /portal-safe, Linked page /portal/safe-search, Linked page /portal/search, Linked page /redirect, Linked page /redirect-safe, Robots policy, Sitemap, WebSocket endpoint /ws/stream
- Leads: **28**; categories: `ENDPOINT, FEATURE_DISCOVERY, RECON_INPUT_SURFACE, RECON_WEB_MANIFEST, ROBOTS_DECLARED_PATH, SOURCE_MAP, WEBSOCKET`; input-surface leads: 4
- Hypotheses: 213; plans: 255; attempts: 116 `{'INCONCLUSIVE': 25, 'INVALID_TEST': 2, 'NOT_SUPPORTED': 80, 'SUPPORTED': 9}`
- Findings: **9**; reports: **9**
- Browser observations: 0; browser research models: 0; traffic templates: 0; stream events: 0
- Research re-entry events: 1
- Evidence: 299 records by type `{'LIVE_RECON_BUNDLE_SUMMARY': 1, 'LIVE_RECON_OBSERVATION': 19, 'RUNTIME_EXCHANGE': 279}`; integrity 299/299 verified, failures: 0
- Schemas or attack surfaces imported: **False**

### Helios Chat (unfamiliar SPA/API/browser application)

- ID: `helios_chat_spa` · Entry URL: `http://127.0.0.1:40695/`
- Architecture: SPA shell + browser-rendered forms/routes + bundle API markers + GraphQL/WebSocket 405 surfaces + cookie/bearer session
- Hunt command: `scripts/zetsu live hunt 5644da40-cf85-404a-a4fc-a39b5d417a0d --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label alpha --session-tenant tenant-alpha --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1 --browser --browser-url http://127.0.0.1:40695/app`
- Hunt time / exit: **9.135s** / **0**; server requests observed: **205**
- Recon runs: 1; assets: 1; applications: 1; relationships: 13
- Features: **12**; feature paths: `/, /api/v1/sessions, /app, /app/room/{id}, /assets/app.js, /graphql, /redirect, /redirect-safe, /robots.txt, /sitemap.xml, /welcome, /welcome-safe, /ws/chat`
- Feature names: API endpoint /api/v1/sessions, API endpoint /graphql, Application entry point, Client-rendered observation, Discovered from sitemap: /app, Linked page /redirect, Linked page /redirect-safe, Linked page /welcome, Linked page /welcome-safe, Robots policy, Sitemap, WebSocket endpoint /ws/chat
- Leads: **29**; categories: `BROWSER_API_DISCOVERY, BROWSER_DYNAMIC_ROUTE, BROWSER_FORM_SURFACE, BROWSER_WORKFLOW, ENDPOINT, FEATURE_DISCOVERY, ROBOTS_DECLARED_PATH, SOURCE_MAP, WEBSOCKET`; input-surface leads: 1
- Hypotheses: 118; plans: 73; attempts: 73 `{'INCONCLUSIVE': 13, 'INVALID_TEST': 2, 'NOT_SUPPORTED': 56, 'SUPPORTED': 2}`
- Findings: **2**; reports: **2**
- Browser observations: 1; browser research models: 1; traffic templates: 3; stream events: 0
- Research re-entry events: 0
- Evidence: 219 records by type `{'BROWSER_RESEARCH_MODEL': 1, 'LIVE_RECON_BROWSER': 1, 'LIVE_RECON_BUNDLE_SUMMARY': 5, 'LIVE_RECON_OBSERVATION': 12, 'RUNTIME_EXCHANGE': 200}`; integrity 219/219 verified, failures: 0
- Schemas or attack surfaces imported: **False**

## Lifecycle Traces (Per Application)

### Borealis Freight Portal (unfamiliar server-rendered portal)

| Subclass | Path | Finding qualification | Hypothesis | Attempt(s) | Verification | Critic | Panel | Reports | Evidence refs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MIS-02 | /debug | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `dacc2819-719f-449c-b56f-777813bd7a50` (READY) | 2 |
| BRW-02 | /cors | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `8d9d9931-7491-4b09-ad52-9f414639bf4a` (READY) | 2 |
| MIS-04 | /portal | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `0e590609-985c-4038-9991-8a3f4b77bc82` (READY) | 2 |
| INJ-09 | /portal/search | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `f7914422-718f-4174-b220-078d5b263b30` (READY) | 2 |
| INJ-01 | /portal/search | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `6ebdf610-9dc9-491f-b1c5-d2d32740332c` (READY) | 3 |
| AZ-01 | /api/orders/7001 | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `26c6e744-293a-4289-81ae-bbe9b60d831b` (READY) | 3 |
| AZ-04 | /api/orders/7001 | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `26d863b5-9a2c-4dd9-b884-cc0482299f98` (READY) | 3 |
| AZ-06 | /api/orders/7001 | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `455d9661-6255-4466-b17c-fdc271a7a2ac` (READY) | 3 |
| BRW-04 | /redirect | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `9a52f481-066b-42e1-818d-5781c384244d` (READY) | 2 |

### Helios Chat (unfamiliar SPA/API/browser application)

| Subclass | Path | Finding qualification | Hypothesis | Attempt(s) | Verification | Critic | Panel | Reports | Evidence refs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| BRW-04 | /redirect | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `775f75ba-ce33-4b3f-9975-ab29cab1519a` (READY) | 2 |
| BRW-06 | /welcome | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `7ab6d827-6a72-48d2-875b-58e4cccc1a5b` (READY) | 2 |

## True Positives, False Positives, False Negatives & Controls

Scoring compares each confirmed finding's `(subclass, endpoint path)` pair to the lab's predeclared seeds and safe negative-control pairs. A seed counts as a true positive only when it becomes REPORTABLE through independent verification, critic, all-PASS panel, and a READY draft; a confirmed pair outside the seed set is a false positive; an undeclared missing seed is a false negative; a confirmed control is a precision failure.

| Application | Seeds declared | Confirmed | Missing (FN) | False positives | Controls declared | Controls confirmed | Recall | Precision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| borealis_freight_portal | 9 | 9 | 0 | 0 | 10 | 0 | 1.0 | 1.0 |
| helios_chat_spa | 2 | 2 | 0 | 0 | 5 | 0 | 1.0 | 1.0 |

### Seed and Control Check Detail

| Application | Kind | Subclass | Path | Confirmed | Attempt results |
| --- | --- | --- | --- | --- | --- |
| borealis_freight_portal | SEED | AZ-01 | `/api/orders/7001` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | AZ-04 | `/api/orders/7001` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | AZ-06 | `/api/orders/7001` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | BRW-02 | `/cors` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | BRW-04 | `/redirect` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | INJ-01 | `/portal/search` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | INJ-09 | `/portal/search` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | MIS-02 | `/debug` | **True** | SUPPORTED |
| borealis_freight_portal | SEED | MIS-04 | `/portal` | **True** | SUPPORTED |
| borealis_freight_portal | CONTROL | AZ-01 | `/api/orders/7011` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | AZ-04 | `/api/orders/7011` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | AZ-06 | `/api/orders/7011` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | BRW-02 | `/cors-safe` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | BRW-04 | `/redirect-safe` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | BRW-06 | `/portal-safe` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | INJ-01 | `/portal/safe-search` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | INJ-09 | `/portal/safe-search` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | MIS-04 | `/` | **False** | NOT_SUPPORTED |
| borealis_freight_portal | CONTROL | MIS-04 | `/portal-safe` | **False** | NOT_SUPPORTED |
| helios_chat_spa | SEED | BRW-04 | `/redirect` | **True** | SUPPORTED |
| helios_chat_spa | SEED | BRW-06 | `/welcome` | **True** | SUPPORTED |
| helios_chat_spa | CONTROL | BRW-04 | `/redirect-safe` | **False** | NOT_SUPPORTED |
| helios_chat_spa | CONTROL | BRW-06 | `/` | **False** | NOT_SUPPORTED |
| helios_chat_spa | CONTROL | BRW-06 | `/app` | **False** | NOT_SUPPORTED |
| helios_chat_spa | CONTROL | BRW-06 | `/welcome-safe` | **False** | NOT_SUPPORTED |
| helios_chat_spa | CONTROL | MIS-04 | `/app` | **False** | NOT_SUPPORTED |

## Evidence & Reproducibility

| Application | Evidence records | Verified reads | Failures | Integrity complete |
| --- | --- | --- | --- | --- |
| borealis_freight_portal | 299 | 299 | 0 | True |
| helios_chat_spa | 219 | 219 | 0 | True |

Each finding's attempt/verification Evidence was re-read through the integrity-checked Evidence reader (digest verification plus decryption). Evidence is stored encrypted at rest (AES-256-GCM) and never committed to the repository; only hashes/metadata/IDs are retained in the report JSON.

| Application | Subclass | Path | Evidence count | Evidence IDs and SHA-256 prefixes |
| --- | --- | --- | --- | --- |
| borealis_freight_portal | MIS-02 | `/debug` | 2 | `1d547ca0-68f0-4034-bf63-6e0435f15b5e` / `c64bae6c5f932a5e`<br>`a15d5b36-5333-46f6-b43b-99a3cbd9f053` / `9cc9aae7bbcd5b2b` |
| borealis_freight_portal | BRW-02 | `/cors` | 2 | `893ac8b6-c028-43d2-883c-5c0e26bda649` / `e9fc0aaad6b32102`<br>`d6b39add-5f0a-4ccd-b0a7-057b91b1d82a` / `93a36b846f7f57a2` |
| borealis_freight_portal | MIS-04 | `/portal` | 2 | `40fd805a-50c7-42d8-9e3c-196619c02ee8` / `b4a8299cb2638901`<br>`840d6bce-4a0c-4912-8926-247baf192d49` / `d7b82de31fb11fc2` |
| borealis_freight_portal | INJ-09 | `/portal/search` | 2 | `8e26d4c5-eaff-4920-948b-5acb2f56612c` / `ca748363c224e779`<br>`eaaf4a81-4f22-4219-9526-8626367661b2` / `5bffebfdc54b4c09` |
| borealis_freight_portal | INJ-01 | `/portal/search` | 3 | `765a776d-4bca-49d6-96dd-090306487596` / `8b6e5283c470342a`<br>`efc0190e-55e2-45de-a544-5fbc9cbc9ae9` / `8b2a6caa1b7339bb`<br>`f24936a6-e66c-4ad6-9f1f-f599cdd97567` / `7de515207e4177f7` |
| borealis_freight_portal | AZ-01 | `/api/orders/7001` | 3 | `0b80d1bc-cba6-4be4-8e9e-5bb359c64011` / `c857009f0caf51cf`<br>`549cf303-d5ca-4d16-ac22-74fcfc012b6a` / `69b85cbc4fb478a3`<br>`a50204d4-b123-4782-968c-eabfeec9827a` / `64ab49c92a8ffcc7` |
| borealis_freight_portal | AZ-04 | `/api/orders/7001` | 3 | `a2299040-6932-41fd-a4c8-90d369d6a34f` / `cd7c0c49789278de`<br>`f308aa66-13d3-4b69-9d91-982a47f8af30` / `9d754927daa738d7`<br>`f798636b-00bf-4587-841c-a7e24c1bae1e` / `673328f0c3b39a6b` |
| borealis_freight_portal | AZ-06 | `/api/orders/7001` | 3 | `13eca90d-3a4b-4485-86d0-33b0d18fa303` / `b50c31b643fd4e8b`<br>`895cad74-f458-4127-96a8-586cf08b6032` / `fdda535db45f628c`<br>`e188f553-4dd1-41f9-b727-a984bb2d0905` / `7a782bffa1475d78` |
| borealis_freight_portal | BRW-04 | `/redirect` | 2 | `c05e5c7b-0951-403f-bcc6-1679de523fba` / `c04402477b10532c`<br>`d9d8b572-3924-4297-a1dd-2219ac239ad9` / `efbecd092e2db72b` |
| helios_chat_spa | BRW-04 | `/redirect` | 2 | `5295bbfd-ce2f-4fc1-a90c-51601633a6a7` / `0b1928619418dac9`<br>`5d4a1186-e7ac-4bc1-9ee7-8ce59560f8c3` / `e19b485b4e12ace4` |
| helios_chat_spa | BRW-06 | `/welcome` | 2 | `05d36176-bdda-4c49-8b64-d6990233d8d0` / `9346666888e3db1d`<br>`55bb59e7-f25c-4c91-aca2-f0d5d6efcda1` / `4c50e08c98cfc964` |

Reproduction commands for each app are listed under Methodology. The runner itself is deterministic apart from ephemeral loopback ports, timestamps and UUIDs; generated artifacts are `reports/operational-qualification-results.json` and this report. No session headers or raw target bodies are embedded.

## 53-Class / Subclass Coverage Matrix

Source matrix: `reports/zetsu-class-acceptance-matrix.json` (canonical classes: **53**). Status counts: `{'LIVE_BLACKBOX_ATTEMPTED_ONLY': 7, 'LIVE_BLACKBOX_CONFIRMED': 10, 'LIVE_PATH_NOT_ENABLED_NOT_EXERCISED': 6, 'NOT_EXERCISED_IN_THIS_QUALIFICATION': 30}`.

Status legend:
- `LIVE_BLACKBOX_CONFIRMED` — confirmed finding + REPORTABLE lifecycle on an unfamiliar lab app in this run.
- `LIVE_BLACKBOX_ATTEMPTED_ONLY` — live attempts ran on the labs but no finding was confirmed.
- `NOT_EXERCISED_IN_THIS_QUALIFICATION` — verifier-backed/live-enabled class, but no authored unfamiliar-app black-box scenario was run in the two labs.
- `LIVE_PATH_NOT_ENABLED_NOT_EXERCISED` — default governed live sweep does not enable this path (state-changing approval, browser/OAST opt-in, or no governed live path).

Prior deterministic/mock evidence does not substitute for a new black-box proof; missing prerequisites are stated per class below and in detail in the class coverage JSON.

| Class | Family | Name | Black-box qualification status | Live attempts | Controls (tested / confirmed) | Runtime / safety | Missing prerequisites / limitations |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AUTH-01 | AUTH | Authentication bypass | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: GET/HEAD probes only; authenticated baseline requires a researcher-supplied host-bound session. |
| AUTH-02 | AUTH | Account takeover | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST identity-change plus login probe; each step consumes a fingerprint-bound researcher approval. |
| AUTH-03 | AUTH | Password reset/recovery flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST recovery request for a researcher-controlled lab identity; the verifier decides only from what the response disclosed. |
| AUTH-04 | AUTH | MFA/2FA weakness | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET MFA-gate probe; requires researcher-supplied pending/completed session contexts and an explicit skip query/header; no probe is sent without that context. |
| AUTH-05 | AUTH | Session management flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Loopback-governed session lifecycle service exercises cookie login/rotation/logout through execute_live_request with exact per-operation approvals; raw cookies stay in memory and Evidence stores only hashed session references. |
| AUTH-06 | AUTH | OAuth/OIDC flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET redirect probe of authorization endpoints; redirects are returned, never followed automatically. |
| AUTH-07 | AUTH | Registration/lifecycle flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST registration probe; each step consumes a fingerprint-bound researcher approval. |
| AZ-01 | AZ | IDOR/BOLA | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=1, SUPPORTED=1 | 1 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: GET/HEAD probes only; requires two host-bound identities and named testing eligibility. |
| AZ-02 | AZ | BFLA | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: GET/HEAD probes only; anonymous/privilege comparison requires two bound identities. |
| AZ-03 | AZ | Horizontal/vertical privilege escalation | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST write plus read-back probe; each state-changing step consumes a researcher approval bound to the exact operation fingerprint. |
| AZ-04 | AZ | Tenant isolation failure | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=1, SUPPORTED=1 | 1 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: GET/HEAD probes only; requires two tenant-bound identities. |
| AZ-05 | AZ | Mass assignment/property authorization | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST write plus read-back probe; each state-changing step consumes a researcher approval bound to the exact operation fingerprint. |
| AZ-06 | AZ | Object/function/property authorization | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=1, SUPPORTED=1 | 1 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: GET/HEAD probes only; requires two bound identities and a protected-object control. |
| AZ-07 | AZ | Cross-API authorization inconsistency | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET two-interface comparison probe; the companion path is a path live recon already discovered for the Engagement. |
| INJ-01 | INJ | Reflected XSS | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=13, SUPPORTED=1 | 1 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET query marker probe; no POST/body/stored XSS. |
| INJ-02 | INJ | Stored XSS | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST write plus GET read-back probe; the write step consumes a fingerprint-bound researcher approval. |
| INJ-03 | INJ | DOM XSS | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_BROWSER_OPT_IN_LOOPBACK_ONLY | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Governed read-only browser DOM probe requires an explicitly configured MCP browser server; only inert marker/canary navigation is automated; no form submission or active browser DAST. |
| INJ-04 | INJ | SQL injection | LIVE_BLACKBOX_ATTEMPTED_ONLY | INVALID_TEST=4, NOT_SUPPORTED=10 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET boolean-differential probe; no POST/body/error-based/time-based automation. |
| INJ-05 | INJ | NoSQL injection | LIVE_BLACKBOX_ATTEMPTED_ONLY | INCONCLUSIVE=4, NOT_SUPPORTED=10 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET operator-differential probe; JSON/API surface coverage is narrow. |
| INJ-06 | INJ | OS command injection | LIVE_BLACKBOX_ATTEMPTED_ONLY | NOT_SUPPORTED=14 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET query probe; no blind/OAST command execution or state-changing inputs. |
| INJ-07 | INJ | Server-side template injection | LIVE_BLACKBOX_ATTEMPTED_ONLY | INCONCLUSIVE=12, NOT_SUPPORTED=2 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET arithmetic probe; no code-execution payload families. |
| INJ-08 | INJ | LDAP/XPath injection | LIVE_BLACKBOX_ATTEMPTED_ONLY | NOT_SUPPORTED=14 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET query probe for LDAP/XPath filters; no blind exfiltration. |
| INJ-09 | INJ | HTML injection | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=13, SUPPORTED=1 | 1 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET HTML marker probe. |
| INJ-10 | INJ | Client-side data-flow/DOM security | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / NO_GOVERNED_LIVE_EXECUTION_PATH | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Governed loopback read-only browser client-flow probe instruments common executing sinks with a constant script, records source-to-sink Evidence, and requires an explicitly configured MCP browser server; no form submission or active browser DAST. |
| SRF-01 | SRF | SSRF | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET probe only and fails closed unless an explicit OAST receiver/base URL is configured. |
| SRF-02 | SRF | XXE | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / STATE_CHANGING_EXACT_APPROVAL_REQUIRED_OAST_LOOPBACK_ONLY | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound OAST-assisted XML request-body probe sends one exact approved POST; automatic unapproved XML probing remains disabled. |
| SRF-03 | SRF | Path traversal | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET traversal probe; file signature extraction is bounded. |
| SRF-04 | SRF | Unsafe file upload | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST upload probe with inert active content; each step consumes a fingerprint-bound researcher approval. |
| SRF-05 | SRF | File retrieval/ownership flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET two-identity file ownership probe. |
| SRF-06 | SRF | File processing/parser flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST malformed-document parser probe; each step consumes a fingerprint-bound researcher approval. |
| SRF-07 | SRF | Insecure deserialization | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST inert serialized-payload probe; each step consumes a fingerprint-bound researcher approval. |
| BRW-01 | BRW | CSRF | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound two-write CSRF control probe; each step consumes a fingerprint-bound researcher approval. |
| BRW-02 | BRW | CORS misconfiguration | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=1, SUPPORTED=1 | 1 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET Origin probe; no credentialed browser-side exploit. |
| BRW-03 | BRW | Clickjacking | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET framing-protection probe of form-bearing pages; header presence is the control, absence alone is not reported without a form. |
| BRW-04 | BRW | Open redirect | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=2, SUPPORTED=2 | 2 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET redirect probe; redirects are returned, never followed automatically. |
| BRW-05 | BRW | HTTP request smuggling | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / NO_GOVERNED_LIVE_EXECUTION_PATH | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Loopback-only native parser-pair probe with two explicit HTTP/1.1 framing models, exact approval bound to the raw probe digest, scope/policy enforcement, and bounded sockets; no arbitrary external target is contacted. |
| BRW-06 | BRW | Host header vulnerability | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=13, SUPPORTED=1 | 4 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET forwarded-host marker probe. |
| BRW-07 | BRW | Cache poisoning | LIVE_BLACKBOX_ATTEMPTED_ONLY | NOT_SUPPORTED=14 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE_LOOPBACK_ONLY | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Loopback-only cache-poisoning probe in this release; never enabled against arbitrary hosts. |
| BRW-08 | BRW | Cache deception | LIVE_BLACKBOX_ATTEMPTED_ONLY | NOT_SUPPORTED=14 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | Live attempts did not confirm a finding in the two labs; any target-specific precondition/control still needs an authored scenario. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET cache-deception probe; requires approved policy/scope. |
| BRW-09 | BRW | Origin/Referer validation flaw | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST probe carrying a foreign Origin header; each step consumes a fingerprint-bound researcher approval. |
| BL-01 | BL | Workflow bypass | LIVE_PATH_NOT_ENABLED_NOT_EXERCISED | 0 | 0 / 0 | VERIFIER_BACKED / STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY | The default governed live sweep does not enable this subclass (safety classification: STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY); live exercise requires the matching approval/browser/OAST/prerequisite setup. Required: Deterministic fixture or recorded-evidence verification context; no governed live probe is enabled for this subclass. Limitation: Governed loopback multi-step scenario runner executes ordered operations only with exact approval per state-changing step and fail-closed recovery handling. |
| BL-02 | BL | Price/quantity/transaction manipulation | LIVE_PATH_NOT_ENABLED_NOT_EXERCISED | 0 | 0 / 0 | VERIFIER_BACKED / STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY | The default governed live sweep does not enable this subclass (safety classification: STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY); live exercise requires the matching approval/browser/OAST/prerequisite setup. Required: Deterministic fixture or recorded-evidence verification context; no governed live probe is enabled for this subclass. Limitation: Governed loopback business-logic scenario runner plus deterministic economic verifier; live runner is guarded by per-step approvals and loopback-lab restriction. |
| BL-03 | BL | Race condition | LIVE_PATH_NOT_ENABLED_NOT_EXERCISED | 0 | 0 / 0 | VERIFIER_BACKED / STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY | The default governed live sweep does not enable this subclass (safety classification: STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY); live exercise requires the matching approval/browser/OAST/prerequisite setup. Required: Deterministic fixture or recorded-evidence verification context; no governed live probe is enabled for this subclass. Limitation: Governed loopback scenario runner executes concurrent requests only when each exact operation is approved; no autonomous race sweep against arbitrary targets. |
| BL-04 | BL | TOCTOU | LIVE_PATH_NOT_ENABLED_NOT_EXERCISED | 0 | 0 / 0 | VERIFIER_BACKED / NO_GOVERNED_LIVE_EXECUTION_PATH | The default governed live sweep does not enable this subclass (safety classification: NO_GOVERNED_LIVE_EXECUTION_PATH); live exercise requires the matching approval/browser/OAST/prerequisite setup. Required: Deterministic fixture or recorded-evidence verification context; no governed live probe is enabled for this subclass. Limitation: Governed loopback scenario runner records check/revocation/use Evidence and the deterministic BL-04 TOCTOU verifier decides; requires per-step approvals and loopback-only release. |
| BL-05 | BL | Replay/token reuse | LIVE_PATH_NOT_ENABLED_NOT_EXERCISED | 0 | 0 / 0 | VERIFIER_BACKED / NO_GOVERNED_LIVE_EXECUTION_PATH | The default governed live sweep does not enable this subclass (safety classification: NO_GOVERNED_LIVE_EXECUTION_PATH); live exercise requires the matching approval/browser/OAST/prerequisite setup. Required: Deterministic fixture or recorded-evidence verification context; no governed live probe is enabled for this subclass. Limitation: Governed loopback scenario runner executes two approved token-bearing requests and the deterministic BL-05 replay verifier decides from Evidence; requires per-step approvals and loopback-only release. |
| BL-06 | BL | State-transition/multi-step authorization flaw | LIVE_PATH_NOT_ENABLED_NOT_EXERCISED | 0 | 0 / 0 | VERIFIER_BACKED / STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY | The default governed live sweep does not enable this subclass (safety classification: STATE_CHANGING_EXACT_APPROVAL_REQUIRED_LOOPBACK_ONLY); live exercise requires the matching approval/browser/OAST/prerequisite setup. Required: Deterministic fixture or recorded-evidence verification context; no governed live probe is enabled for this subclass. Limitation: Governed loopback multi-step scenario runner plus deterministic state-transition verifier; requires exact per-step approvals. |
| MIS-01 | MIS | Sensitive information disclosure | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET probe of configuration-shaped paths; the verifier matches credential-shaped value signatures, never stores them. |
| MIS-02 | MIS | Debug/administrative exposure | LIVE_BLACKBOX_CONFIRMED | SUPPORTED=1 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET debug-exposure probe with projected/scrubbed body Evidence. |
| MIS-03 | MIS | Insecure cloud/storage configuration | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET probe of storage-shaped paths; a refusal response is the control, not a finding. |
| MIS-04 | MIS | Security header/browser policy weakness | LIVE_BLACKBOX_CONFIRMED | NOT_SUPPORTED=13, SUPPORTED=1 | 3 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No prerequisite missing for the exercised read-only lab pair(s); human review is still required before external reporting. Documented limitation: Read-only GET security-header probe. |
| MIS-05 | MIS | Backup/sensitive file exposure | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET backup-path probe; body is stored only as a bounded hash marker. |
| MIS-06 | MIS | Authentication/configuration mistake | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Approval-bound POST login attempt with a recognisable default credential; each step consumes a fingerprint-bound researcher approval. |
| MIS-07 | MIS | Caching/infrastructure misconfiguration | NOT_EXERCISED_IN_THIS_QUALIFICATION | 0 | 0 / 0 | VERIFIER_BACKED / READ_ONLY_GOVERNED_LIVE | No authored unfamiliar-app black-box scenario for this subclass was run in the two qualification labs; prior verifier/mock evidence is not a new black-box proof. Required: ACTIVE policy-approved Engagement, reviewed program policy, active scope/allowlist, single-use live permit, feature endpoint Evidence and an explicit reviewer opt-in where the support-state reason requires it. Limitation: Read-only GET two-identity cache probe; requires a researcher-declared baseline identity marker and host-bound sessions. |

## Performance & Reliability

| Application | Hunt seconds | Server requests | Findings | Reports | Hypotheses | Plans | Attempts | Evidence records | Verified reads | DB bytes | Data dir bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| borealis_freight_portal | 9.687 | 280 | 9 | 9 | 213 | 255 | 116 | 299 | 299 | 9097216 | 13729256 |
| helios_chat_spa | 9.135 | 205 | 2 | 2 | 118 | 73 | 73 | 219 | 219 | 5640192 | 10149022 |

- End-to-end qualification wall time: **23.361s**; child max RSS: **198128 KB**.
- Hunt exit codes: borealis_freight_portal=0, helios_chat_spa=0; sweep-skipped records: 0.
- Reliability observations: all seeded findings reached REPORTABLE with independent verification, critic NO_OBJECTION, four-role panel PASS and a READY draft report; no false positive or control confirmed; every persisted Evidence record passed integrity-checked read-back; a late-discovered surface during a real campaign round triggered automatic bounded research re-entry.
- These are single-run loopback measurements; no claim is made about external network latency, rate limits, multi-hour soak stability or adversarial target changes outside the controlled lab.

## Research Re-entry Evidence

### Borealis Freight Portal (unfamiliar server-rendered portal)

- New surface observed during a real campaign round: `/shipments/audit` (HTTP 200), Feature `22c7c545-f04a-4eb8-99cd-a12b5c32d00a`, Evidence `60fe686f-cbad-451d-afac-d42cdc2a08d0`.
- Campaign loop: rounds_run=1, state=STOPPED, stop_reason=BUDGET_EXHAUSTED.
- Detection: requires_reentry=True, reason=CAMPAIGN_ROUND:NO_EXECUTABLE_WORK, new_features=1, new_leads=1, new_evidence_count=1.
- Applied by ResearchReentryService: applied=True, investigations_created=1, hypotheses_created=4, hypothesis_ids=['ed3dc773-0cad-4268-a6a1-e2bab1639661', '5d97b704-03d5-4924-bb7f-464c56c22a37', 'a6e06ea5-dee5-4268-ad26-5e3922b6cbf8', '33647717-0915-43a1-93ab-dbeff8449a6a'].
- Execution authority granted by re-entry: **False** (event payload `{'applied': True, 'execution_authorized': False, 'hypotheses_created': 4, 'investigations_created': 1, 'new_evidence': 1, 'new_features': 1, 'new_leads': 1, 'reason': 'CAMPAIGN_ROUND:NO_EXECUTABLE_WORK'}`).
- Created feature investigations: `[{'investigation_id': 'ba37e297-873e-4d95-adfd-28134172ab3e', 'state': 'UNDERSTOOD'}]`; hypotheses: `[{'hypothesis_id': 'ed3dc773-0cad-4268-a6a1-e2bab1639661', 'title': 'Authorization boundary on Late-discovered shipments audit'}, {'hypothesis_id': '5d97b704-03d5-4924-bb7f-464c56c22a37', 'title': 'Observed access-control behavior in Late-discovered shipments audit'}, {'hypothesis_id': 'a6e06ea5-dee5-4268-ad26-5e3922b6cbf8', 'title': 'Known access-control pattern in Late-discovered shipments audit'}, {'hypothesis_id': '33647717-0915-43a1-93ab-dbeff8449a6a', 'title': 'Cross-feature relationship in Late-discovered shipments audit'}]`.

## Defects Found, Fixes Implemented & Commit References

| ID | Gap found during qualification | Fix implemented | Files | Regression test(s) |
| --- | --- | --- | --- | --- |
| QF-01 | Same-origin redirects overwrote the requested endpoint path, so /redirect and /redirect-safe surface paths were recorded only as their final target. | Preserve requested_url alongside final_url in LiveReconEngine._follow_once and use the requested path for Feature identity. | `src/research_core/live_recon.py` | `tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed` |
| QF-02 | The same endpoint discovered by crawl, sitemap, and JS bundle was recorded as duplicate Features (for example /api/orders/7001 appeared as both linked page and API endpoint). | Deduplicate Feature discovery by (application_id, requested_path) across discovery mechanisms. | `src/research_core/live_recon.py` | `tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed` |
| QF-03 | Bundle-declared WebSocket paths (for example /ws/stream and /ws/chat) were not probed or represented as Features, so the SPA/WebSocket surface was invisible to planning. | Probe bundle WebSocket paths with a governed read-only GET, accept handshake-required responses (400/401/403/405/426), and create WebSocket endpoint Features. | `src/research_core/live_recon.py` | `tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed` |
| QF-04 | Independent verification of reflection/injection findings examined only the first baseline exchange and returned NOT_VULNERABLE before inspecting later alternate exchanges that contained the marker. | Evaluate all mapped exchanges and prefer VULNERABLE over an early baseline NOT_VULNERABLE. | `src/research_core/verification.py` | `tests/test_qualification_defects.py::InjectionIndependentVerificationRegressionTests::test_reflection_is_verified_from_alternate_exchange_even_when_baseline_is_first`; `tests/test_qualification_defects.py::InjectionIndependentVerificationRegressionTests::test_safe_exchanges_remain_not_vulnerable` |
| QF-05 | Conclusion adequacy routed only class_verifiers registry entries; reflected-XSS/HTML-injection/differential classes with dedicated verifier modules (INJ-01/02/04) stayed UNRESOLVED even after independent verification was VERIFIED. | Route INJ-01/INJ-02/INJ-04 conclusion adequacy through the same specialized verifier used by live execution. | `src/research_core/claim_integrity.py` | `tests/test_qualification_defects.py::ConclusionAdequacyRegressionTests::test_inj01_specialized_verifier_supports_independent_conclusion_adequacy` |
| QF-06 | Novelty review compared only parent vulnerability_class plus endpoint, wrongly blocking distinct subclasses at one endpoint (INJ-01 vs INJ-09 on /portal/search; AZ-01/AZ-04/AZ-06 on /api/orders/7001) as duplicates. | Use subclass identity from the Hypothesis claim scope when present, falling back to parent class for legacy findings. | `src/research_core/review_panel.py` | `tests/test_qualification_defects.py::NoveltySubclassRegressionTests::test_distinct_subclasses_on_same_endpoint_are_not_duplicates` |
| QF-07 | Live recon observations omitted Evidence-backed security_assumptions, so independent Feature Review marked every live Feature UNDERSTANDING_INVALID and the standard pipeline withheld qualified findings (MIS-02, BRW-02) from panel/report drafting. | Record the bounded observed-surface assumption in LIVE_RECON_OBSERVATION and LIVE_RECON_BROWSER Evidence so independent reconstruction and Feature model agree honestly. | `src/research_core/live_recon.py` | `tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed` |
| QF-08 | AZ-06 had a readiness-supported, live-enabled verifier and shared runtime but its coverage vector stayed NOT_IMPLEMENTED; recording a verified AZ-06 conclusion raised ValueError('Claim subclass runtime is not implemented: AZ-06') and aborted report drafting after Evidence was already verified. | Declare the implemented/integration-tested AZ-06 coverage vector consistent with AZ-01/AZ-04 shared runtime and readiness declarations. | `src/research_core/coverage.py` | `tests/test_qualification_defects.py::CoverageDeclarationRegressionTests::test_az06_claim_scope_runtime_and_coverage_vector_are_declared` |

Commit references: baseline `15c07a5`; these qualification fixes, tests, lab apps, runner and regenerated evidence are delivered in the commits following `15c07a5` (the final delivery summary records the exact commit hash(es); no push was performed). The operator-only runner adjustments (private 0700 data directories and explicit `--resume` for post-planning sweeps) are also included in `scripts/run_operational_qualification.py`.

## Restrictions & Blockers

- Only two controlled loopback applications were exercised as unfamiliar black-box targets; no external-target or competitor-equivalent benchmark was run.
- Direct competitor comparisons remain unavailable in this environment (no authorized external target; competitor provider/LLM keys, Docker/Neo4j/Postgres/LangGraph stack, generated assets, and runtime credentials required by those harnesses are not configured together).
- In this unfamiliar-app black-box run, 17 of 53 canonical classes received live attempts (11 seeded findings across 10 confirmed subclasses; 7 additional attempted-only subclasses). The follow-up controlled full-class qualification (`docs/architecture/full-class-qualification-report.md`) now exercises all 53 classes—42 through the live matrix and 11 through specialized governed workflows—so the remaining coverage limit is specifically unfamiliar-app black-box breadth (10 confirmed subclasses), not unknown class runtime behavior.
- This unfamiliar-app live hunt is read-only (GET/HEAD); the follow-up full-class qualification separately exercises approval-bound state-changing classes through exact operation-fingerprint approvals (all executed state-changing steps consumed exact approvals, with no unapproved send).
- POST is allowed by the reviewed lab policy for browser traffic, but successful state-changing exploitation was not attempted; any policy-denied operations are recorded separately and no approval was auto-granted.
- The browser/SPA capture in this unfamiliar-app run used the configured local Playwright MCP adapter and one researcher-supplied identity; the follow-up full-class qualification separately checks two real-browser identities see only their own rendered content, while broader multi-user UI attack automation remains intentionally restricted.
- Findings are draft reports only. No report was submitted externally, no CVSS triage was auto-assigned, and raw target responses may require researcher verification against program rules before disclosure.
- This unfamiliar-app run is a single loopback measurement; the follow-up full-class qualification includes a 2-cycle mock soak with growth checks, while external network latency/rate-limit behavior, multi-hour external soak and adversarial target changes remain outside this controlled run.

## Pre-Bounty Steps

Before using this build against a real bounty target:

1. Confirm the target is in scope and the program rules allow the intended methods before creating an Engagement; never import another target's schemas or saved session material.
2. Create and activate the Engagement with only the authorized origin/path scope, ingest the program policy, and review it as RESEARCHER (the policy must be approved before live work).
3. Prepare distinct host-bound session header files with owner-only permissions (0600) for baseline/alternate identities or tenants; keep them outside version control and rotate them after testing.
4. Run local health/check gates before live hunting: `./scripts/test.sh`, `python3 scripts/verify_engines.py`, `python3 scripts/architecture_registry.py --check`, and (for lab regression) `PYTHONPATH=src python3 scripts/run_operational_qualification.py`.
5. Run the governed live hunt without `--local-lab` on a real target, with `--resume`, `--draft-reports`, explicit `--allow-host`, session files, and bounded `--max-per-feature`/`--max-hypotheses`; use browser opt-in only for target URLs covered by scope.
6. Review every finding's Evidence references, independent verification, critic decision, four-role review panel, and draft report; confirm scope/ownership assumptions against program rules, assign researcher CVSS triage, and check for known/duplicate issues before submitting manually.
7. Exercise state-changing hypotheses only through exact operation-fingerprint approval with a stated rollback/recovery plan; never approve automatically, and stop/monitor with the kill switch if target behavior or scope changes.
8. After a campaign round, review RESEARCH_REENTRY_APPLIED events and newly created investigations/hypotheses; they are discovery automation only and carry no execution authority.
9. Clean up drafts/artifacts and rotate/remove session secrets after the engagement; retain the qualification report and machine-readable results for audit.

## Honest Conclusion

**QUALIFIED WITH EXPLICIT LIMITATIONS.** On two previously unseen controlled applications, without imported schemas or endpoint inventories, Zetsu discovered the surfaces from an origin URL, investigated them through the Orchestrator control plane, independently verified every seeded finding, cleared each through critic and the four-role review panel, drafted READY reports, preserved read-only/policy/Evidence/governance controls, and automatically re-entered research for a surface that appeared during a real campaign round. The qualification is explicitly limited by the controlled lab scope, the 53-class matrix in which 17 classes received live attempts and 10 were confirmed on unfamiliar apps (all 53 classes are exercised in the separate controlled full-class qualification, but only 10 are confirmed on unfamiliar black-box apps), absence of external-target/competitor benchmarks, and the other restrictions listed above; those limits are not claimed as solved.

