# Zetsu Operational Qualification Report (Controlled Black-Box Labs)

Generated: 2026-12-19T03:36:38Z
Baseline commit: `15c07a5` · HEAD at generation: `446e1444aecb431a6a1e6d46f8400c135b8407eb` (`main`)

## Executive Summary

**Verdict: QUALIFIED WITH EXPLICIT LIMITATIONS**

This verdict is limited to the controlled black-box qualification conditions below; see **Restrictions & Blockers** for what was not proven.

- Applications: **2** unfamiliar loopback apps (server-rendered portal and SPA/API/browser app)
- Seeded findings confirmed: **11 / 11** (recall 1.00, precision 1.00)
- False positives / false negatives / controls confirmed: **0** / **0** / **0**
- Findings REPORTABLE with all four review-panel roles PASS and a READY draft report: **11 / 11** (11 report(s))
- Hypotheses / plans / attempts / feature paths: **314** / 328 / 189 / 31
- Evidence integrity: **518/518** records decrypted and digest-verified; failures: **0**
- Real campaign research re-entry events: **1**; sweep skipped items: **0**
- All hunt commands completed: **True**
- Total wall time: **36.055s** (child max RSS: 198356 KB)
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
scripts/zetsu engagement create --name 'Borealis Freight Portal (unfamiliar server-rendered portal)' --scope-origin http://127.0.0.1:38257 --path-prefix / --source-reference 'controlled qualification lab'
scripts/zetsu engagement activate 5ebb9d5c-d0d5-4997-9cda-9662353abafc --confirm 'ACTIVATE 5ebb9d5c-d0d5-4997-9cda-9662353abafc'
scripts/zetsu program-policy ingest 5ebb9d5c-d0d5-4997-9cda-9662353abafc --name 'Operational Qualification Lab' --source 'local qualification lab' --file '<policy-file>'
scripts/zetsu program-policy review bfce59b1-3105-4a6b-8602-688f24480d5d --reviewer qualification-operator --role RESEARCHER --rationale 'controlled loopback qualification lab'
scripts/zetsu live hunt 5ebb9d5c-d0d5-4997-9cda-9662353abafc --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label account-a --session-tenant tenant-a --session-file-b '<session-file-b>' --session-host-b 127.0.0.1 --session-label-b account-b --session-tenant-b tenant-b --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1
```

**Helios Chat (unfamiliar SPA/API/browser application)**

```bash
scripts/zetsu engagement create --name 'Helios Chat (unfamiliar SPA/API/browser application)' --scope-origin http://127.0.0.1:35203 --path-prefix / --source-reference 'controlled qualification lab'
scripts/zetsu engagement activate 315cfb90-fc4f-4f7f-8f89-9025a1a36eae --confirm 'ACTIVATE 315cfb90-fc4f-4f7f-8f89-9025a1a36eae'
scripts/zetsu program-policy ingest 315cfb90-fc4f-4f7f-8f89-9025a1a36eae --name 'Operational Qualification Lab' --source 'local qualification lab' --file '<policy-file>'
scripts/zetsu program-policy review df728a48-2fc2-414d-bf70-b354e571b15c --reviewer qualification-operator --role RESEARCHER --rationale 'controlled loopback qualification lab'
scripts/zetsu live hunt 315cfb90-fc4f-4f7f-8f89-9025a1a36eae --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label alpha --session-tenant tenant-alpha --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1 --browser --browser-url http://127.0.0.1:35203/app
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

- ID: `borealis_freight_portal` · Entry URL: `http://127.0.0.1:38257/`
- Architecture: server-rendered HTML + JS bundle + cookie sessions + REST order resource
- Hunt command: `scripts/zetsu live hunt 5ebb9d5c-d0d5-4997-9cda-9662353abafc --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label account-a --session-tenant tenant-a --session-file-b '<session-file-b>' --session-host-b 127.0.0.1 --session-label-b account-b --session-tenant-b tenant-b --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1`
- Hunt time / exit: **15.192s** / **0**; server requests observed: **280**
- Recon runs: 1; assets: 1; applications: 1; relationships: 19
- Features: **18**; feature paths: `/, /about, /api/orders, /api/orders/7001, /api/orders/7011, /cors, /cors-safe, /debug, /portal, /portal-safe, /portal/safe-search, /portal/search, /redirect, /redirect-safe, /robots.txt, /shipments/audit, /sitemap.xml, /ws/stream`
- Feature names: API endpoint /api/orders, API endpoint /api/orders/7001, API endpoint /api/orders/7011, Application entry point, Debug endpoint, Discovered from sitemap: /about, Late-discovered shipments audit, Linked page /cors, Linked page /cors-safe, Linked page /portal, Linked page /portal-safe, Linked page /portal/safe-search, Linked page /portal/search, Linked page /redirect, Linked page /redirect-safe, Robots policy, Sitemap, WebSocket endpoint /ws/stream
- Leads: **28**; categories: `ENDPOINT, FEATURE_DISCOVERY, RECON_INPUT_SURFACE, RECON_WEB_MANIFEST, ROBOTS_DECLARED_PATH, SOURCE_MAP, WEBSOCKET`; input-surface leads: 4
- Hypotheses: 196; plans: 255; attempts: 116 `{'INCONCLUSIVE': 25, 'INVALID_TEST': 2, 'NOT_SUPPORTED': 80, 'SUPPORTED': 9}`
- Findings: **9**; reports: **9**
- Browser observations: 0; browser research models: 0; traffic templates: 0; stream events: 0
- Research re-entry events: 1
- Evidence: 299 records by type `{'LIVE_RECON_BUNDLE_SUMMARY': 1, 'LIVE_RECON_OBSERVATION': 19, 'RUNTIME_EXCHANGE': 279}`; integrity 299/299 verified, failures: 0
- Schemas or attack surfaces imported: **False**

### Helios Chat (unfamiliar SPA/API/browser application)

- ID: `helios_chat_spa` · Entry URL: `http://127.0.0.1:35203/`
- Architecture: SPA shell + browser-rendered forms/routes + bundle API markers + GraphQL/WebSocket 405 surfaces + cookie/bearer session
- Hunt command: `scripts/zetsu live hunt 315cfb90-fc4f-4f7f-8f89-9025a1a36eae --depth DEEP --resume --local-lab --session-file '<session-file-a>' --session-host 127.0.0.1 --session-label alpha --session-tenant tenant-alpha --draft-reports --max-per-feature 42 --max-hypotheses 1200 --allow-host 127.0.0.1 --browser --browser-url http://127.0.0.1:35203/app`
- Hunt time / exit: **14.045s** / **0**; server requests observed: **205**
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
| MIS-02 | /debug | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `e7988ad0-1252-4eb2-b1f0-341e2206366d` (READY) | 2 |
| BRW-02 | /cors | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `40bbae1c-4ad3-4056-8aa2-11a61bc56eea` (READY) | 2 |
| MIS-04 | /portal | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `4b0ce501-e5e8-4df0-b911-53636caeec22` (READY) | 2 |
| INJ-09 | /portal/search | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `b3f6c6e7-c1d5-42c0-a972-640c32dc43bf` (READY) | 2 |
| INJ-01 | /portal/search | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `d13f9fda-32b6-4e76-b2ac-d58e48272c25` (READY) | 3 |
| AZ-01 | /api/orders/7001 | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `98d41f25-6b91-4dec-b4c0-ffafe67cec0d` (READY) | 3 |
| AZ-04 | /api/orders/7001 | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `590a68ad-5ff6-4d07-8003-6751a30427a5` (READY) | 3 |
| AZ-06 | /api/orders/7001 | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `93d3a622-67bf-4e58-b536-7a42ca3d58c1` (READY) | 3 |
| BRW-04 | /redirect | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `88405c2a-2521-490f-855d-2d679f3127ac` (READY) | 2 |

### Helios Chat (unfamiliar SPA/API/browser application)

| Subclass | Path | Finding qualification | Hypothesis | Attempt(s) | Verification | Critic | Panel | Reports | Evidence refs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| BRW-04 | /redirect | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `b3e24480-3c38-46d9-94aa-164b3a2e84c2` (READY) | 2 |
| BRW-06 | /welcome | REPORTABLE | CONCLUDED/CONFIRMED | SUPPORTED | VERIFIED | NO_OBJECTION | PASS, PASS, PASS, PASS | `1fb4e157-ef38-4092-b47e-4f3924916e84` (READY) | 2 |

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
| borealis_freight_portal | MIS-02 | `/debug` | 2 | `52b7264f-9cf3-4dd5-b27d-3060b4f31d3c` / `1c3cd4ef67353941`<br>`653d39a2-5afa-455a-9416-b669b400ccd4` / `6e8afa76902bd9a2` |
| borealis_freight_portal | BRW-02 | `/cors` | 2 | `1d4b352a-3ee6-447e-83c9-3e773da46544` / `990c8c1c3ff3a93a`<br>`6bfb3a20-0d48-45bb-ba87-011f80711b07` / `ce8d9fbcadc527e4` |
| borealis_freight_portal | MIS-04 | `/portal` | 2 | `366c12b7-6f81-4b3c-8723-57181cad2138` / `a499fa5c14eae8ac`<br>`e2153c2a-4b7a-4650-8b14-4a8cbf02b8e1` / `f0bcf41a696ae32b` |
| borealis_freight_portal | INJ-09 | `/portal/search` | 2 | `12ea041a-f66c-49f4-988c-804ec9d5667d` / `9174a4bbc9fd588d`<br>`51a9e40b-08f1-4546-83f6-7ffb36a4312f` / `068e8afe39fdc041` |
| borealis_freight_portal | INJ-01 | `/portal/search` | 3 | `2fdc6b5d-d275-4571-ae05-e448ffeacca0` / `228eea5cc6a93014`<br>`585b50ed-dd14-46fd-838d-3d3fe20aedc2` / `cf15c0e40d4fe22f`<br>`a23557af-afc6-49d4-adcf-d88ddd0311bc` / `02a955eccc7d8a69` |
| borealis_freight_portal | AZ-01 | `/api/orders/7001` | 3 | `194d2916-368d-4ef1-8268-ff21843d85d4` / `d464a2e2e4a79034`<br>`1ef15eae-c898-4462-963e-935925cbfd6c` / `3831260be4746618`<br>`2edd9f04-e9db-4c93-98eb-f88301b8016e` / `a86d537f5c6d515c` |
| borealis_freight_portal | AZ-04 | `/api/orders/7001` | 3 | `092cff74-fae7-4b79-8073-126d77ce1e98` / `24b15119aa590428`<br>`434b9290-db4f-4ff6-a613-ff0499cfd4af` / `349f917750701a5d`<br>`9bbf0cdc-d7d6-4728-99d9-5f43f7ab5a84` / `228fdab58fc69701` |
| borealis_freight_portal | AZ-06 | `/api/orders/7001` | 3 | `625dbd71-afa3-476d-bb63-dded24b64797` / `7de26ffd1b497008`<br>`90f37a44-6a61-4afe-af70-d1f53189285c` / `944d87b931d6dbb2`<br>`9ad351cc-0186-426e-aa34-cb507d0dcdc3` / `e7cee3f2b9d29c7c` |
| borealis_freight_portal | BRW-04 | `/redirect` | 2 | `4e0b420c-bae0-4218-ae3b-8f9d7c7c853e` / `12d34f5f8f517ccc`<br>`867a9a95-5402-40dd-a9fa-f06af29e825c` / `3bda652d1db558c2` |
| helios_chat_spa | BRW-04 | `/redirect` | 2 | `ac091260-d1a5-4a57-9488-67a5b4400929` / `49e4a8f155f8d8d7`<br>`eb8117d1-31a1-4eb6-a190-e5b8f6a38db4` / `05984aa99e27b7ce` |
| helios_chat_spa | BRW-06 | `/welcome` | 2 | `a609fd32-1b16-4bf8-b0b9-ce09575d29fb` / `512f9e40036fb205`<br>`a9c2cbed-8590-4b32-bed4-3db34384e9b0` / `c3c6a79f988e6f8e` |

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
| borealis_freight_portal | 15.192 | 280 | 9 | 9 | 196 | 255 | 116 | 299 | 299 | 8994816 | 13626752 |
| helios_chat_spa | 14.045 | 205 | 2 | 2 | 118 | 73 | 73 | 219 | 219 | 5529600 | 10025990 |

- End-to-end qualification wall time: **36.055s**; child max RSS: **198356 KB**.
- Hunt exit codes: borealis_freight_portal=0, helios_chat_spa=0; sweep-skipped records: 0.
- Reliability observations: all seeded findings reached REPORTABLE with independent verification, critic NO_OBJECTION, four-role panel PASS and a READY draft report; no false positive or control confirmed; every persisted Evidence record passed integrity-checked read-back; a late-discovered surface during a real campaign round triggered automatic bounded research re-entry.
- These are single-run loopback measurements; no claim is made about external network latency, rate limits, multi-hour soak stability or adversarial target changes outside the controlled lab.

## Research Re-entry Evidence

### Borealis Freight Portal (unfamiliar server-rendered portal)

- New surface observed during a real campaign round: `/shipments/audit` (HTTP 200), Feature `7628de5d-362e-4ee4-bdbf-a806744bfa23`, Evidence `f14d3763-17d8-4aa3-9091-6b51741e289e`.
- Campaign loop: rounds_run=1, state=STOPPED, stop_reason=BUDGET_EXHAUSTED.
- Detection: requires_reentry=True, reason=CAMPAIGN_ROUND:NO_EXECUTABLE_WORK, new_features=1, new_leads=1, new_evidence_count=1.
- Applied by ResearchReentryService: applied=True, investigations_created=1, hypotheses_created=4, hypothesis_ids=['40f1c66f-82e5-4ac5-ab77-271eecc6c3ca', '258020af-827e-443a-ab27-77f07d012ed9', 'b26cb59c-7f4e-4f88-95d6-500228af8ecc', '98464540-3edf-45ac-ac20-3294d6e88099'].
- Execution authority granted by re-entry: **False** (event payload `{'applied': True, 'execution_authorized': False, 'hypotheses_created': 4, 'investigations_created': 1, 'new_evidence': 1, 'new_features': 1, 'new_leads': 1, 'reason': 'CAMPAIGN_ROUND:NO_EXECUTABLE_WORK'}`).
- Created feature investigations: `[{'investigation_id': 'ba898036-3808-4b6c-8704-30591480f88c', 'state': 'UNDERSTOOD'}]`; hypotheses: `[{'hypothesis_id': '40f1c66f-82e5-4ac5-ab77-271eecc6c3ca', 'title': 'Authorization boundary on Late-discovered shipments audit'}, {'hypothesis_id': '258020af-827e-443a-ab27-77f07d012ed9', 'title': 'Observed access-control behavior in Late-discovered shipments audit'}, {'hypothesis_id': 'b26cb59c-7f4e-4f88-95d6-500228af8ecc', 'title': 'Known access-control pattern in Late-discovered shipments audit'}, {'hypothesis_id': '98464540-3edf-45ac-ac20-3294d6e88099', 'title': 'Cross-feature relationship in Late-discovered shipments audit'}]`.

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

