# Zetsu Capability Convergence Qualification Report

Generated: 2026-12-19T02:03:28Z
Verdict: **PASS**

## Executive Summary

This report records controlled loopback practical qualification of the competitor capability convergence batches. It does not measure external-target performance and no external target or service was contacted.

- Qualifiers passed: **9 / 9**
- Failures: **0**
- Total wall time: **39.784s**; child max RSS: **198040 KB**
- Python 3.12.3 on Linux-6.8.0-155-generic-x86_64-with-glibc2.39 (4 CPU)
- Network scope: controlled loopback only; no external target contacted
- Repository state at run start: branch `main`, HEAD `87f7b0beb30579936d68acdfe1450259f3fd3198`, working_tree_clean=True

## Qualifier Results

| Qualifier | Status | Checks passed | Error if any |
|---|---|---|---|
| recon_inventory | PASS | 6/6 (all_true=True) |  |
| protobuf_descriptor | PASS | 6/6 (all_true=True) |  |
| graphql_introspection | PASS | 7/7 (all_true=True) |  |
| traffic_replay_and_volatility | PASS | 5/5 (all_true=True) |  |
| report_formats | PASS | 6/6 (all_true=True) |  |
| session_cookie_import | PASS | 5/5 (all_true=True) |  |
| platform_health | PASS | 5/5 (all_true=True) |  |
| unfamiliar_app_black_box | PASS | 6/6 (all_true=True) |  |
| full_53_class_qualification_reference | PASS | 4/4 (all_true=True) |  |

## Per-Qualifier Evidence and Measurements

### recon_inventory

| Check | Result |
|---|---|
| four_inventory_imports_persisted | True |
| scope_filtered | True |
| policy_refused_post | True |
| txT_and_query_values_withheld | True |
| evidence_integrity_verified | True |
| features_leads_reentry_hypotheses_created | True |

```json
{   "evidence_records": 4,   "features": 7,   "hypotheses": 28,   "imports": {     "dns": {       "returncode": 0,       "seconds": 0.554,       "stderr_tail": "",       "summary": {         "application_ids": [           "0a0ba6ed-79c8-448e-9b74-20350261025b"         ],         "applications": 1,         "artifact_label": "dns",         "asset_ids": [           "09a9237e-6cb7-4da1-86a1-667e004a7e09"         ],         "assets": 1,         "counts": {           "dns_records": 3,           "http_endpoints": 0,           "services": 0,           "subdomains": 0         },         "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",         "entries_imported": 3,         "entries_seen": 3,         "evidence_id": "2e9f90b1-c988-4e67-b476-6e0676a16006",         "evidence_sha256": "dee3e5f4e80f848aebb848aaf7e037143e9e585dcf4309f590cfe28e9e37deab",         "features_mapped": 3,         "formats": [           "recon-inventory:dns_json"         ],         "inventory_kind": "dns_json",         "leads_created": 3,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",           "execution_authorized": false,           "hypotheses_created": 12,           "hypothesis_ids": [             "62e3c1bf-b6cf-4319-b722-80cee7d4120c",             "09e9b7cf-dc0c-4e8e-886d-d538e1251b1e",             "299d237d-42ad-4415-89b4-9616043c8e3e",             "004726d0-b471-4f34-b69c-08c979062210",             "637e197a-8a88-4acf-b923-fa9c7af36add",             "184598c9-0dbb-41a9-a83f-c248d9dbb413",             "5528b32a-de74-478e-9444-5b2fcbbc0f22",             "4371bfcf-c726-403d-b155-290d287579c4",             "534632b7-c8d9-4715-bd47-f81dce47ffb0",             "5eff434d-a59f-4424-85db-2137c53269ef",             "ccb42c0e-f65e-4e60-92e6-ea9a1b5d9498",             "f5ea2566-8716-44d8-81f8-88031df2fb4c"           ],           "investigation_ids": [             "4d365676-1f7e-46e1-917b-87a089139044",             "22280aca-ba1e-4e8d-9120-3fa7195953bc",             "7027f938-34a6-4ab2-b75f-b7b66a22613b"           ],           "investigations_created": 3,           "new_evidence_count": 1,           "new_evidence_ids": [             "2e9f90b1-c988-4e67-b476-6e0676a16006"           ],           "new_feature_ids": [             "3864d3b5-3687-4600-8ce5-83cbc7c81cc0",             "992594cf-48c6-4e27-b0b8-811d1e478603",             "ee606c85-4f48-40f0-81fe-eb61b3c7a695"           ],           "new_lead_ids": [             "53458457-6227-4d3c-a1dd-093807ba44b2",             "6300e63a-850c-41fd-bf73-fd8354aa2372",             "d93702db-a4c7-41f1-b945-8a851b658ee1"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "3864d3b5-3687-4600-8ce5-83cbc7c81cc0",             "992594cf-48c6-4e27-b0b8-811d1e478603",             "ee606c85-4f48-40f0-81fe-eb61b3c7a695"           ]         },         "sha256": "c57a09083241187cbf1c1257c1f17c103785f9e33255f5048b448510e3a1d56e",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "httpx": {       "returncode": 0,       "seconds": 0.454,       "stderr_tail": "",       "summary": {         "application_ids": [           "0a0ba6ed-79c8-448e-9b74-20350261025b"         ],         "applications": 1,         "artifact_label": "httpx",         "asset_ids": [           "09a9237e-6cb7-4da1-86a1-667e004a7e09"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 1,           "services": 0,           "subdomains": 0         },         "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",         "entries_imported": 1,         "entries_seen": 3,         "evidence_id": "788e6d44-526b-4349-a74f-d6edb7364585",         "evidence_sha256": "b708f03c168e83cba1fb89a0ea02f07418588adc340108674ce88c192087567c",         "features_mapped": 1,         "formats": [           "recon-inventory:httpx_jsonl"         ],         "inventory_kind": "httpx_jsonl",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "587f9fa1-6edd-4819-a7fe-1c7d154f03a6",             "fb6dc173-0869-43e5-88af-13c9b691bc7b",             "419bce05-399f-474a-ad25-1e844e2a11fe",             "8185646b-d67d-48ee-a832-f2f30b337e55"           ],           "investigation_ids": [             "d4d47e93-74f6-42d0-84bd-d14bd1cf4017"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "788e6d44-526b-4349-a74f-d6edb7364585"           ],           "new_feature_ids": [             "eb214aa6-88d0-4fcd-b896-5b0fedd1865c"           ],           "new_lead_ids": [             "dc24cdc1-9271-4ec4-88c4-a503ad304740"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "eb214aa6-88d0-4fcd-b896-5b0fedd1865c"           ]         },         "sha256": "93bf6d1e91e41caee3c8d85b3ec81a2fd7262cde2ef537262e4ef60e642147d4",         "skipped": {           "invalid": 0,           "out_of_scope": 1,           "policy_refused": 1,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 1       }     },     "nmap": {       "returncode": 0,       "seconds": 0.5,       "stderr_tail": "",       "summary": {         "application_ids": [           "0a0ba6ed-79c8-448e-9b74-20350261025b"         ],         "applications": 1,         "artifact_label": "nmap",         "asset_ids": [           "09a9237e-6cb7-4da1-86a1-667e004a7e09"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 1,           "subdomains": 0         },         "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",         "entries_imported": 1,         "entries_seen": 1,         "evidence_id": "49f88478-17fb-4b26-b4dc-53acd5024db2",         "evidence_sha256": "06b7648ba616fa1342e1fb7dff3c000a0f38472b8a9a46b8c66fd6b4f1f5c81b",         "features_mapped": 1,         "formats": [           "recon-inventory:nmap_xml"         ],         "inventory_kind": "nmap_xml",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "398f349d-82e0-4eb9-8a84-4cd1b43475ac",             "8fa8a1b6-5013-4535-bab1-25ba67038978",             "717492b5-6a2e-4217-a446-c6a9824aeae7",             "82febdc2-0700-4801-a4a1-7c5a8322a485"           ],           "investigation_ids": [             "fd3c52f2-d230-4718-a336-92ba093867b0"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "49f88478-17fb-4b26-b4dc-53acd5024db2"           ],           "new_feature_ids": [             "bea09199-0227-42cf-8700-e302e8e6cdb4"           ],           "new_lead_ids": [             "1cb65589-643d-42b0-8911-ed6254646e44"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "bea09199-0227-42cf-8700-e302e8e6cdb4"           ]         },         "sha256": "9119291bfaa41682f3d7c9cb90811f52a0ff23c98a709d5272a3e6af46a6ac58",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 1,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "subdomains": {       "returncode": 0,       "seconds": 0.626,       "stderr_tail": "",       "summary": {         "application_ids": [           "3f15da4f-b24e-4f96-ba54-e3b1ff006221",           "0a0ba6ed-79c8-448e-9b74-20350261025b"         ],         "applications": 2,         "artifact_label": "subdomains",         "asset_ids": [           "8d9080f9-dc7b-4f7c-a19b-481a4fcc69ef",           "09a9237e-6cb7-4da1-86a1-667e004a7e09"         ],         "assets": 2,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 0,           "subdomains": 2         },         "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",         "entries_imported": 2,         "entries_seen": 3,         "evidence_id": "1e99b9b7-ab2a-402e-8c75-d4c6434342c2",         "evidence_sha256": "7465dd874680afccf5d1c53ac4d995aca2027defdb3d803c82cb8bee6a7481be",         "features_mapped": 2,         "formats": [           "recon-inventory:subdomain_list"         ],         "inventory_kind": "subdomain_list",         "leads_created": 2,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "72b77fac-9cbd-43de-8b2e-87e4596d6f9d",           "execution_authorized": false,           "hypotheses_created": 8,           "hypothesis_ids": [             "3069a216-2fc9-451e-b366-abe028df01dc",             "32311bde-7660-47b1-a2f0-fd64c4a0a238",             "f4f0718a-defd-4332-8eb3-129e53b371c0",             "d0b8b714-ee70-40bc-847a-e5a39b663d00",             "c0e8738e-d7d8-41b1-bed9-da414823d448",             "aa413cda-1c8b-4fa3-8827-63b5802e6cfc",             "72ea3e80-237a-48fc-97e2-5bae3fdda754",             "e46afb76-e4a3-4fe2-b20c-2d4409845300"           ],           "investigation_ids": [             "d39c0d2c-3e4b-44e3-bd6a-4f7d0775d5d4",             "7d26b289-8673-4c87-85d9-211fffc59679"           ],           "investigations_created": 2,           "new_evidence_count": 1,           "new_evidence_ids": [             "1e99b9b7-ab2a-402e-8c75-d4c6434342c2"           ],           "new_feature_ids": [             "33b62c4e-e4be-4f0d-af90-4fdd72455175",             "79c1abf6-c6ab-492d-8279-11f97ee4e703"           ],           "new_lead_ids": [             "96333834-35d4-4d17-97d9-30f21eb64cd2",             "b87679c5-2581-4a1d-90fd-8d5f7fd7e55f"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "33b62c4e-e4be-4f0d-af90-4fdd72455175",             "79c1abf6-c6ab-492d-8279-11f97ee4e703"           ]         },         "sha256": "63db772ae6d107cab04ed63a6a41f97fb1a976880758aabbeaab75f38e9acecf",         "skipped": {           "invalid": 1,           "out_of_scope": 1,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 0       }     }   },   "investigations": 7,   "leads": 7 }
```

### protobuf_descriptor

| Check | Result |
|---|---|
| binary_descriptor_decoded | True |
| features_and_leads_created | True |
| reentry_investigations_hypotheses_created | True |
| protocol_hypotheses_needs_context | True |
| evidence_integrity_verified | True |
| negative_malformed_refused | True |

```json
{   "cli_seconds": 0.957,   "features": 3,   "hypotheses": 23,   "investigations": 3,   "leads": 11,   "summary": {     "features_mapped": 3,     "formats": [       "protobuf-descriptor-set"     ],     "leads_created": 11   } }
```

### graphql_introspection

| Check | Result |
|---|---|
| prepare_only_no_network_and_redacted_header | True |
| pending_approval_no_request | True |
| approved_execute_once | True |
| schema_import_created_features_leads_hypotheses | True |
| research_reentry_created_investigations_hypotheses | True |
| approval_consumed_and_replay_refused | True |
| response_evidence_persisted | True |

```json
{   "approval_state": "CONSUMED",   "evidence_records": 5,   "features": 2,   "hypotheses": 20,   "leads": 3,   "plan_seconds": 0.397,   "schema_imported": true,   "server_requests": 1,   "status": "COMPLETED" }
```

### traffic_replay_and_volatility

| Check | Result |
|---|---|
| governed_replay_executed | True |
| behavior_diff_and_introduced_content_recorded | True |
| diff_evidence_contains_no_raw_token_values | True |
| lead_created | True |
| volatility_stable_and_volatile_classified | True |

```json
{   "evidence_records": 2,   "introduced_token_count": 3,   "introduced_token_ratio": 0.428571,   "live_latest_status": 200,   "replay_requests": 2,   "server_requests": 2,   "stable_status": "STABLE",   "volatile_status": "VOLATILE" }
```

### report_formats

| Check | Result |
|---|---|
| all_seven_formats_exported | True |
| pdf_is_valid_ascii_pdf | True |
| sarif_junit_csv_parseable | True |
| new_formats_redact_secret_patterns | True |
| html_escapes_title | True |
| cli_json_summary_returned | True |

```json
{   "csv": {     "bytes": 621,     "cli_seconds": 0.349,     "media_type": "text/csv; charset=utf-8"   },   "html": {     "bytes": 953,     "cli_seconds": 0.391,     "media_type": "text/html; charset=utf-8"   },   "json": {     "bytes": 800,     "cli_seconds": 0.368,     "media_type": "application/json; charset=utf-8"   },   "junit": {     "bytes": 915,     "cli_seconds": 0.341,     "media_type": "application/xml; charset=utf-8"   },   "markdown": {     "bytes": 113,     "cli_seconds": 0.359,     "media_type": "text/markdown; charset=utf-8"   },   "pdf": {     "bytes": 1013,     "cli_seconds": 0.32,     "media_type": "application/pdf"   },   "sarif": {     "bytes": 2458,     "cli_seconds": 0.363,     "media_type": "application/sarif+json; charset=utf-8"   } }
```

### session_cookie_import

| Check | Result |
|---|---|
| matched_host_cookie_imported | True |
| owner_only_0600_header_file | True |
| raw_value_not_in_cli_output | True |
| out_of_scope_origin_refused_without_write | True |
| network_request_sent | True |

```json
{   "cli_seconds": 0.49,   "cookie_count": 1,   "cookie_names": [     "session"   ],   "denied_seconds": 0.357,   "permissions": "0600" }
```

### platform_health

| Check | Result |
|---|---|
| doctor_cli_returned_report | True |
| core_checks_ready | True |
| optional_dependency_statuses_report_with_guidance | True |
| external_features_disabled_by_policy | True |
| no_network_request_sent | True |

```json
{   "cli_seconds": 0.397,   "missing_optional": [],   "overall": "READY_WITH_DISABLED_EXTERNAL_FEATURES",   "statuses": {     "browser_mcp": "READY",     "cryptography": "READY",     "evidence_store": "READY",     "external_mcp_tools": "DISABLED_BY_POLICY",     "external_model_providers": "DISABLED_BY_POLICY",     "graphql_introspection": "READY",     "local_deterministic_provider": "READY",     "oast_local_receiver": "READY",     "protobuf_descriptor_set": "READY",     "python_runtime": "READY",     "report_formats": "READY",     "sqlite_state": "READY",     "strict_dns_resolver": "READY"   } }
```

### unfamiliar_app_black_box

| Check | Result |
|---|---|
| two_unfamiliar_loopback_apps_black_box | True |
| all_11_seeded_findings_confirmed | True |
| zero_false_positives_false_negatives_controls_confirmed | True |
| all_11_reportable_with_panel_and_ready_reports | True |
| all_evidence_integrity_verified | True |
| research_reentry_applied | True |

```json
{   "applications": [     {       "confirmed_pairs": 9,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 34,         "COMPLETED": 279       },       "false_positives": 0,       "features": 18,       "hunt_seconds": 12.988,       "id": "borealis_freight_portal",       "missing_seeds": 0,       "name": "Borealis Freight Portal (unfamiliar server-rendered portal)",       "operations": 313,       "operations_by_class": {         "READ_ONLY": 313       },       "policy_outcomes": {         "ALLOW": 279,         "DENY": 34       },       "reentry_exercised": true,       "reportable": 9,       "reports_auto_submitted": false,       "reports_ready": 9,       "server_requests": 280     },     {       "confirmed_pairs": 2,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 10,         "COMPLETED": 200       },       "false_positives": 0,       "features": 12,       "hunt_seconds": 12.068,       "id": "helios_chat_spa",       "missing_seeds": 0,       "name": "Helios Chat (unfamiliar SPA/API/browser application)",       "operations": 210,       "operations_by_class": {         "READ_ONLY": 210       },       "policy_outcomes": {         "ALLOW": 200,         "DENY": 10       },       "reentry_exercised": false,       "reportable": 2,       "reports_auto_submitted": false,       "reports_ready": 2,       "server_requests": 205     }   ],   "artifact_written": "/tmp/zetsu-convergence-xryrhgho/black_box/operational-qualification.json",   "seconds": 30.788,   "summary": {     "all_hunts_completed": true,     "applications": 2,     "controls_confirmed": 0,     "evidence_integrity_failures": 0,     "evidence_verified_reads": 518,     "false_negatives": 0,     "false_positives": 0,     "panel_passed_findings": 11,     "reportable_findings": 11,     "seeds_confirmed": 11,     "seeds_declared": 11,     "total_evidence_records": 518,     "total_feature_paths": 31,     "total_findings": 11,     "total_hypotheses": 314,     "total_reentry_events": 1,     "total_reports": 11,     "total_sweep_skipped": 0,     "unique_confirmed_subclasses": 10,     "unique_exercised_subclasses": 17   } }
```

### full_53_class_qualification_reference

| Check | Result |
|---|---|
| committed_53_class_artifact_verified | True |
| positive_seeds_55_of_55 | True |
| controls_zero_confirmed | True |
| evidence_integrity_no_failures | True |

```json
{   "approvals_consumed": 121,   "approvals_total": 122,   "browser_identity_sessions_status": "COMPLETED",   "classes_exercised": 53,   "classes_total": 53,   "combined_controls_confirmed": 0,   "combined_negative_total": 65,   "combined_positive_confirmed": 66,   "combined_positive_total": 66,   "evidence_integrity_failures": 0,   "evidence_records": 2659,   "evidence_verified_reads": 2659,   "failures": [],   "live_matrix_classes": 42,   "live_matrix_control_total": 54,   "live_matrix_controls_confirmed": 0,   "live_matrix_controls_tested": 54,   "live_matrix_seed_confirmed": 55,   "live_matrix_seed_total": 55,   "live_matrix_status_counts": {     "COMPLETED": 42   },   "soak_status": "OK",   "specialized_classes": 11,   "specialized_status_counts": {     "COMPLETED": 11   },   "status_counts": {     "LIVE_SWEEP_CONFIRMED": 42,     "SPECIALIZED_WORKFLOW_CONFIRMED": 11   } }
```

## Reproducible Commands

```bash
PYTHONPATH=src python3 scripts/run_convergence_qualification.py
```

Targeted regression tests for the convergence batches:

```bash
PYTHONPATH=src python3 -m unittest tests.test_recon_inventory \
  tests.test_protobuf_descriptor tests.test_graphql_introspection \
  tests.test_response_differential tests.test_report_formats \
  tests.test_session_import tests.test_platform_health -v
```

## Limitations

- All application and capability traffic is controlled loopback only.
- The unfamiliar-app black-box component reuses the existing two-app operational qualification runner and is supplementary to the committed full 53-class controlled qualification artifact.
- External model providers, external MCP execution and other deliberately disabled capabilities remain recorded as dependency/configuration or governance-controlled items in the convergence ledger.


## Final Regression and Release Gate

Run after all convergence implementation and documentation updates:

- Command: `./scripts/release_check.sh --with-soak`
- Result: **OK**
- Full suite: **`Ran 2733 tests in 745.240s (313 jobs, 4 workers)` — `OK (skipped=1)`**
- Architecture registry: **OK** — 355 entries; implementation `{'COMPLETE': 20, 'MISSING': 1, 'PARTIAL': 334}`; runtime `{'BLOCKED': 1, 'DISABLED': 11, 'LOCAL_REAL_IMPLEMENTATION': 219, 'SYNTHETIC_OR_MOCK': 124}`; governance `{'APPROVED': 353, 'DEFERRED_BY_RESEARCHER': 2}`
- Live transport gate: **enabled in source, wrong/missing activation token still refused**
- Mock soak: **OK** — cycle 1 `11.0s, 9786500 bytes, 4532817 allocated, RSS 65936 KB, findings 10`; cycle 2 `10.02s, 9811124 bytes, 4550181 allocated, RSS 66572 KB, findings 10`; growth checks evaluated
- Engine smoke: `python3 scripts/verify_engines.py` → **18/18 checks pass** directly after broker child-path fix `2c1ab03`
- Convergence qualification: **9/9 qualifiers PASS**, 0 failures; controlled loopback only; no external target or service contacted
- Targeted convergence/related suite before the final gate: **140 tests OK** in 58.499s (plus focused reruns after GraphQL re-entry wiring)

This report records controlled-loopback qualification only. External-target
performance is not claimed, and dependency/governance-gated capabilities
(live gRPC/WebSocket active transports, real-time browser WS frames, external
model-provider adapter/credentials, external OSINT/cloud inventory, and
non-canonical candidate classes requiring DDR-02 decisions) remain unclaimed in
`docs/architecture/competitor-capability-convergence-ledger.md`.
