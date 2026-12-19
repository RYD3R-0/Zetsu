# Zetsu Capability Convergence Qualification Report

Generated: 2026-12-19T10:12:01Z
Verdict: **PASS**

## Executive Summary

This report records controlled loopback practical qualification of the competitor capability convergence batches. It does not measure external-target performance and no external target or service was contacted.

- Qualifiers passed: **9 / 9**
- Failures: **0**
- Total wall time: **28.452s**; child max RSS: **198852 KB**
- Python 3.12.3 on Linux-6.8.0-155-generic-x86_64-with-glibc2.39 (4 CPU)
- Network scope: controlled loopback only; no external target contacted
- Repository state at run start: branch `mission/final-completion`, HEAD `276d36e7840b3a646395bceff55d4dbf39717934`, working_tree_clean=False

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
{   "evidence_records": 4,   "features": 7,   "hypotheses": 28,   "imports": {     "dns": {       "returncode": 0,       "seconds": 0.431,       "stderr_tail": "",       "summary": {         "application_ids": [           "2c44b782-899d-4e66-b306-4856bf26ace2"         ],         "applications": 1,         "artifact_label": "dns",         "asset_ids": [           "790fcffb-f050-4c2b-b682-a3f5ef5a153b"         ],         "assets": 1,         "counts": {           "dns_records": 3,           "http_endpoints": 0,           "services": 0,           "subdomains": 0         },         "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",         "entries_imported": 3,         "entries_seen": 3,         "evidence_id": "6c4fbff1-2733-4336-aac4-f5003c27f41e",         "evidence_sha256": "dee3e5f4e80f848aebb848aaf7e037143e9e585dcf4309f590cfe28e9e37deab",         "features_mapped": 3,         "formats": [           "recon-inventory:dns_json"         ],         "inventory_kind": "dns_json",         "leads_created": 3,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",           "execution_authorized": false,           "hypotheses_created": 12,           "hypothesis_ids": [             "9f0f3b6f-8d0c-472c-bf23-63bf26681dcf",             "5994d7df-863e-4323-8bf9-865253361750",             "c531267a-85fe-4656-b9bb-37908b92f0ad",             "0f13cdbb-32a1-4fae-aa98-8ca11db8fa47",             "c081ff4e-3ff2-43a2-8f47-cafa1c9e3711",             "f73a898b-4f86-4c0a-ab71-30c3ab0677c9",             "802b9634-e244-4d9f-86be-924f4b3cb595",             "1dcf8f23-fa86-4e89-87f2-715fed25a88f",             "eac26347-a35d-4751-aa42-f6bc7fef99d7",             "6551d7f2-f0dd-4d5d-b08c-ea2c3581b371",             "2ca8085f-a6ec-4b1a-b596-63ad366d66c5",             "443a4b3b-95c0-4189-9b7d-070939f267af"           ],           "investigation_ids": [             "c0ba96de-2ed8-4b31-aaa7-a8c2bc234e21",             "438d881b-e214-4c06-a367-6b5a929b037e",             "f9ed855f-4f5c-4a6f-af21-5aff576b66a1"           ],           "investigations_created": 3,           "new_evidence_count": 1,           "new_evidence_ids": [             "6c4fbff1-2733-4336-aac4-f5003c27f41e"           ],           "new_feature_ids": [             "8f9f5b83-ca65-4f6e-b6b7-1263f0ab1959",             "afacf337-f8b5-43f8-8019-efcec842aa74",             "da749801-5634-4d24-91a4-8f0502c9f06d"           ],           "new_lead_ids": [             "7e770c9d-debc-4370-a42d-df5fa04e4553",             "995cc251-db4e-4d21-9a10-3059894a24ae",             "9aad2479-00f6-4ffa-a1b4-8fa0cf59463d"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "8f9f5b83-ca65-4f6e-b6b7-1263f0ab1959",             "afacf337-f8b5-43f8-8019-efcec842aa74",             "da749801-5634-4d24-91a4-8f0502c9f06d"           ]         },         "sha256": "c57a09083241187cbf1c1257c1f17c103785f9e33255f5048b448510e3a1d56e",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "httpx": {       "returncode": 0,       "seconds": 0.352,       "stderr_tail": "",       "summary": {         "application_ids": [           "2c44b782-899d-4e66-b306-4856bf26ace2"         ],         "applications": 1,         "artifact_label": "httpx",         "asset_ids": [           "790fcffb-f050-4c2b-b682-a3f5ef5a153b"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 1,           "services": 0,           "subdomains": 0         },         "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",         "entries_imported": 1,         "entries_seen": 3,         "evidence_id": "08690953-5e3b-4214-8c40-f3bd9421a934",         "evidence_sha256": "b708f03c168e83cba1fb89a0ea02f07418588adc340108674ce88c192087567c",         "features_mapped": 1,         "formats": [           "recon-inventory:httpx_jsonl"         ],         "inventory_kind": "httpx_jsonl",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "0e0cdf76-ad46-401a-aca7-0f7e338cba1d",             "4d101c6b-bee5-4c99-96ac-cdcb33244b06",             "155330ae-cf34-4339-832c-8e68623f8425",             "2b2cfca1-5b27-4790-bad1-72776af54f72"           ],           "investigation_ids": [             "4ab41743-ace3-4c62-a34a-a4bb58a570aa"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "08690953-5e3b-4214-8c40-f3bd9421a934"           ],           "new_feature_ids": [             "1be2453e-abf1-45a5-ad2b-b52e8af555f2"           ],           "new_lead_ids": [             "fbd173cc-f5f9-43a1-ae69-90e8046860f9"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "1be2453e-abf1-45a5-ad2b-b52e8af555f2"           ]         },         "sha256": "93bf6d1e91e41caee3c8d85b3ec81a2fd7262cde2ef537262e4ef60e642147d4",         "skipped": {           "invalid": 0,           "out_of_scope": 1,           "policy_refused": 1,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 1       }     },     "nmap": {       "returncode": 0,       "seconds": 0.439,       "stderr_tail": "",       "summary": {         "application_ids": [           "2c44b782-899d-4e66-b306-4856bf26ace2"         ],         "applications": 1,         "artifact_label": "nmap",         "asset_ids": [           "790fcffb-f050-4c2b-b682-a3f5ef5a153b"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 1,           "subdomains": 0         },         "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",         "entries_imported": 1,         "entries_seen": 1,         "evidence_id": "2b4099e2-e289-4b31-8303-7c591481fb66",         "evidence_sha256": "06b7648ba616fa1342e1fb7dff3c000a0f38472b8a9a46b8c66fd6b4f1f5c81b",         "features_mapped": 1,         "formats": [           "recon-inventory:nmap_xml"         ],         "inventory_kind": "nmap_xml",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "112a92b4-fc4e-42e9-8e72-128c3b195a7e",             "3a6fa65b-598a-40f0-95ad-945b5d61f790",             "cb06f8b3-fb47-45fb-a621-f4020b073453",             "1335e1a4-6bcc-4c2f-af50-135597c3f656"           ],           "investigation_ids": [             "f2be7577-426a-4ddc-9755-b43fc8785347"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "2b4099e2-e289-4b31-8303-7c591481fb66"           ],           "new_feature_ids": [             "d70cc1ce-34b6-4e94-918e-79f1424fb61c"           ],           "new_lead_ids": [             "3ede8a82-9d36-44ee-9727-f6a739f425c2"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "d70cc1ce-34b6-4e94-918e-79f1424fb61c"           ]         },         "sha256": "9119291bfaa41682f3d7c9cb90811f52a0ff23c98a709d5272a3e6af46a6ac58",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 1,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "subdomains": {       "returncode": 0,       "seconds": 0.432,       "stderr_tail": "",       "summary": {         "application_ids": [           "3923ef9a-29a6-439d-b8a4-2588aa259987",           "2c44b782-899d-4e66-b306-4856bf26ace2"         ],         "applications": 2,         "artifact_label": "subdomains",         "asset_ids": [           "8b52496f-c273-41bf-8836-2fb640c1eb08",           "790fcffb-f050-4c2b-b682-a3f5ef5a153b"         ],         "assets": 2,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 0,           "subdomains": 2         },         "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",         "entries_imported": 2,         "entries_seen": 3,         "evidence_id": "e2d3790e-78a2-4b92-8dbe-d1cf199521c4",         "evidence_sha256": "7465dd874680afccf5d1c53ac4d995aca2027defdb3d803c82cb8bee6a7481be",         "features_mapped": 2,         "formats": [           "recon-inventory:subdomain_list"         ],         "inventory_kind": "subdomain_list",         "leads_created": 2,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "e275eb6c-88d2-4d11-b693-4e7940c895b0",           "execution_authorized": false,           "hypotheses_created": 8,           "hypothesis_ids": [             "7256283a-8d35-4480-82fd-7f8b1b95e39e",             "e78205b8-a068-4036-ae82-170723ae78c2",             "f0f6619b-0b7e-402e-bd4d-7ca5123e5dad",             "c1883197-2ef8-4425-b82c-7e9dfd10bb45",             "b4ef692e-6eae-41ac-b841-5cef29e86721",             "4dca1089-65b1-437b-8e68-592cf65c5f7f",             "a9f9e0b7-07ea-4ea0-a394-a7f3ea92234a",             "143c71b6-2325-4017-bf38-85a0127d66e8"           ],           "investigation_ids": [             "b90af50e-bd97-46b9-936e-f8f82186c956",             "f2f92203-28da-4e4f-a717-ae399af10ff8"           ],           "investigations_created": 2,           "new_evidence_count": 1,           "new_evidence_ids": [             "e2d3790e-78a2-4b92-8dbe-d1cf199521c4"           ],           "new_feature_ids": [             "3a8bd133-d2fa-498e-a8ab-418882f55744",             "59e2f9f1-5e57-473d-ad94-012a6ecbfbcd"           ],           "new_lead_ids": [             "35b0b435-87f4-40be-b62b-f9bf03bc6216",             "4ce4b349-12b7-4506-ab67-4867e6c420cf"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "3a8bd133-d2fa-498e-a8ab-418882f55744",             "59e2f9f1-5e57-473d-ad94-012a6ecbfbcd"           ]         },         "sha256": "63db772ae6d107cab04ed63a6a41f97fb1a976880758aabbeaab75f38e9acecf",         "skipped": {           "invalid": 1,           "out_of_scope": 1,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 0       }     }   },   "investigations": 7,   "leads": 7 }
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
{   "cli_seconds": 0.565,   "features": 3,   "hypotheses": 23,   "investigations": 3,   "leads": 11,   "summary": {     "features_mapped": 3,     "formats": [       "protobuf-descriptor-set"     ],     "leads_created": 11   } }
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
{   "approval_state": "CONSUMED",   "evidence_records": 5,   "features": 2,   "hypotheses": 20,   "leads": 3,   "plan_seconds": 0.291,   "schema_imported": true,   "server_requests": 1,   "status": "COMPLETED" }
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
{   "csv": {     "bytes": 621,     "cli_seconds": 0.322,     "media_type": "text/csv; charset=utf-8"   },   "html": {     "bytes": 952,     "cli_seconds": 0.273,     "media_type": "text/html; charset=utf-8"   },   "json": {     "bytes": 799,     "cli_seconds": 0.299,     "media_type": "application/json; charset=utf-8"   },   "junit": {     "bytes": 915,     "cli_seconds": 0.275,     "media_type": "application/xml; charset=utf-8"   },   "markdown": {     "bytes": 112,     "cli_seconds": 0.277,     "media_type": "text/markdown; charset=utf-8"   },   "pdf": {     "bytes": 1013,     "cli_seconds": 0.284,     "media_type": "application/pdf"   },   "sarif": {     "bytes": 2458,     "cli_seconds": 0.276,     "media_type": "application/sarif+json; charset=utf-8"   } }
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
{   "cli_seconds": 0.311,   "cookie_count": 1,   "cookie_names": [     "session"   ],   "denied_seconds": 0.29,   "permissions": "0600" }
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
{   "cli_seconds": 0.305,   "missing_optional": [],   "overall": "READY_WITH_DISABLED_EXTERNAL_FEATURES",   "statuses": {     "browser_mcp": "READY",     "cryptography": "READY",     "evidence_store": "READY",     "external_mcp_tools": "DISABLED_BY_POLICY",     "external_model_providers": "DISABLED_BY_POLICY",     "graphql_introspection": "READY",     "local_deterministic_provider": "READY",     "oast_local_receiver": "READY",     "protobuf_descriptor_set": "READY",     "python_runtime": "READY",     "report_formats": "READY",     "sqlite_state": "READY",     "strict_dns_resolver": "READY"   } }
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
{   "applications": [     {       "confirmed_pairs": 9,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 34,         "COMPLETED": 279       },       "false_positives": 0,       "features": 18,       "hunt_seconds": 7.876,       "id": "borealis_freight_portal",       "missing_seeds": 0,       "name": "Borealis Freight Portal (unfamiliar server-rendered portal)",       "operations": 313,       "operations_by_class": {         "READ_ONLY": 313       },       "policy_outcomes": {         "ALLOW": 279,         "DENY": 34       },       "reentry_exercised": true,       "reportable": 9,       "reports_auto_submitted": false,       "reports_ready": 9,       "server_requests": 280     },     {       "confirmed_pairs": 2,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 10,         "COMPLETED": 200       },       "false_positives": 0,       "features": 12,       "hunt_seconds": 8.952,       "id": "helios_chat_spa",       "missing_seeds": 0,       "name": "Helios Chat (unfamiliar SPA/API/browser application)",       "operations": 210,       "operations_by_class": {         "READ_ONLY": 210       },       "policy_outcomes": {         "ALLOW": 200,         "DENY": 10       },       "reentry_exercised": false,       "reportable": 2,       "reports_auto_submitted": false,       "reports_ready": 2,       "server_requests": 205     }   ],   "artifact_written": "/tmp/zetsu-convergence-6_iwwqwp/black_box/operational-qualification.json",   "seconds": 21.492,   "summary": {     "all_hunts_completed": true,     "applications": 2,     "controls_confirmed": 0,     "evidence_integrity_failures": 0,     "evidence_verified_reads": 518,     "false_negatives": 0,     "false_positives": 0,     "panel_passed_findings": 11,     "reportable_findings": 11,     "seeds_confirmed": 11,     "seeds_declared": 11,     "total_evidence_records": 518,     "total_feature_paths": 31,     "total_findings": 11,     "total_hypotheses": 331,     "total_reentry_events": 1,     "total_reports": 11,     "total_sweep_skipped": 0,     "unique_confirmed_subclasses": 10,     "unique_exercised_subclasses": 17   } }
```

### full_53_class_qualification_reference

| Check | Result |
|---|---|
| committed_53_class_artifact_verified | True |
| positive_seeds_55_of_55 | True |
| controls_zero_confirmed | True |
| evidence_integrity_no_failures | True |

```json
{   "approvals_consumed": 120,   "approvals_total": 120,   "browser_identity_sessions_status": "COMPLETED",   "classes_exercised": 53,   "classes_total": 53,   "combined_controls_confirmed": 0,   "combined_negative_total": 65,   "combined_positive_confirmed": 66,   "combined_positive_total": 66,   "evidence_integrity_failures": 0,   "evidence_records": 2312,   "evidence_verified_reads": 2312,   "failures": [],   "live_matrix_classes": 42,   "live_matrix_control_total": 54,   "live_matrix_controls_confirmed": 0,   "live_matrix_controls_tested": 54,   "live_matrix_seed_confirmed": 55,   "live_matrix_seed_total": 55,   "live_matrix_status_counts": {     "COMPLETED": 42   },   "soak_status": "OK",   "specialized_classes": 11,   "specialized_status_counts": {     "COMPLETED": 11   },   "status_counts": {     "LIVE_SWEEP_CONFIRMED": 42,     "SPECIALIZED_WORKFLOW_CONFIRMED": 11   } }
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
