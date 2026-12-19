# Zetsu Capability Convergence Qualification Report

Generated: 2026-12-19T03:41:00Z
Verdict: **PASS**

## Executive Summary

This report records controlled loopback practical qualification of the competitor capability convergence batches. It does not measure external-target performance and no external target or service was contacted.

- Qualifiers passed: **9 / 9**
- Failures: **0**
- Total wall time: **42.863s**; child max RSS: **199120 KB**
- Python 3.12.3 on Linux-6.8.0-155-generic-x86_64-with-glibc2.39 (4 CPU)
- Network scope: controlled loopback only; no external target contacted
- Repository state at run start: branch `main`, HEAD `446e1444aecb431a6a1e6d46f8400c135b8407eb`, working_tree_clean=False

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
{   "evidence_records": 4,   "features": 7,   "hypotheses": 28,   "imports": {     "dns": {       "returncode": 0,       "seconds": 0.711,       "stderr_tail": "",       "summary": {         "application_ids": [           "3c2a79a4-e529-418e-a87b-985c0be1f635"         ],         "applications": 1,         "artifact_label": "dns",         "asset_ids": [           "313538dd-faf0-4af2-bc50-91fd6154febe"         ],         "assets": 1,         "counts": {           "dns_records": 3,           "http_endpoints": 0,           "services": 0,           "subdomains": 0         },         "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",         "entries_imported": 3,         "entries_seen": 3,         "evidence_id": "f5e0ab6b-11bb-4ec3-81fc-e4f500063791",         "evidence_sha256": "dee3e5f4e80f848aebb848aaf7e037143e9e585dcf4309f590cfe28e9e37deab",         "features_mapped": 3,         "formats": [           "recon-inventory:dns_json"         ],         "inventory_kind": "dns_json",         "leads_created": 3,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",           "execution_authorized": false,           "hypotheses_created": 12,           "hypothesis_ids": [             "ece1c79a-337a-4870-ba45-1905fcad45d0",             "369bd0f6-f3b8-453f-852f-166cca3c79a4",             "a8c38a17-d1ca-4054-a2d8-3bf5c2162f5f",             "13a40b24-6afa-4184-85e1-939779b9cc6a",             "f28f9d1f-6028-4161-9ff7-a8c1d3f81f93",             "4b6ddc7d-5cff-4e5d-a6b6-4f97f3248f34",             "7abc70bc-9d68-4a4f-98b0-4b6799b2c2ac",             "303c0fde-6cf3-4891-843c-acdbe290f758",             "01758b11-8b1d-4162-a549-a68d677e98b2",             "c48e3c15-7f29-4043-80a6-22fd8227ae0a",             "4475704a-c7f2-4f0a-9c7d-03413ef3c7ca",             "de5f093f-3b33-4f34-a345-8679eedb5b4b"           ],           "investigation_ids": [             "5909347f-1097-48ed-a801-4299c82e2454",             "f0df8c07-dbfb-41ea-bec9-08bf0d0f4641",             "f12a33f7-201c-4b90-bb8a-752e0bf8116b"           ],           "investigations_created": 3,           "new_evidence_count": 1,           "new_evidence_ids": [             "f5e0ab6b-11bb-4ec3-81fc-e4f500063791"           ],           "new_feature_ids": [             "31f18296-517c-417a-b962-8ae65e897c65",             "6e71ae28-a8b6-4940-9123-1cbcda24e3cb",             "7b059afa-fd88-4b08-906e-6fd1a96191a0"           ],           "new_lead_ids": [             "0777d4c6-ad6a-4b5b-a4fe-47889ac87ba5",             "914ecc09-c96e-470a-a548-f8723c42ca21",             "a1d5fd6b-5147-4b81-9fdb-a97a7f6f09ab"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "31f18296-517c-417a-b962-8ae65e897c65",             "6e71ae28-a8b6-4940-9123-1cbcda24e3cb",             "7b059afa-fd88-4b08-906e-6fd1a96191a0"           ]         },         "sha256": "c57a09083241187cbf1c1257c1f17c103785f9e33255f5048b448510e3a1d56e",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "httpx": {       "returncode": 0,       "seconds": 0.585,       "stderr_tail": "",       "summary": {         "application_ids": [           "3c2a79a4-e529-418e-a87b-985c0be1f635"         ],         "applications": 1,         "artifact_label": "httpx",         "asset_ids": [           "313538dd-faf0-4af2-bc50-91fd6154febe"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 1,           "services": 0,           "subdomains": 0         },         "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",         "entries_imported": 1,         "entries_seen": 3,         "evidence_id": "956368e6-1c22-46e7-98bd-678bde046fc3",         "evidence_sha256": "b708f03c168e83cba1fb89a0ea02f07418588adc340108674ce88c192087567c",         "features_mapped": 1,         "formats": [           "recon-inventory:httpx_jsonl"         ],         "inventory_kind": "httpx_jsonl",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "8b0ca7b4-5124-4a8b-9bef-7d72ecd3aff4",             "bc48cda1-5c66-4b16-9249-7357d603b275",             "158b5d0b-1fe8-494f-a567-d6b99dda7ddb",             "3e6c8902-d400-4e46-8886-cf7c4e86cd90"           ],           "investigation_ids": [             "2770c523-0224-43c7-9bc1-f4b553d7cdfc"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "956368e6-1c22-46e7-98bd-678bde046fc3"           ],           "new_feature_ids": [             "70a1264f-e932-4645-8af8-d484680e6e5f"           ],           "new_lead_ids": [             "0865d10e-23b6-41ad-a9fa-724e6fe31298"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "70a1264f-e932-4645-8af8-d484680e6e5f"           ]         },         "sha256": "93bf6d1e91e41caee3c8d85b3ec81a2fd7262cde2ef537262e4ef60e642147d4",         "skipped": {           "invalid": 0,           "out_of_scope": 1,           "policy_refused": 1,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 1       }     },     "nmap": {       "returncode": 0,       "seconds": 0.551,       "stderr_tail": "",       "summary": {         "application_ids": [           "3c2a79a4-e529-418e-a87b-985c0be1f635"         ],         "applications": 1,         "artifact_label": "nmap",         "asset_ids": [           "313538dd-faf0-4af2-bc50-91fd6154febe"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 1,           "subdomains": 0         },         "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",         "entries_imported": 1,         "entries_seen": 1,         "evidence_id": "775b6816-f673-47f4-98eb-b89170f99e0b",         "evidence_sha256": "06b7648ba616fa1342e1fb7dff3c000a0f38472b8a9a46b8c66fd6b4f1f5c81b",         "features_mapped": 1,         "formats": [           "recon-inventory:nmap_xml"         ],         "inventory_kind": "nmap_xml",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "f0a6a1d3-4c91-4ad4-82ed-ceb41f18fb6d",             "fb289f37-4bbd-45f7-a813-e77864639119",             "d1fcd533-8401-437a-af43-98a63334bf4e",             "fd9d97b9-5a0d-4e71-8eb8-a8f0f022fd4d"           ],           "investigation_ids": [             "2d63af43-3b74-4b6d-a014-908a570b647f"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "775b6816-f673-47f4-98eb-b89170f99e0b"           ],           "new_feature_ids": [             "13357b0b-5d0e-429a-b854-ebed6dfa9d5d"           ],           "new_lead_ids": [             "7f931b71-5c9d-4e9b-affd-916a47cd5b15"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "13357b0b-5d0e-429a-b854-ebed6dfa9d5d"           ]         },         "sha256": "9119291bfaa41682f3d7c9cb90811f52a0ff23c98a709d5272a3e6af46a6ac58",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 1,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "subdomains": {       "returncode": 0,       "seconds": 0.855,       "stderr_tail": "",       "summary": {         "application_ids": [           "1e096c0f-de75-46c9-bc68-e53513e1584c",           "3c2a79a4-e529-418e-a87b-985c0be1f635"         ],         "applications": 2,         "artifact_label": "subdomains",         "asset_ids": [           "0ffb0847-e0ff-44df-99a1-2dcef7062cf7",           "313538dd-faf0-4af2-bc50-91fd6154febe"         ],         "assets": 2,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 0,           "subdomains": 2         },         "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",         "entries_imported": 2,         "entries_seen": 3,         "evidence_id": "c1b256c3-4a1e-46e2-bc7c-0b4dae8c29f6",         "evidence_sha256": "7465dd874680afccf5d1c53ac4d995aca2027defdb3d803c82cb8bee6a7481be",         "features_mapped": 2,         "formats": [           "recon-inventory:subdomain_list"         ],         "inventory_kind": "subdomain_list",         "leads_created": 2,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "6a197f9e-4030-4f5a-b181-08d8751de0a2",           "execution_authorized": false,           "hypotheses_created": 8,           "hypothesis_ids": [             "0eaad15b-0266-4013-b076-deecc817d771",             "a9080437-efb2-465f-931a-2c32874e060a",             "61619953-cee1-4443-b310-f1e3ae43c2bb",             "5493d48a-3289-49f4-8ff9-cd61d3fe8000",             "065180a1-a418-4141-afd9-5106a055a30a",             "daef2a7f-f731-426b-9061-1d2e011b3dc3",             "913fbce0-71e3-4389-bcf4-f265edeeca57",             "5cc3a0cf-9da8-42c3-8549-2f41807489c4"           ],           "investigation_ids": [             "7c6784cb-57f2-4aad-99f8-d139c7709bc1",             "21c01d66-2a05-4da6-af7b-701f43680d68"           ],           "investigations_created": 2,           "new_evidence_count": 1,           "new_evidence_ids": [             "c1b256c3-4a1e-46e2-bc7c-0b4dae8c29f6"           ],           "new_feature_ids": [             "87047389-71e8-48fb-b466-959747d7110b",             "ab3b7abe-6c79-43f6-b426-d933d1b5e1a5"           ],           "new_lead_ids": [             "451fee20-1e8a-4e96-8584-23a763369429",             "526b6f30-e1b9-4b97-a957-d8808f985a39"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "87047389-71e8-48fb-b466-959747d7110b",             "ab3b7abe-6c79-43f6-b426-d933d1b5e1a5"           ]         },         "sha256": "63db772ae6d107cab04ed63a6a41f97fb1a976880758aabbeaab75f38e9acecf",         "skipped": {           "invalid": 1,           "out_of_scope": 1,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 0       }     }   },   "investigations": 7,   "leads": 7 }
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
{   "cli_seconds": 0.832,   "features": 3,   "hypotheses": 23,   "investigations": 3,   "leads": 11,   "summary": {     "features_mapped": 3,     "formats": [       "protobuf-descriptor-set"     ],     "leads_created": 11   } }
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
{   "approval_state": "CONSUMED",   "evidence_records": 5,   "features": 2,   "hypotheses": 20,   "leads": 3,   "plan_seconds": 0.481,   "schema_imported": true,   "server_requests": 1,   "status": "COMPLETED" }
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
{   "csv": {     "bytes": 621,     "cli_seconds": 0.401,     "media_type": "text/csv; charset=utf-8"   },   "html": {     "bytes": 952,     "cli_seconds": 0.445,     "media_type": "text/html; charset=utf-8"   },   "json": {     "bytes": 799,     "cli_seconds": 0.397,     "media_type": "application/json; charset=utf-8"   },   "junit": {     "bytes": 915,     "cli_seconds": 0.41,     "media_type": "application/xml; charset=utf-8"   },   "markdown": {     "bytes": 112,     "cli_seconds": 0.454,     "media_type": "text/markdown; charset=utf-8"   },   "pdf": {     "bytes": 1013,     "cli_seconds": 0.428,     "media_type": "application/pdf"   },   "sarif": {     "bytes": 2458,     "cli_seconds": 0.446,     "media_type": "application/sarif+json; charset=utf-8"   } }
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
{   "cli_seconds": 0.528,   "cookie_count": 1,   "cookie_names": [     "session"   ],   "denied_seconds": 0.402,   "permissions": "0600" }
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
{   "cli_seconds": 0.437,   "missing_optional": [],   "overall": "READY_WITH_DISABLED_EXTERNAL_FEATURES",   "statuses": {     "browser_mcp": "READY",     "cryptography": "READY",     "evidence_store": "READY",     "external_mcp_tools": "DISABLED_BY_POLICY",     "external_model_providers": "DISABLED_BY_POLICY",     "graphql_introspection": "READY",     "local_deterministic_provider": "READY",     "oast_local_receiver": "READY",     "protobuf_descriptor_set": "READY",     "python_runtime": "READY",     "report_formats": "READY",     "sqlite_state": "READY",     "strict_dns_resolver": "READY"   } }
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
{   "applications": [     {       "confirmed_pairs": 9,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 34,         "COMPLETED": 279       },       "false_positives": 0,       "features": 18,       "hunt_seconds": 13.563,       "id": "borealis_freight_portal",       "missing_seeds": 0,       "name": "Borealis Freight Portal (unfamiliar server-rendered portal)",       "operations": 313,       "operations_by_class": {         "READ_ONLY": 313       },       "policy_outcomes": {         "ALLOW": 279,         "DENY": 34       },       "reentry_exercised": true,       "reportable": 9,       "reports_auto_submitted": false,       "reports_ready": 9,       "server_requests": 280     },     {       "confirmed_pairs": 2,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 10,         "COMPLETED": 200       },       "false_positives": 0,       "features": 12,       "hunt_seconds": 12.43,       "id": "helios_chat_spa",       "missing_seeds": 0,       "name": "Helios Chat (unfamiliar SPA/API/browser application)",       "operations": 210,       "operations_by_class": {         "READ_ONLY": 210       },       "policy_outcomes": {         "ALLOW": 200,         "DENY": 10       },       "reentry_exercised": false,       "reportable": 2,       "reports_auto_submitted": false,       "reports_ready": 2,       "server_requests": 205     }   ],   "artifact_written": "/tmp/zetsu-convergence-ktgi78hb/black_box/operational-qualification.json",   "seconds": 32.973,   "summary": {     "all_hunts_completed": true,     "applications": 2,     "controls_confirmed": 0,     "evidence_integrity_failures": 0,     "evidence_verified_reads": 518,     "false_negatives": 0,     "false_positives": 0,     "panel_passed_findings": 11,     "reportable_findings": 11,     "seeds_confirmed": 11,     "seeds_declared": 11,     "total_evidence_records": 518,     "total_feature_paths": 31,     "total_findings": 11,     "total_hypotheses": 314,     "total_reentry_events": 1,     "total_reports": 11,     "total_sweep_skipped": 0,     "unique_confirmed_subclasses": 10,     "unique_exercised_subclasses": 17   } }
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
