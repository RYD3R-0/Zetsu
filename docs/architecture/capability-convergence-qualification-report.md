# Zetsu Capability Convergence Qualification Report

Generated: 2026-12-19T02:50:07Z
Verdict: **PASS**

## Executive Summary

This report records controlled loopback practical qualification of the competitor capability convergence batches. It does not measure external-target performance and no external target or service was contacted.

- Qualifiers passed: **9 / 9**
- Failures: **0**
- Total wall time: **38.843s**; child max RSS: **198172 KB**
- Python 3.12.3 on Linux-6.8.0-155-generic-x86_64-with-glibc2.39 (4 CPU)
- Network scope: controlled loopback only; no external target contacted
- Repository state at run start: branch `main`, HEAD `7efb9a2e5d80d800cda7b698da0682c0b4a63c69`, working_tree_clean=True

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
{   "evidence_records": 4,   "features": 7,   "hypotheses": 28,   "imports": {     "dns": {       "returncode": 0,       "seconds": 0.647,       "stderr_tail": "",       "summary": {         "application_ids": [           "bab6cffb-46e6-4bb9-a2bd-c467bd235407"         ],         "applications": 1,         "artifact_label": "dns",         "asset_ids": [           "88791839-80c7-47b5-a632-bc7a95f43243"         ],         "assets": 1,         "counts": {           "dns_records": 3,           "http_endpoints": 0,           "services": 0,           "subdomains": 0         },         "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",         "entries_imported": 3,         "entries_seen": 3,         "evidence_id": "8f73651b-e9be-4a94-9fe2-be9b97d30afe",         "evidence_sha256": "dee3e5f4e80f848aebb848aaf7e037143e9e585dcf4309f590cfe28e9e37deab",         "features_mapped": 3,         "formats": [           "recon-inventory:dns_json"         ],         "inventory_kind": "dns_json",         "leads_created": 3,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",           "execution_authorized": false,           "hypotheses_created": 12,           "hypothesis_ids": [             "19f4cdeb-55a9-426e-bb70-0f12dff4a66c",             "2b397276-ba34-41ed-8a4c-6421dbc66f4e",             "c3c62fb0-98cc-4437-a960-611b15659223",             "80e1aba4-dad4-4a5e-9abf-59e7b12903be",             "e0fc63f2-6fac-460d-b845-69fb8618162d",             "0befc6e5-3a19-4610-9b21-f7357c97de28",             "35e21906-f4d8-4f21-93e9-bc6f1943e365",             "77e5dbed-8919-4540-8ec7-03ac2bbcfeb3",             "cea4dc59-af93-44ab-a0dc-4c0d2f17024a",             "b2d40f21-97bc-4ecb-aeb8-0d3d67f0224c",             "dac804ff-0cb5-4e56-93cc-6eda94277875",             "163b001b-ca7e-47dd-aac9-29a2b1c53ff3"           ],           "investigation_ids": [             "ceb94fa1-7e81-40f0-9c62-bf04efcb9510",             "1ff2fa4c-388d-4f19-982b-fd55359d227f",             "efdb425a-bc66-4af2-bbd0-8577013d6f00"           ],           "investigations_created": 3,           "new_evidence_count": 1,           "new_evidence_ids": [             "8f73651b-e9be-4a94-9fe2-be9b97d30afe"           ],           "new_feature_ids": [             "409b8c4b-a3d9-4796-bd6d-562e0007a895",             "71e047bf-80f2-45b9-a99d-e22487a202ac",             "77ac280f-d351-4a32-85a0-7d270fc84ba4"           ],           "new_lead_ids": [             "014e817e-d641-409d-8bee-f6ba2ec1aee3",             "a8ce7f0e-9dad-4bff-a1ef-01cc3711b358",             "f6a2d0fd-9e68-4496-8fab-84948b51970c"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "409b8c4b-a3d9-4796-bd6d-562e0007a895",             "71e047bf-80f2-45b9-a99d-e22487a202ac",             "77ac280f-d351-4a32-85a0-7d270fc84ba4"           ]         },         "sha256": "c57a09083241187cbf1c1257c1f17c103785f9e33255f5048b448510e3a1d56e",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "httpx": {       "returncode": 0,       "seconds": 0.494,       "stderr_tail": "",       "summary": {         "application_ids": [           "bab6cffb-46e6-4bb9-a2bd-c467bd235407"         ],         "applications": 1,         "artifact_label": "httpx",         "asset_ids": [           "88791839-80c7-47b5-a632-bc7a95f43243"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 1,           "services": 0,           "subdomains": 0         },         "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",         "entries_imported": 1,         "entries_seen": 3,         "evidence_id": "3c2518eb-b6e9-4839-8f58-40ce194691d9",         "evidence_sha256": "b708f03c168e83cba1fb89a0ea02f07418588adc340108674ce88c192087567c",         "features_mapped": 1,         "formats": [           "recon-inventory:httpx_jsonl"         ],         "inventory_kind": "httpx_jsonl",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "9913e9ef-25f5-45b2-a546-81db685a1b22",             "c47a36ae-9ab2-40cd-9d93-7157f5d100f9",             "babf892e-0a06-44ab-b2bb-bd33df40b64f",             "ab7acebb-4e96-46cc-9f07-c44be0c16b4a"           ],           "investigation_ids": [             "29c66d01-caa3-4862-83b1-7d5cd5d4c176"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "3c2518eb-b6e9-4839-8f58-40ce194691d9"           ],           "new_feature_ids": [             "aac81e56-d779-42b0-bdc4-19c3aac92f02"           ],           "new_lead_ids": [             "9bcd00c5-014c-4bd5-8ec3-6312f5fd4672"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "aac81e56-d779-42b0-bdc4-19c3aac92f02"           ]         },         "sha256": "93bf6d1e91e41caee3c8d85b3ec81a2fd7262cde2ef537262e4ef60e642147d4",         "skipped": {           "invalid": 0,           "out_of_scope": 1,           "policy_refused": 1,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 1       }     },     "nmap": {       "returncode": 0,       "seconds": 0.445,       "stderr_tail": "",       "summary": {         "application_ids": [           "bab6cffb-46e6-4bb9-a2bd-c467bd235407"         ],         "applications": 1,         "artifact_label": "nmap",         "asset_ids": [           "88791839-80c7-47b5-a632-bc7a95f43243"         ],         "assets": 1,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 1,           "subdomains": 0         },         "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",         "entries_imported": 1,         "entries_seen": 1,         "evidence_id": "7196d1f2-1dd2-4265-8ecc-c34386c7cd51",         "evidence_sha256": "06b7648ba616fa1342e1fb7dff3c000a0f38472b8a9a46b8c66fd6b4f1f5c81b",         "features_mapped": 1,         "formats": [           "recon-inventory:nmap_xml"         ],         "inventory_kind": "nmap_xml",         "leads_created": 1,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 2,         "research_reentry": {           "applied": true,           "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",           "execution_authorized": false,           "hypotheses_created": 4,           "hypothesis_ids": [             "96d9a2c3-f116-4da6-9477-62dd9bca5f33",             "a41e3162-e159-4e63-a606-9c5a6fdb58f9",             "4d256aba-4c27-4ee7-94e6-6a4935e17cf3",             "eb80ae36-7e91-43af-91db-f5a1710fc529"           ],           "investigation_ids": [             "f2075d72-c484-48a6-b7ec-260e3f74c044"           ],           "investigations_created": 1,           "new_evidence_count": 1,           "new_evidence_ids": [             "7196d1f2-1dd2-4265-8ecc-c34386c7cd51"           ],           "new_feature_ids": [             "05622292-b233-443a-9a9b-e19568b8535e"           ],           "new_lead_ids": [             "7d6dadc7-523a-44a8-a086-fae1e939bbaa"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "05622292-b233-443a-9a9b-e19568b8535e"           ]         },         "sha256": "9119291bfaa41682f3d7c9cb90811f52a0ff23c98a709d5272a3e6af46a6ac58",         "skipped": {           "invalid": 0,           "out_of_scope": 0,           "policy_refused": 0,           "records_skipped": 1,           "truncated": 0         },         "skipped_out_of_scope": 0,         "skipped_policy_refused": 0       }     },     "subdomains": {       "returncode": 0,       "seconds": 0.609,       "stderr_tail": "",       "summary": {         "application_ids": [           "32e10b25-c463-414d-b74c-c39137acc5c3",           "bab6cffb-46e6-4bb9-a2bd-c467bd235407"         ],         "applications": 2,         "artifact_label": "subdomains",         "asset_ids": [           "9b4010c1-d0d7-405a-8f7e-41cd00b12087",           "88791839-80c7-47b5-a632-bc7a95f43243"         ],         "assets": 2,         "counts": {           "dns_records": 0,           "http_endpoints": 0,           "services": 0,           "subdomains": 2         },         "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",         "entries_imported": 2,         "entries_seen": 3,         "evidence_id": "07cf94d8-b2d3-48cd-9358-2e96e1f6098e",         "evidence_sha256": "7465dd874680afccf5d1c53ac4d995aca2027defdb3d803c82cb8bee6a7481be",         "features_mapped": 2,         "formats": [           "recon-inventory:subdomain_list"         ],         "inventory_kind": "subdomain_list",         "leads_created": 2,         "network_request_sent": false,         "notes": [],         "observed_by_zetsu": false,         "records_truncated_in_evidence": 0,         "relationships_recorded": 4,         "research_reentry": {           "applied": true,           "engagement_id": "c34693b3-e45c-4d72-9d92-e3efac90bc6a",           "execution_authorized": false,           "hypotheses_created": 8,           "hypothesis_ids": [             "da615b14-d0ee-483c-8fcb-9ad0e4628c6d",             "b799036d-06a8-4b7b-8990-c23050622bb1",             "d59abd46-dc1e-4617-bcb9-d716540545c0",             "2c27928a-c56f-4eb2-ad1a-10f4d086b3a0",             "15307c53-4ddb-4c2b-8ecc-26929ed4c30e",             "15257480-9f4d-4430-9e23-3e0823244e05",             "6a0e75bd-68c9-43ab-a820-5b61e533c6e5",             "322aa0e4-b4a6-4c5e-a015-6f5fafd94d92"           ],           "investigation_ids": [             "10e9bbb9-54ae-4771-9b66-fe8b08715e61",             "6eeabf91-033e-448d-bf98-2811cf00fd2e"           ],           "investigations_created": 2,           "new_evidence_count": 1,           "new_evidence_ids": [             "07cf94d8-b2d3-48cd-9358-2e96e1f6098e"           ],           "new_feature_ids": [             "3fc10ee3-cc0e-4cf9-a458-060b27f52530",             "825e7db6-284d-4f75-95b3-a353f4e301cc"           ],           "new_lead_ids": [             "1b5b7190-3f9d-4691-8fef-616d3f7c21f4",             "f8c3f6c6-086b-4e7b-b13b-fb8cdffd819d"           ],           "reason": "CONTEXT_IMPORT_NEW_SURFACE",           "reentry_reason": "NEW_UNINVESTIGATED_FEATURE",           "requires_reentry": true,           "skipped_feature_ids": [],           "uninvestigated_feature_ids": [             "3fc10ee3-cc0e-4cf9-a458-060b27f52530",             "825e7db6-284d-4f75-95b3-a353f4e301cc"           ]         },         "sha256": "63db772ae6d107cab04ed63a6a41f97fb1a976880758aabbeaab75f38e9acecf",         "skipped": {           "invalid": 1,           "out_of_scope": 1,           "policy_refused": 0,           "records_skipped": 0,           "truncated": 0         },         "skipped_out_of_scope": 1,         "skipped_policy_refused": 0       }     }   },   "investigations": 7,   "leads": 7 }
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
{   "cli_seconds": 0.767,   "features": 3,   "hypotheses": 23,   "investigations": 3,   "leads": 11,   "summary": {     "features_mapped": 3,     "formats": [       "protobuf-descriptor-set"     ],     "leads_created": 11   } }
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
{   "approval_state": "CONSUMED",   "evidence_records": 5,   "features": 2,   "hypotheses": 20,   "leads": 3,   "plan_seconds": 0.37,   "schema_imported": true,   "server_requests": 1,   "status": "COMPLETED" }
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
{   "csv": {     "bytes": 621,     "cli_seconds": 0.381,     "media_type": "text/csv; charset=utf-8"   },   "html": {     "bytes": 953,     "cli_seconds": 0.418,     "media_type": "text/html; charset=utf-8"   },   "json": {     "bytes": 800,     "cli_seconds": 0.343,     "media_type": "application/json; charset=utf-8"   },   "junit": {     "bytes": 915,     "cli_seconds": 0.33,     "media_type": "application/xml; charset=utf-8"   },   "markdown": {     "bytes": 113,     "cli_seconds": 0.336,     "media_type": "text/markdown; charset=utf-8"   },   "pdf": {     "bytes": 1013,     "cli_seconds": 0.293,     "media_type": "application/pdf"   },   "sarif": {     "bytes": 2458,     "cli_seconds": 0.334,     "media_type": "application/sarif+json; charset=utf-8"   } }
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
{   "cli_seconds": 0.353,   "cookie_count": 1,   "cookie_names": [     "session"   ],   "denied_seconds": 0.371,   "permissions": "0600" }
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
{   "cli_seconds": 0.333,   "missing_optional": [],   "overall": "READY_WITH_DISABLED_EXTERNAL_FEATURES",   "statuses": {     "browser_mcp": "READY",     "cryptography": "READY",     "evidence_store": "READY",     "external_mcp_tools": "DISABLED_BY_POLICY",     "external_model_providers": "DISABLED_BY_POLICY",     "graphql_introspection": "READY",     "local_deterministic_provider": "READY",     "oast_local_receiver": "READY",     "protobuf_descriptor_set": "READY",     "python_runtime": "READY",     "report_formats": "READY",     "sqlite_state": "READY",     "strict_dns_resolver": "READY"   } }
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
{   "applications": [     {       "confirmed_pairs": 9,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 34,         "COMPLETED": 279       },       "false_positives": 0,       "features": 18,       "hunt_seconds": 12.875,       "id": "borealis_freight_portal",       "missing_seeds": 0,       "name": "Borealis Freight Portal (unfamiliar server-rendered portal)",       "operations": 313,       "operations_by_class": {         "READ_ONLY": 313       },       "policy_outcomes": {         "ALLOW": 279,         "DENY": 34       },       "reentry_exercised": true,       "reportable": 9,       "reports_auto_submitted": false,       "reports_ready": 9,       "server_requests": 280     },     {       "confirmed_pairs": 2,       "controls_confirmed": 0,       "execution_statuses": {         "BLOCKED_BY_POLICY": 10,         "COMPLETED": 200       },       "false_positives": 0,       "features": 12,       "hunt_seconds": 12.011,       "id": "helios_chat_spa",       "missing_seeds": 0,       "name": "Helios Chat (unfamiliar SPA/API/browser application)",       "operations": 210,       "operations_by_class": {         "READ_ONLY": 210       },       "policy_outcomes": {         "ALLOW": 200,         "DENY": 10       },       "reentry_exercised": false,       "reportable": 2,       "reports_auto_submitted": false,       "reports_ready": 2,       "server_requests": 205     }   ],   "artifact_written": "/tmp/zetsu-convergence-wg2i_ekh/black_box/operational-qualification.json",   "seconds": 30.338,   "summary": {     "all_hunts_completed": true,     "applications": 2,     "controls_confirmed": 0,     "evidence_integrity_failures": 0,     "evidence_verified_reads": 518,     "false_negatives": 0,     "false_positives": 0,     "panel_passed_findings": 11,     "reportable_findings": 11,     "seeds_confirmed": 11,     "seeds_declared": 11,     "total_evidence_records": 518,     "total_feature_paths": 31,     "total_findings": 11,     "total_hypotheses": 314,     "total_reentry_events": 1,     "total_reports": 11,     "total_sweep_skipped": 0,     "unique_confirmed_subclasses": 10,     "unique_exercised_subclasses": 17   } }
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
- Convergence qualification: **9/9 qualifiers PASS**, 0 failures, controlled loopback only; final clean-tree rerun at HEAD `7efb9a2` completed in **38.843s** with child max RSS **198172 KB**; no external target or service contacted
- Targeted convergence/related suite before the final gate: **140 tests OK** in 58.499s (plus focused reruns after GraphQL re-entry wiring and broker lifecycle test after `2c1ab03`)

This report records controlled-loopback qualification only. External-target
performance is not claimed, and dependency/governance-gated capabilities
(live gRPC/WebSocket active transports, real-time browser WS frames, external
model-provider adapter/credentials, external OSINT/cloud inventory, and
non-canonical candidate classes requiring DDR-02 decisions) remain unclaimed in
`docs/architecture/competitor-capability-convergence-ledger.md`.
