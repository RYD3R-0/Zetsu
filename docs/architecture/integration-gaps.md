# Integration Gaps

This document lists implemented components whose behavior is incomplete or not
connected to the full approved workflow. It does not repeat every partial
requirement; it identifies the remaining integration and contract gaps.

| Gap | Components involved | Current state | Remaining gap |
|---|---|---|---|
| Control-plane granularity | `orchestrator.py`, `task_orchestrator.py`, `events.py` | `full-demo` runs per-Feature investigate, hypothesize, plan, attempt, execute, verify, review, critic, qualify, report, and learn as separate dependency-linked tasks | Task inputs are still resolved from predecessor outputs; retry/repair automation is minimal |
| Application-level execution boundary | `execution.py`, `dispatch.py`, `authority.py`, `sandbox.py`, `egress.py`, `broker_process.py`, `broker_client.py` | Mandatory broker permits through one supervised persistent broker; sandbox verified with no_new_privs, zero caps, x86_64 seccomp socket denial, closed fds, temp cwd, rlimits; seccomp-required profiles fail closed | Broker is same-UID; network namespace unavailable; AArch64 seccomp profile absent; forged in-process grants and same-UID file access remain |
| Live Browser/DNS/redirect handling | `crawler.py`, `browser.py`, `discovery.py`, `recon_planner.py` | Bounded mock crawling, fixture capture, static resolution | No live browser, DNS, redirect, or transport differential behavior |
| Independent reasoning is local | `providers.py`, `review_agent.py`, `verification.py`, `feature_review.py` | Provider contract, local deterministic adapter, fallback, telemetry, review provenance | No external model provider or genuine independent reasoning |
| Recon-to-Hunting handoff | `recon.py`, `recon_planner.py`, `orchestrator.py` | Record-level handoff, plan, coverage, readiness | No single structured handoff object with calibrated confidence and recommendations |
| Public report research | `report_library.py`, `reporting.py` | Local Report Intelligence Library and reference sections | No public bug-bounty report ingestion or quality calibration corpus |
| Live researcher interface | `dashboard.py`, `cli.py`, `identity.py` | Static HTML/CLI, signed local approver identity | No live dashboard, approval-center UI, notifications, or external SSO |
| Checkpoint restoration | `checkpoint.py`, `recovery.py` | Consistent SQLite-snapshot checkpoints with transactional restore of investigations, hypotheses, safe task states, task dependencies, non-rollback offsets, Evidence availability, and recovery epochs; retry/repair supports transient task failures | Missing records are not recreated; Evidence payloads require backup/restore; task results and rate-event history are not fully restored |
| In-flight cancellation | `execution.py`, `scheduler.py`, `agent_runtime.py` | Pre-dispatch cancellation and stop checks | No cooperative cancellation during a running effect |
| Evidence key lifecycle | `evidence_crypto.py`, `evidence_backup.py`, `evidence_lifecycle.py`, `access_control.py` | AES-256-GCM, versioned rotation, encrypted backup/restore, principal gate, confirmed retention deletion | No key removal/escrow, hardware key store, or dedicated viewer UI |
| Sensitive-data flow correlation | `sensitive_data.py` | Pattern observation producing redacted Leads | No full flow/third-party destination correlation |
| External intelligence and MCP | none | Mock-Only fixtures only | `D06` and `RA21` are blocked by the environment boundary |
| Concurrency breadth | `task_orchestrator.py`, `scheduler.py`, `events.py`, `agent_runtime.py` | Bounded task parallelism, serialized scheduling, SQLite event/task leases, persistent rate windows | No multi-engagement live-transport isolation; crashed RUNNING tasks need review |
| Model-driven orchestration | `research_agents.py`, `orchestrator.py` | Methodology/blind-spot agents and context budgeting | Agents do not yet autonomously reprioritize the main pipeline |

## Phase 5 integration update

The following gaps changed in Phase 5:

| Gap | Phase 5 state | Remaining gap |
|---|---|---|
| Recon-to-Hunting handoff | Planner consumes the latest persisted handoff, detects stale/invalid/missing records, traces decisions to `handoff_id`, filters features, surfaces unknowns, and validates Lead Evidence ownership | Handoff confidence calibration and automatic refresh after recon change |
| In-flight cancellation | Pre-dispatch cooperative cancellation, in-flight reconciliation to `RECOVERY_REQUIRED`, explicit `UNABLE_TO_INTERRUPT` audit, and checkpoint visibility exist | Mid-effect interruption of a running external operation |
| Bounded autonomy | `CampaignLoopService` runs multiple bounded rounds, enforces max rounds/budget/approval/handoff/no-progress/pause/kill-switch stops, persists loop/campaign state, and resumes interrupted rounds without replay | Cross-process continuous scheduler and researcher notification delivery |
| Mailbox/account lifecycle | Explicit identities/aliases, synthetic mailbox, secret handles/audit, registration/verification/activation/profile/role/session/disable/cleanup, and disabled IMAP contract exist | Real IMAP/mailbox integration |
| Adapter boundary | Every integration category has mock + disabled production contracts with central selection and fail-closed execution | Enabling an authorized live adapter |
| Vulnerability-class readiness | Explicit per-subclass lifecycle readiness and fail-closed unsupported-class execution exist | Class runtimes for injection, XSS, SSRF, XXE, deserialization, browser/protocol, cache/smuggling, cloud |
| Provider readiness | Context minimization, secret filtering, provenance/telemetry, fallback, no authority, and disabled external providers exist | Real provider integration and independent semantic reasoning |

## Integration conclusion

The complete deterministic mock research loop is integrated. Extensive local
security and analysis components are also integrated as services. The remaining
gaps separate the Mock-Only implementation from a production/live system; they
should not be hidden by the successful `full-demo`.
