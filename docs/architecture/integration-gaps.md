# Integration Gaps

This document lists implemented components whose behavior is incomplete or not
connected to the full approved workflow. It is not a list of missing modules;
it identifies integration and contract gaps that block architecture completion.

| Gap | Components involved | Current state | Why it is a gap |
|---|---|---|---|
| Direct Runtime invocation | `execution.py`, `authority.py`, runtimes | `ExecutionEngine` accepts an injected runtime; runtime methods are directly callable | Capability enforcement is application-level; it is not a structural boundary |
| Policy-to-effect atomicity | `policy.py`, `authority.py`, `execution.py` | Snapshot, version, capability, and stop-generation checks exist | No OS effect boundary or atomic broker consumption; race not proven closed |
| Agent task queue not driving orchestration | `agents.py`, `orchestrator.py` | Tasks/dependencies/readiness persist | Orchestrator executes a direct Python pipeline; real Agents do not consume tasks |
| Recon-to-Hunting handoff contract | `recon.py`, `orchestrator.py`, `research_store.py` | Record-level handoff exists | No structured `RW54` handoff object/event with coverage, confidence, gaps, and recommendations |
| Browser/traffic capture absent | `recon.py`, mock targets | Fixture-only Recon | RW07–RW41 Browser/capture/traffic requirements cannot integrate |
| Feature Review not independent model reasoning | `feature_review.py` | Deterministic Evidence reconstruction | No independent reviewer Agent/model; HE04/HE05 full intent unmet |
| Verification/Critic not independent reasoning | `verification.py` | Deterministic criteria/records | VE01/CE01 independent reasoning responsibility unmet |
| Report writer disconnected from reference research | `reporting.py` | Evidence-grounded draft only | RWA03/RWA04 research/library not implemented |
| Live dashboard/approval center absent | `dashboard.py`, `cli.py` | Static HTML/CLI summaries | UI01–UI06 web dashboard, approval center, notifications, auth not implemented |
| Checkpoint not restorable | `checkpoint.py`, `recovery.py` | Metadata checkpoint and recovery marking | RR02 restore/resume workflow not implemented |
| Learning retrieval not semantic | `learning.py` | Structured text search and target isolation | LS03 semantic retrieval not implemented |
| Rate limits not time-windowed | `scheduler.py` | Per-run total/per-origin limits | RA16/EE12 production limits and concurrency isolation absent |
| Report lifecycle not fully wired into UI/outcomes | `research_store.py`, `learning.py` | Lifecycle history records | No UI workflow, no automatic status ingestion from platform |
| Role capabilities not enforced for actual Agents | `capabilities.py`, `policy.py` | Policy checks declared `agent_role` | No Agent runtime exists to exercise and isolate roles |
| Evidence access audit not an authorization gate | `store.py` | Access events recorded | No protected viewer/least-privilege authorization layer |
| Sensitive-data analysis not flow correlation | `sensitive_data.py` | Pattern matches → redacted Leads | EA07 flow/context correlation and third-party destination analysis absent |
| Model registry not provider integration | `agents.py` | Local deterministic model profiles | AM01/AM02/AM04/AM05 provider calls, cost telemetry, fallback absent |
| Event-driven orchestration absent | `orchestrator.py`, `store.py` | Direct procedural pipeline and audit events | OR07 event bus/consumer coordination not implemented |
| Idempotency protocol absent | `execution.py`, `research_store.py` | Append-only operation history | RR03 duplicate-effect prevention not implemented |

## Integration conclusion

The main mock pipeline is integrated end-to-end for the deterministic fixture
path. The gaps above separate a functioning mock prototype from the complete
approved system. None should be hidden by the successful `full-demo`.
