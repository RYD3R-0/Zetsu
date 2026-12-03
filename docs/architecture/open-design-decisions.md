# Open design decisions

The items below remain open in the cumulative v0.7/v0.8 architecture. The
current implementation intentionally does not present them as settled.

| ID | Open issue | Relevant decisions | Safe current default | Reversibility |
|---|---|---|---|---|
| ODD-01 | Scope grammar, wildcard/exclusion precedence, path normalization, IDN rules | EA03–EA06, RA02–RA10, RW17–RW20 | Known ambiguous URL cases now reject; exact-origin prototype only, no transport differential/IDNA profile; wildcard/exclusion/DNS/IP remain open | High |
| ODD-02 | DNS resolution, redirect handling, IP validation, and egress mediation | EA05, RA07, RE09, RW40, EE10 | No DNS, redirects, or live requests in this slice | Medium |
| ODD-03 | Production gateway and browser network isolation | EA05, RE09, EE01–EE03, GI02 | Mock-only runtime; classified adapter contracts and centralized selection exist; real target/browser adapters are disabled and fail closed; in-process gateway remains bypassable by direct/injected runtime calls (SR-01); proposal at `execution-authority-design-proposal.md` is NOT APPROVED | Low once live runtimes exist |
| ODD-04 | Approval record, expiry, context binding, and researcher UI | RA13–RA16, EE11, UI02 | One-use, operation-bound, context-bound approvals are implemented and tested; sensitive live operations remain held; no live approval executor exists | Medium |
| ODD-05 | Evidence encryption, key management, retention, backups, deletion, redaction | EA01–EA02, EA07, RA31, DA02 | AES-256-GCM at rest, versioned key rotation, encrypted backup/restore, missing-payload recovery, principal gate, retention planning, and confirmed deletion exist; content-aware redaction and external key custody remain open | Medium |
| ODD-06 | Full entity schemas, state transitions, event contracts, relationship graph | SHE01–SHE09, DA01–DA05, EL01–EL04 | Append-only execution-operation lifecycle events exist; full transition taxonomy/contracts and graph open; Store Evidence ownership has no composite DB constraint | High |
| ODD-07 | Execution concurrency, limits, retries, kill switch, idempotency | RA16, EE07–EE15, RR01–RR06 | Persistent kill switch, scheduler windows, idempotency keys, write-ahead mock states, bounded campaign rounds, checkpoint metadata, and cooperative pre-dispatch/in-flight cancellation tracking exist; live-operation rate limits and full mid-effect interruption remain open | High |
| ODD-08 | Browser, HTTP, tool, and script runtime adapters | EE01–EE03, RE07–RE10 | Classified adapter contracts exist for every integration category; mock adapters are enabled and production adapters are disabled/fail-closed; no external-effect adapter is enabled | Low |
| ODD-09 | Model/provider integration and task contracts | D10, AM01–AM05 | Local deterministic provider only; provider readiness contract adds context minimization, secret filtering, provenance, telemetry, fallback, and no execution authority; external providers remain disabled | High |
| ODD-10 | Dashboard/CLI command interface and local authentication | UI01–UI06, RA38–RA41 | CLI, loopback control center, signed local identity, durable researcher sessions, CSRF protection, campaign pause/resume/stop, adapter health, mailbox metadata, and recovery/in-flight views exist; notifications, external SSO, and multi-user deployment remain open | High |
| ODD-11 | Recon, hypothesis, verification, critic, learning, report contracts | v0.7 §§34–36; v0.8 §§38–49 | Deferred; do not synthesize missing schemas as approved | Medium |

No item in this register authorizes live testing. The safe default remains no
external network activity until an explicitly reviewed design and separate
implementation are approved.
