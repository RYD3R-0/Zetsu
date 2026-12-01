# Open design decisions

The items below remain open in the cumulative v0.7/v0.8 architecture. The
current implementation intentionally does not present them as settled.

| ID | Open issue | Relevant decisions | Safe current default | Reversibility |
|---|---|---|---|---|
| ODD-01 | Scope grammar, wildcard/exclusion precedence, path normalization, IDN rules | EA03–EA06, RA02–RA10, RW17–RW20 | Exact origin prototype only; known ambiguous URL forms currently pass and must be fixed before live use (SR-03) | High |
| ODD-02 | DNS resolution, redirect handling, IP validation, and egress mediation | EA05, RA07, RE09, RW40, EE10 | No DNS, redirects, or live requests in this slice | Medium |
| ODD-03 | Production gateway and browser network isolation | EA05, RE09, EE01–EE03, GI02 | Mock-only runtime; in-process gateway is bypassable by direct/injected runtime calls (SR-01) | Low once live runtimes exist |
| ODD-04 | Approval record, expiry, context binding, and researcher UI | RA13–RA16, EE11, UI02 | Sensitive operations remain held; no approval execution path | Medium |
| ODD-05 | Evidence encryption, key management, retention, backups, deletion, redaction | EA01–EA02, EA07, RA31, DA02 | Local mode-0600 artifacts and SHA-256 integrity only | Medium |
| ODD-06 | Full entity schemas, state transitions, event contracts, relationship graph | SHE01–SHE09, DA01–DA05, EL01–EL04 | Small append-only records for the first slice | High |
| ODD-07 | Execution concurrency, limits, retries, kill switch, idempotency | RA16, EE07–EE15, RR01–RR06 | Persistent global kill switch and lifecycle gating exist; synchronous mock only; no in-flight cancellation or live-operation limits | High |
| ODD-08 | Browser, HTTP, tool, and script runtime adapters | EE01–EE03, RE07–RE10 | No external-effect adapter; future designs must address gateway coverage | Low |
| ODD-09 | Model/provider integration and task contracts | D10, AM01–AM05 | No model calls; keep core independent | High |
| ODD-10 | Dashboard/CLI command interface and local authentication | UI01–UI06, RA38–RA41 | Minimal researcher-invoked CLI demo only | High |
| ODD-11 | Recon, hypothesis, verification, critic, learning, report contracts | v0.7 §§34–36; v0.8 §§38–49 | Deferred; do not synthesize missing schemas as approved | Medium |

No item in this register authorizes live testing. The safe default remains no
external network activity until an explicitly reviewed design and separate
implementation are approved.
