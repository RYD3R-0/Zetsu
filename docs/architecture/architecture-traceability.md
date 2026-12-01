# Architecture traceability

Statuses are evidence-based: a design note or class name alone is not
implementation. `TESTED` means the listed behavior has an automated test.

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| D01, STF01 | Web Bug Bounty focus; one active engagement | v0.7 §§2, 6, 8; v0.8 §48 | `src/research_core/domain.py`, `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | Multiple engagements can currently be ACTIVE; see SR-06 |
| EA03, EA04, RA09–RA10 | Explicit scope and researcher-reviewed policy activation | v0.7 §§EA03–EA04, RA09–RA10 | `domain.py`, `store.py` | PARTIALLY_IMPLEMENTED | Exact-origin rules only; parser accepts ambiguous forms (SR-03); policy version is not bound to immutable scope snapshot (SR-14) |
| EA05, EE01–EE03, EE10, GI02–GI03 | Mandatory, fail-closed request enforcement | v0.7 §EA05; v0.8 §§37, 50 | `policy.py`, `execution.py` | PARTIALLY_IMPLEMENTED | CLI path uses app-level mock gate; runtime can be called/injected directly (SR-01); dispatch race (SR-02); caller-asserted read-only classification (SR-13); no network sandbox |
| RA13–RA16, EE11–EE12 | Approval and operational controls | v0.7 §§RA13–RA16; v0.8 §37 | `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | State changes held safely; no approval entity/workflow (SR-11); basic kill switch does not cancel in-flight work (SR-12) |
| EA01–EA02, EA07, GI05 | Raw evidence, integrity, provenance, sensitive-data safety | v0.7 §§12, 32, EA02; v0.8 §50 | `store.py`, `execution.py` | PARTIALLY_IMPLEMENTED | Post-runtime evidence failure gap (SR-04); path escape (SR-05); query redaction absent (SR-08); triggers are not tamper-proof (SR-10) |
| DA01, DA05, DA06 | Structured records, audit history, engagement isolation | v0.8 §43 | `store.py` | PARTIALLY_IMPLEMENTED | Basic SQLite entities; cross-Engagement evidence links accepted (SR-07); multiple active Engagements (SR-06); no broader registry/search |
| EE01–EE06, EE13–EE15 | Central execution, structured intent, result separation, evidence | v0.8 §37 | `execution.py`, `domain.py` | PARTIALLY_IMPLEMENTED | Only mock runtime; dispatch not atomic with current policy (SR-02); evidence/operation durability gap (SR-04); no browser/tools/retries |
| RR01–RR06, STF02 | Persistence, lifecycle pause/resume, recovery, researcher waiting | v0.8 §§44, 48 | `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | Lifecycle and waiting states persist; already-running work cannot be cancelled (SR-12); checkpoint/recovery workflow absent |
| GI01, GI04, GI06–GI12 | Evidence-first, state separation, verification, isolation, traceability | v0.8 §50 | Domain/store/policy modules | PARTIALLY_IMPLEMENTED | Verification, learning, reportability, and orchestration deferred |
| All other approved IDs | Recon, Hunting, Hypotheses, Verification, Critic, Learning, UI, Reporting | v0.7 §§14–36; v0.8 §§38–49 | None yet | NOT_STARTED | See implementation status and open design register |

## Initial security tests

The first test suite covers: draft-vs-active state, explicit activation,
exact-origin/path matching, malformed and out-of-scope denial, approval-required
state changes, unsupported destructive methods, gateway-mediated mock
execution, evidence hash verification, immutable evidence/audit records, and
runtime-error preservation.

Passing these tests does not establish that a future live gateway is
bypass-resistant. No external runtime is included.

## Security review overlay

See [`../security/implementation-security-review.md`](../security/implementation-security-review.md)
for the code-level review, local-only reproduction cases, findings, and
recommended fixes. The review did not change application code.

| Review ID | Requirement area | Finding IDs | Review disposition |
|---|---|---|---|
| SR-T01 | Scope and policy evaluation | SR-03, SR-06, SR-13, SR-14 | Partial; unsafe to treat current `ALLOW` as live authorization |
| SR-T02 | Gateway and execution authority | SR-01, SR-02, SR-04 | Partial; mandatory blockers before external-effect runtimes |
| SR-T03 | Approval and stop controls | SR-11, SR-12 | Approval remains fail-closed; cancellation design remains open |
| SR-T04 | Evidence integrity and confidentiality | SR-05, SR-07, SR-08, SR-09, SR-10 | Partial; path, relationship, redaction, permissions, and tamper-evidence gaps |
| SR-T05 | Validation claims | All | 18 tests passed; only the individual behaviors in the test matrix are established |
