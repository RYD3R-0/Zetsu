# Competitive capability matrix (four repositories)

Inspected checkouts (isolated research copies, not imported into Zetsu):
`/tmp/opencode/competitors/{xalgorix,vigolium,redamon,agntx-hunter}` at commits
`44b00ad`, `ef97262`, `29bce24`, `78ff100`.

## Licenses and reuse boundary

| Repository | License | Reuse decision |
|---|---|---|
| Xalgorix | Apache-2.0 (embedded skill corpus provenance unclear) | Ideas/patterns only; no code copied |
| Vigolium | MIT | Ideas/patterns only; no code copied |
| RedAmon | MIT | Ideas/patterns only; no code copied |
| AgntX-Hunter | MIT | Ideas/patterns only; no code copied |

No competitor source, dependency, binary, or skill corpus was copied or imported.
Every change below is a native Zetsu implementation preserving Zetsu's policy
gateway, permit issuer, effect authoriser, approval, and Evidence contracts.

## Comparison matrix

| Capability | Source repository / location | Evidence of operation | Zetsu equivalent | Zetsu status | Gap / proposed improvement | Compatibility / verification |
|---|---|---|---|---|---|---|
| Independent deterministic class verifier with baseline + control | Xalgorix `internal/agent/verify_*.go` (e.g. `verify_sqli.go`, `verify_ssti.go`, `verify_path_traversal.go`, `verify_csrf.go`) | Go verifiers + tests; called from agent verification flow | `class_verifiers.py`, `access_verifiers.py`, `injection_verification.py`, `sql_verification.py` | Already superior: Zetsu verdicts are fail-closed and Evidence-bound, with precision matrix | Adopt the stricter baseline/control discipline for new classes | Compatible; independently followed in new verifiers/plans |
| Class-specific state-changing verification with baseline/control | Xalgorix verifier set; Vigolium proof recipes (`pkg/modules/active/sqli_time_blind/scanner.go` `timingProofRecipe`) | Code + tests | `live_class_attempt.py`, approval-bound state-changing probe path | Implemented in this session (was partial for 12 classes) | Shared primitive: STATE_CHANGING scope, deterministic probe plans, recovery plans, per-step fingerprint approvals, BLOCKED_BY_POLICY retry | Native Zetsu; verified by `test_live_orchestration.py` and precision matrix |
| Multi-step / chained verification (identity change -> login, write -> read-back) | Xalgorix `authz_matrix.go`; Zetsu ledger | Code + tests | New companion-path support in `claim_integrity.live_class_claim_scope` / `map_attempt_evidence`, validated against discovered feature paths | Implemented this session for AUTH-02 and INJ-02 | Companion exchanges only from recon-discovered same-engagement paths; never invented | Compatible; tests cover positive/safe/false-positive path |
| Attack-surface import / API inventory (OpenAPI, HAR, Postman, Burp) | Xalgorix `internal/attacksurface/attacksurface.go`; Vigolium `pkg/input/*`; RedAmon recon modules | Source + tests | Zetsu live recon, sitemap/crawl/JS bundle discovery, surface import (`surface_import.py`) | Equivalent / partially different scope | No new implementation required this batch; candidate for later if an authorized import gap is demonstrated | Architecture-compatible; not changed |
| Browser/JS application analysis | Vigolium browser crawl/JS AST modules; RedAmon capture/replay | Source + tests; external browser dependency | `browser_dom_attempt.py`, `browser.py`, `live_recon.py` bundle discovery | Governed loopback browser DOM probe exists; active browser DAST deliberately disabled | Do not add active browser DAST (architecture/safety boundary) | Incompatible as active feature; keep opt-in read-only |
| OAST / SSRF callback correlation | Xalgorix `internal/oob/*`; Vigolium OAST modules | Source + tests | `oast.py`, `oast_body_probe.py`, SRF-01/SRF-02 live classes | Already implemented with redaction + correlation + precision tests | No adoption needed | Compatible; existing |
| Scope / egress policy gate at send time | Vigolium unified send gate; AgntX `pentest/framework/scope.py`, `probe.py`; Xalgorix `internal/scopeguard/*` | Code + tests | `policy.py`, `live_transport.py`, `effect_authorisation.py`, `program_policy.py`, `origin_policy.py` | Already strong; fail-closed and tested | No new bypass; companion paths validated against engagement endpoints and still pass policy gateway/permit/effect boundary | Preserved; enforcement tests unchanged |
| Bounded recon / crawl budgets | Zetsu ledger; all competitors have bounded scan presets | Source | `live_recon.py` depth budgets | Improved this session: DEEP crawl page/path ceilings and sitemap budget raised to cover real discovered surfaces (previously truncated a 51-link lab); still bounded | Verified by precision matrix full-link coverage and recon tests | Native; budget remains explicit |
| Evidence integrity / winner artifacts | RedAmon graph persistence; AgntX receipts; Xalgorix checkpoints | Source + tests | Encrypted Evidence, hash chain, projection, ownership/freshness | Already superior for Zetsu's threat model; new classes store bounded/scrubbed facts only (AUTH-03 disclosure marker; MIS-01/03 booleans) | No change to Evidence contracts | Compatible; all acceptance tests inspect Evidence |
| Approval / human gate for state changes | AgntX leases/scope; Xalgorix local guards; RedAmon sandboxes | Source + tests | `store` approvals, `effect_authorisation`, `live_request`, `live_class_attempt` | Existing approval boundary; extended to class probes without weakening | Each state-changing step needs exact fingerprint approval; missing approval = BLOCKED_BY_POLICY, retryable | Enforcement tests include generated approvals and refusal path |
| Autonomous LLM/agent tool loop | Xalgorix agent loop; RedAmon multi-agent; AgntX OpenCode agents | Source + tests | Zetsu research agents/orchestrator are policy-gated, no shell runner | Different architecture; intentionally not adopted | Rejected: would violate Zetsu's no-unrequested agent-tool-loop boundary | Incompatible |
| Broad external scanner orchestration (nuclei/ffuf/etc.) | Xalgorix terminal tool installs | Source | Not adopted; Zetsu uses governed read-only probes | Rejected | Would add scanner/exploitation surface outside approved architecture | Incompatible |
| Sandboxed per-user execution platform | RedAmon `agentic/sandbox_*`, `recon_orchestrator/*` | Source + heavy tests | Zetsu local-first single-user model | Not needed | No business requirement; would add Docker/platform dependencies | Not adopted |
| Deterministic report/queue integrity | AgntX report/report_jobs; RedAmon reports | Source | Zetsu reporting/review panel/report lifecycle | Equivalent | No change | Existing tests |

## What was adopted as reusable patterns (not code)

1. **Baseline/control pair discipline for each class verifier** (Xalgorix
   verifier family): new live plans always pair a baseline/control exchange with
   the attack exchange, and safe controls are asserted in tests.
2. **Exact-operation approval + recovery plan for every state-changing step**
   (Zetsu DDR-07 + competitor approval discipline): implemented generically so
   one primitive covers AUTH/AZ/INJ/SRF/BRW state-changing classes.
3. **Companion endpoint discovery only from observed surface** (Vigolium /
   RedAmon recon inventory idea): AUTH-02 login and AZ-07 alternate interface
   are selected only from paths already discovered for the same Engagement.
4. **Bounded recon expansion when real surfaces exceed fixed ceilings**: raised
   Zetsu's DEEP crawl/sitemap ceilings after the precision lab demonstrated
   silent truncation, while keeping explicit budgets.

## Rejected as incompatible or redundant

- Competitor autonomous shell/LLM tool loops, external scanner installation and
  Kali sandbox execution (violates Zetsu's approved architecture and AGENTS
  boundaries).
- Active browser DAST (Zetsu browser probing remains governed read-only).
- Replacing Zetsu's deterministic verifiers with LLM judgement or competitor
  proof recipes.
- Copying any competitor source or embedded skill corpus (license/provenance).
- Request-smuggling (BRW-05) raw parser-disagreement transport and client-side
  data-flow browser primitives (INJ-10): not adopted this batch; they require a
  real front/back-end parser pair and browser API surface respectively, which
  remain evidence-backed blockers (no safe native primitive exists yet).
- AUTH-04 MFA bypass: verifier requires a distinct "factor skipped" exchange
  that a generic probe cannot derive without a researcher-supplied
  challenge/bypass context; remains partial with this precise blocker.

## Verification

- `docs/architecture/remaining-work-analysis.md` holds the implementation
  ledger for the batches.
- `tests/test_live_orchestration.py`,
  `tests/test_access_verifiers.py`, `tests/test_precision_matrix.py`
  exercise positive, negative, false-positive, approval, refusal, Evidence, and
  end-to-end paths.
- Precision matrix: 54 seeds / 53 controls across 41 live classes (29 read-only,
  12 approval-bound), 0 false positives, multi-pass exact-approval operator loop.
- Full suite, `scripts/verify_engines.py`, and practical benchmark results are
  recorded in the ledger.
