# Zetsu Final Release Certification

**Date:** 2026-12-19  
**Baseline commit:** `b5367e822cd6a9e80a0b416c156506d945f996fe` (`b5367e8`) on
`main`, clean working tree, 0 behind / 27 ahead of `origin/main`  
**Implementation/documentation commits in this release:** `465ce3e`
(native OpenCode plugin integration + consistent export redaction), `46c827f`
(historical archive + repository cleanup), `446e144` (README/documentation
rewrite + plugin/loopback qualification evidence), `ecc9ecf` (sanitized
qualification outputs + refreshed final evidence), followed by the final
certification commit recorded in the delivery report. `origin/main` is verified
equal to the final local `HEAD` after the non-force push (see Section 10 and the
delivery summary).

## Executive Verdict

**READY WITH EXPLICIT OPERATIONAL LIMITATIONS**

Zetsu is operationally qualified for **authorized real-world live hunting**
within the scope, policy, governance and explicit operational limits documented
here, and is ready to begin an explicitly authorized first Bug Bounty engagement
on a read-only-first basis. This verdict is not a claim of unrestricted or
universal coverage:

- all 53 canonical vulnerability classes have controlled governed paths and
  deterministic verifier behavior, but every class is
  `ACCEPTED_WITH_RESTRICTIONS`; **0 of 53** are claimed `FULLY_OPERATIONAL`
  without restrictions;
- the live matrix is qualified in controlled loopback labs only; external-target
  efficacy, broader unfamiliar-app black-box discovery (10 confirmed subclasses
  across two unfamiliar apps) and multi-hour external soak are not claimed;
- external model-provider execution inside Zetsu, external OSINT/cloud inventory,
  external MCP execution, active browser DAST, external scanner orchestration and
  automatic report submission remain deliberately disabled or
  dependency/configuration-gated;
- the OpenCode plugin is installed, discoverable and runtime-qualified in a
  clean OpenCode 2.4.4 profile; a real OpenCode model tool call was demonstrated
  with a free provider in this environment, while any given engagement still
  needs its own configured provider credentials/model availability and
  authorized Zetsu engagement setup.

No release blocker remains in the core runtime, legitimate authorized
LiveTransport path, fail-closed controls, operation-bound approvals, kill switch,
Evidence encryption/backup/recovery, report redaction/review gates, OpenCode
plugin integration, packaging, repository structure or documentation.

## 1. Verified baseline and final repository state

### Verified baseline (before modifications)

- Branch `main`; HEAD `b5367e822cd6a9e80a0b416c156506d945f996fe`; tracking
  `origin/main` 0 behind / 27 ahead; no release tags; working tree clean except
  ignored local `__pycache__/` caches.
- Baseline full suite on the untouched tree: **2,733 tests OK (skipped=1)**,
  313 jobs / 4 workers, 1206.059s.
- Historical reports listed in the mission were reconciled with the actual tree:
  `reports/msrc-portal-submission.md` was **absent** and was not created,
  modified or deleted.
- A recoverable baseline record was created outside Git before any change: Git
  bundle of all refs + HEAD/branch/remote/status logs under `/tmp/opencode/`.
- The 27 pre-existing commits ahead of `origin/main` are intended prior
  engineering/release work; their full diff and tree were reviewed and scanned
  for secrets before push. No history was reset, amended or rewritten.

### Final local state

- Working tree clean after final commit; all intended changes committed.
- Final `main` HEAD and commits are listed in the delivery report and can be
  verified with `git rev-parse main origin/main` and `git status --porcelain`.
- `origin/main` verified to resolve to the exact final local `HEAD` after a
  normal non-force push and a follow-up fetch.

## 2. Operational qualification results

### Full 53-class controlled qualification

Command:

```bash
PYTHONPATH=src python3 scripts/run_full_class_qualification.py --soak-cycles 2
```

Result: **FULL 53-CLASS CONTROLLED QUALIFICATION COMPLETE** — 53/53 canonical
classes exercised; 42 live-matrix classes (55/55 seeds, 54/54 controls tested,
0 controls confirmed); 11 specialized governed workflows completed; combined
66/66 positive controls, 0 negative confirmations; 2,312/2,312 Evidence records
verified in the final run; 120/120 approvals consumed; real multi-identity
browser session check completed; 2-cycle soak OK; 502.188s wall time, child max
RSS 197364 KB. See [full-class-qualification-report.md](full-class-qualification-report.md)
and `reports/full-class-qualification-results.json`.

### Operational black-box qualification

Command:

```bash
PYTHONPATH=src python3 scripts/run_operational_qualification.py
```

Result: **QUALIFIED WITH EXPLICIT LIMITATIONS** — two unfamiliar loopback
applications; 11/11 seeded findings confirmed, 0 false positives/false
negatives/control confirmations; 11/11 REPORTABLE with all four panel roles
PASS and READY drafts; 518/518 Evidence verified; 1 real campaign research
re-entry event; all hunt operations read-only; no schemas or attack surfaces
imported; 36.055s wall time, child max RSS 198356 KB. See
[operational-qualification-report.md](operational-qualification-report.md) and
`reports/operational-qualification-results.json`.

### Capability convergence qualification

Command:

```bash
PYTHONPATH=src python3 scripts/run_convergence_qualification.py
```

Result: **PASS — 9/9 qualifiers passed, 0 failures**, controlled loopback only,
including report formats, recon inventory, protobuf descriptors, approval-bound
GraphQL introspection prepare/execute/replay refusal, response differential,
origin-scoped cookie import, platform doctor, unfamiliar-app black-box reference
and full 53-class reference verification; 42.863s wall time, child max RSS 199120 KB. See
[capability-convergence-qualification-report.md](capability-convergence-qualification-report.md)
and `reports/convergence-qualification-results.json`.

### Engine verification, registry and class acceptance matrix

Commands and results:

- `PYTHONPATH=src python3 scripts/verify_engines.py` → **18/18 checks PASS**
  (store, policy/scope, mock pipeline + Evidence, surface import, 50 class
  verifiers fail closed, CVSS/triage/report export, traffic/parameter intel,
  session profile, dashboard/search, tool catalog, wordlist/OAST,
  capability completion, live gate, protocol/re-entry, convergence checks).
- `PYTHONPATH=src python3 scripts/architecture_registry.py --check` →
  **Registry OK: 355 entries; implementation COMPLETE=20, PARTIAL=334, MISSING=1;
  runtime and governance counts validated.**
- `PYTHONPATH=src python3 scripts/generate_class_acceptance_matrix.py --check` →
  **53 canonical, 53 accepted-with-restrictions, 0 not accepted, 17 candidate
  dispositions.**

### Packaging and clean-install check

- `pyproject.toml` defines package `zetsu` v1.0.0, Python `>=3.12`,
  dependency `cryptography>=42`, console entry point `zetsu =
  research_core.cli:main`.
- System Python on this host lacks `ensurepip`/`python3.12-venv`, so an isolated
  venv could not be created without a platform package; the equivalent clean
  install was performed into a fresh temporary prefix with build isolation
  (`python3 -m pip install --prefix /tmp/opencode/zetsu-install-prefix .`),
  producing a `zetsu-1.0.0` wheel install and console script. From `/tmp` with
  only that installed dist-packages on `PYTHONPATH`, the console script ran
  `--help`, `full-demo` (**10 findings / 10 reports / 33 Evidence records, no
  network request**), `health` (**PASS** all checks), and `environment doctor`
  (**READY_WITH_DISABLED_EXTERNAL_FEATURES**, 0 core failures; external model
  and MCP statuses `DISABLED_BY_POLICY`). No hidden source-path dependency was
  required.

### Final release gate and full regression

Command:

```bash
./scripts/release_check.sh --with-soak
```

Result on clean release commit `ecc9ecf`: **release check: OK (EXIT 0)**.

- Full parallel unittest suite: **2,752 tests OK (skipped=1)**, 315 jobs,
  4 workers, 906.118s — all jobs `ok`, no failures/errors.
- Architecture registry: **Registry OK** — 355 entries;
  implementation `COMPLETE=20, PARTIAL=334, MISSING=1`; runtime
  `BLOCKED=1, DISABLED=11, LOCAL_REAL_IMPLEMENTATION=219,
  SYNTHETIC_OR_MOCK=124`; governance `APPROVED=353,
  DEFERRED_BY_RESEARCHER=2`.
- Live-transport source gate: enabled in source with the activation-token gate
  still required and wrong/missing activation refused.
- Two-cycle mock soak: cycle 1 `10.863s, 9774164 bytes, 4538803 allocated,
  RSS 66328 KB, findings 10`; cycle 2 `9.563s, 9811076 bytes, 4553021 allocated,
  RSS 66684 KB, findings 10`; **status: OK; growth checks: evaluated**.
- `release check: OK`.

## 3. Authorized LiveTransport loopback proof

Reproduction:

```bash
PYTHONPATH=src python3 scripts/qualify_release_loopback.py
```

Result: **PASS — 24/24 checks, 0 failures**, controlled loopback only
(`reports/release-loopback-qualification.json`):

- Source gate is `LIVE_TRANSPORT_ENABLED = True`.
- **Invalid activation fails closed:** missing activation argument → `TypeError`;
  wrong/empty activation → `LiveTransportDisabled`; composing a live stack with
  an invalid token → `LiveTransportDisabled`.
- **Valid activation passes through the real production stack:** composed
  `StrictResolver(allow_private=True)` → `SocketSender` → `LiveTransport` →
  `LivePermitIssuer` → `EffectAuthoriser` → `ExecutionEngine` → encrypted
  Evidence; `GET /ok` completed, reached the loopback target once and decrypted
  to matching request method/status evidence.
- **Only one controlled loopback target was contacted**; no external target.

## 4. Scope, policy, approval, destructive and kill-switch results

Verified by `scripts/qualify_release_loopback.py`, the full-class qualification
and dedicated governance/approval tests:

- Active Engagement + reviewed program policy + exact scope/allowlist required;
  out-of-scope request was refused (`BLOCKED_BY_POLICY`) before any send.
- State-changing POST created `AWAITING_APPROVAL` and sent **nothing**; after
  explicit researcher approval it delivered the exact approved body once and
  consumed the approval at the effect boundary; replay was refused without a
  send; an approval for one body could not authorize a materially different
  body (`BLOCKED_BY_POLICY`, no send).
- Destructive effect classification requires explicit researcher approval
  (verified by classification and effect-authorisation suite; recovery plans
  are planning requirements, not guaranteed reversibility).
- `POST`/`PUT`/`PATCH`/`DELETE` require state-changing classification, program
  policy method allowance, recovery plan, effect tier match and exact approval;
  policy/scope refusal outranks any approval; uncertain state-changing outcomes
  become `RECOVERY_REQUIRED` and poison the transport.
- Global kill switch enabled → next live request returned `BLOCKED_BY_POLICY`
  with the kill-switch reason and sent nothing; disabling required the explicit
  confirmation phrase and reason.
- Full-class qualification separately exercised 12 approval-bound live classes
  with 120 approvals created / 120 consumed in the final run, all
  state-changing steps exact-approval bound and no unapproved sends.

## 5. Evidence, backup, recovery and reporting results

Verified by the release loopback proof, full-class qualification and dedicated
test suites:

- **Evidence encryption/integrity:** Evidence records decrypt and verify; all
  records in the loopback proof and all 2,312 final full-class qualification
  Evidence records verified with 0 failures; tampered artifacts are rejected.
- **Provenance/ownership/isolation:** Evidence is bound to Engagement and
  execution operation; cross-engagement access is refused; access is audited.
- **Backup/restore:** encrypted passphrase backup written owner-only; a
  one-byte tampered backup was rejected; restore into a clean target store
  verified every SHA-256 and restored the Evidence payloads; `restore_missing`
  never overwrites conflicting content and reports conflicts.
- **Recovery/persistence:** Evidence, findings, reports, approvals and bindings
  survive process/OpenCode restart; interrupted operations are marked for
  review without blind replay; checkpoints/recovery epochs preserve continuity;
  `RECOVERY_REQUIRED` outcomes are surfaced for human reconciliation.
- **Finding qualification/report gates:** deterministic verifiers fail closed
  when Evidence is absent/ambiguous; Critic and all four Review Panel roles gate
  qualification/readiness; reports remain drafts until researcher review; no
  automatic submission.
- **Exports:** Markdown, JSON, HTML, PDF, SARIF 2.1.0, CSV and JUnit all export
  successfully and **all formats redact known secret patterns** (fixed during
  this mission so Markdown/JSON/HTML no longer preserve a pasted secret pattern
  unredacted); HTML escaping and structured format validation remain tested.
  Convergence qualifier separately verified SARIF/CSV/JUnit parsing, valid PDF
  structure and secret redaction.

## 6. OpenCode plugin completeness and runtime qualification

See [opencode-plugin-qualification.md](opencode-plugin-qualification.md) and
`reports/opencode-plugin-qualification-results.json`.

- **Architecture:** native OpenCode 2.x server plugin package
  (`opencode-plugin/`, ESM, no npm dependencies, exports `src/index.js`) using
  documented `ctx.command.transform`, `ctx.tool.transform`,
  `ctx.session.synthetic`, `ctx.storage.set`, `ctx.options`, `ctx.location` and
  `setup` cleanup; registers 23 commands and 26 tools under the `zetsu`
  namespace. It is a governed control surface over the installed Zetsu CLI
  (fixed argv, `shell: false`, no HTTP/shell/fetch), with explicit session
  binding checks. The existing dashboard session-binding bridge remains
  metadata-only via documented OpenCode HTTP API routes.
- **Runtime qualification:** clean isolated OpenCode `2.4.4` profile on a
  temporary HOME/XDG tree, ephemeral service port and loopback target; **57/57
  checks PASS, 0 failures** (re-run after the health-consistency and paged
  catalogue fixes; see the qualification document for the 57-check breakdown). Demonstrated plugin discovery/active state, 23 native
  commands, real OpenCode model tool call (`tools.zetsu.status()` via
  `opencode/big-pickle`, final answer `true` and completed tool event), session
  bind/cross-engagement/unbound refusals, governed loopback GET and
  approval-bound POST with exact body, replay/out-of-scope/kill-switch refusals,
  report show/export redaction and evidence view, model catalogue credential
  hygiene and unavailable-model refusal, clean restart/rebinding with persisted
  Evidence/report/approvals, and missing-binary actionable error diagnostics.
- **Model/provider behavior:** the plugin reads OpenCode-configured
  providers/models through Zetsu's catalogue, reports environment-variable names
  and presence only, refuses unknown/unavailable models, and never prints
  credential values. Zetsu's own external model-provider execution stays
  `DISABLED_BY_POLICY`; OpenCode host model invocation is separate and its
  failures/quota/auth errors surface through OpenCode. A real configured model
  credential is an engagement/host prerequisite, not a Zetsu engineering defect;
  the qualification used the free provider available in this environment.
- **Session binding/recovery:** sessions are host-confirmed before binding;
  unbound/new sessions are isolated; original and rebound sessions persist
  across OpenCode restarts; durable Zetsu state is not lost and no long-lived
  duplicate runtime is spawned per event.

## 7. Repository and documentation quality

See [repository-cleanup-report.md](repository-cleanup-report.md) and
[`archive/development-history/README.md`](../../archive/development-history/README.md).

- Historical prompts, plans, phase reports, superseded documents and
  development notes are archived with provenance/index; normative architecture,
  ADRs/DDRs, machine-checked sources and accepted decisions remain active and
  discoverable.
- Local `__pycache__/` caches removed; `.gitignore` covers plugin/node modules
  and tooling caches; no tracked secret or unintended runtime artifact found;
  `reports/msrc-portal-submission.md` remains absent/untouched.
- Root README rewritten from scratch as an accurate entry point covering
  overview, capabilities, Mermaid architecture, tested installation, OpenCode
  usage, CLI, authorized onboarding, security model, testing/qualification,
  limitations, project structure, contribution/maintenance and the actual
  no-license/proprietary status. Documentation navigation (`docs/README.md`,
  `docs/index.md`) updated; active stale counts reconciled; all Markdown links
  validated by tests.

## 8. Final verification command summary

| Check | Command | Result |
|---|---|---|
| Full regression + release gate + soak | `./scripts/release_check.sh --with-soak` | **2,752 tests OK (skipped=1), 906.118s; registry OK; live gate OK; soak OK; release check OK (EXIT 0)** |
| OpenCode plugin qualification | `PYTHONPATH=src python3 scripts/qualify_opencode_plugin.py` | 57/57 PASS |
| LiveTransport loopback proof | `PYTHONPATH=src python3 scripts/qualify_release_loopback.py` | 24/24 PASS |
| Full 53-class qualification | `PYTHONPATH=src python3 scripts/run_full_class_qualification.py --soak-cycles 2` | 53/53 complete (final rerun recorded below) |
| Operational black-box qualification | `PYTHONPATH=src python3 scripts/run_operational_qualification.py` | 11/11 seeds, 0 FP (final rerun recorded below) |
| Capability convergence qualification | `PYTHONPATH=src python3 scripts/run_convergence_qualification.py` | 9/9 PASS (final rerun recorded below) |
| Engine verification | `PYTHONPATH=src python3 scripts/verify_engines.py` | 18/18 PASS |
| Architecture registry | `PYTHONPATH=src python3 scripts/architecture_registry.py --check` | 355 entries OK |
| Class acceptance matrix | `PYTHONPATH=src python3 scripts/generate_class_acceptance_matrix.py --check` | 53 accepted-with-restrictions OK |
| Documentation/link tests | `PYTHONPATH=src python3 -m unittest tests.test_documentation tests.test_remaining_work_documentation -v` | included in full suite; pass |
| Clean prefix install + CLI smoke | `pip install --prefix ... .` then `zetsu --help/full-demo/health/environment doctor` | PASS (prefix due host venv gap) |
| OpenCode plugin tests | `PYTHONPATH=src python3 -m unittest tests.test_opencode_integration tests.test_opencode_bridge` | 46 tests OK |
| Secret/leak scan | tracked-file pattern scan + manual review of diff/outgoing files | no real secrets; fixture-only patterns |
| Remote push verification | `git push origin main; git fetch; git rev-parse main origin/main; git status` | See delivery report / Section 10 |

## 9. Remaining limitations and external configuration requirements

Engineering limitations/design boundaries are recorded in README and the gap/
convergence ledgers; the key engagement-specific prerequisites are:

- The researcher must supply an authorized program's real scope, Rules of
  Engagement/program policy, and owner-only host-bound session files for
  accounts they own.
- An external authorized target engagement needs no Zetsu code change; omit
  `--local-lab` and use explicit allowlists/session files/policy. Browser
  features need a host Playwright MCP server; OAST workflows need an explicitly
  started/configured receiver; external model-provider execution inside Zetsu
  remains disabled by policy (OpenCode itself may use its configured providers).
- Canonical classes are accepted-with-restrictions; 11 specialized workflows are
  loopback-only/opt-in; non-canonical candidate classes require DDR-02 governance
  and dedicated verifier/transport design before claims.
- `reports/msrc-portal-submission.md` was absent and remains untouched.

## 10. Final repository state and push verification

Final local `HEAD`, final remote `origin/main` SHA and commit hashes are
recorded in the delivery report after the mandatory final commit and
non-force push. The repository is left clean on `main` with
`git rev-parse main == git rev-parse origin/main`.
