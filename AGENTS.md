# Development boundaries

- Read `docs/ZETSU_v1.0_ARCHITECTURE.md` (the single consolidated Zetsu v1.0
  architecture reference) before changing architecture-sensitive behavior. The
  files under `docs/architecture/` and `docs/development/` remain preserved
  machine-checked sources.
- The v0.7 and v0.8 specifications are cumulative; preserve both originals.
- Keep policy decisions deterministic and enforced in application code.
- The live path is enabled in source after the researcher-approved safety review
  in `docs/architecture/live-capability-design-and-review.md`. Preserve every
  fail-closed control on it:
  - `GET`/`HEAD` operations run read-only only under an active, policy-approved
    Engagement, reviewed program policy, explicit destination allowlist, scope
    validation, pinned DNS resolution, single-use permit, kill-switch check and
    encrypted Evidence.
  - `POST`/`PUT`/`PATCH`/`DELETE` require `STATE_CHANGING`, a reviewed program
    policy that permits the method, a stated recovery plan, an explicit
    researcher approval bound to the exact operation fingerprint (including the
    request body digest), and an effect-tier match. The approval is consumed at
    the transport's effect boundary; permits remain single-use; an uncertain
    state-changing outcome is recorded as `RECOVERY_REQUIRED` and poisons the
    transport rather than retrying.
  - No operation may bypass the policy gateway, permit issuer, effect
    authoriser, scope/allowlist checks, activation token, or Evidence store.
- Do not add unrequested exploit automation, scanners, shell/terminal runners,
  active browser DAST, or agent tool loops as an incidental change. The reviewed
  controlled OAST callback receiver (`oast.py`), the OAST-backed read-only SSRF
  class (requiring an explicit `--oast-base-url` and receiver), bounded read-only
  wordlist discovery with soft-404 calibration, the governed loopback browser
  DOM probe (`browser_dom_attempt.py`), the governed loopback AUTH-05 session
  lifecycle (`session_lifecycle.py`), the approval-bound OAST XXE body workflow
  (`oast_body_probe.py`) and the governed loopback stateful/concurrent scenario
  runner (`scenario_runner.py`) are explicitly opt-in and must remain
  loopback-default, redacted, policy-gated and covered by enforcement tests.
  State-changing steps still require exact operation-bound approvals, raw
  session cookies must never enter Evidence, browser probing must remain
  read-only (no form submission, no active browser DAST, no arbitrary caller
  code), and no path may bypass the policy gateway, permit issuer, effect
  authoriser, scope/allowlist checks, activation token or Evidence store. Any
  new external-effect capability requires explicit design, a safety review
  update, and enforcement tests before implementation.
- Keep raw evidence and local databases outside Git. Never add real credentials,
  cookies, tokens, or engagement evidence to fixtures or tests.
- Preserve separate scope, eligibility, policy, execution, evidence, and
  investigation state dimensions.
- Run `./scripts/test.sh` after code changes and report actual results.
