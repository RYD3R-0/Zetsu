# Release checklist and operator runbook

This is the release gate from the readiness plan. It is written for the person
who will point Zetsu at an authorized target, and it is deliberately short: a
checklist nobody reads during an incident is worse than no checklist.

The current release is **read-only live**:

- 15 live classes (MIS-04, MIS-02, MIS-05, BRW-02, BRW-04, BRW-06, BRW-07,
  BRW-08, INJ-05, INJ-07, INJ-09, SRF-03, AZ-01, AZ-02, AUTH-01);
- state-changing and business-logic classes are **not** enabled;
- `LIVE_TRANSPORT_ENABLED` is `False` in the committed tree. A live run requires
  a deliberate, reviewable one-line change and the activation token; it is never
  an incidental flag;
- BRW-07 cache poisoning is loopback-only until a separate safety review
  authorizes a shared cache as a target.

## 1. Before the gate

- [ ] Working tree is clean (`git status --porcelain` prints nothing).
- [ ] `LIVE_TRANSPORT_ENABLED` is `False` in `src/research_core/live_transport.py`.
- [ ] No credential, cookie, token, or engagement evidence is staged. Session
      files live outside Git, owner-only (`0600`), and are shredded after use.
- [ ] The engagement's scope, program policy, and Rules of Engagement are loaded
      and the engagement is `ACTIVE` with a single active engagement.
- [ ] The kill switch state is known (`zetsu control` / `zetsu health`).

## 2. Automated gate

```sh
./scripts/release_check.sh --with-soak
```

It must print `release check: OK`. The same pieces can be run individually:

```sh
./scripts/test.sh                                   # full suite
PYTHONPATH=src python3 scripts/architecture_registry.py --check
PYTHONPATH=src python3 scripts/soak.py --cycles 3   # operator soak; 60 for an hour
```

The soak is mock-only. It reports wall time, on-disk state, and high-water RSS
per cycle, and fails if state grows more than 3x or RSS more than 2x between the
first and last cycle. It never enables the live transport.

## 3. Session custody

- [ ] One session file per identity, host-bound, owner-only, outside the repo.
- [ ] A second identity is supplied only for AZ-01/AZ-02 boundary classes; both
      must use exactly one recognized credential mechanism and distinct values.
- [ ] The identities are read-only test accounts or the researcher's own
      accounts. Zetsu cannot prove two cookies are different server-side
      accounts; the researcher's label is an assertion, recorded as such.
- [ ] Rotate the session after the run. Access tokens are short-lived; refresh
      exchange is not implemented in the read-only path.

## 4. Run

```sh
zetsu live hunt <engagement-id> \
    --session-file ~/.secrets/target-a.headers \
    --session-host target.example \
    --resume --draft-reports --phases 1,4,8
```

- The engagement id is positional. `--session-host` is mandatory for each
  session and must be covered by the scope allowlist (or pass `--allow-host`).
- `--resume` is explicit; a run does not silently continue an old engagement.
- `--phases` selects methodology phases (comma-separated, 1-22; empty runs the
  full 22-phase assessment overlay). Every selected phase receives a disposition
  (`COMPLETED`, `SKIPPED` with a reason, `DEFERRED`, `BLOCKED` or `STOPPED`), and
  the live engine emits `LIVE_ENGINE_*` events to the audit log and dashboard.
- `--draft-reports` is opt-in. A draft is created only for a CONFIRMED live
  finding after the critic returns `NO_OBJECTION` and all four panel roles pass,
  and it is promoted to `REPORTABLE` only after the report is READY.
- Watch the class verdicts, not only the findings. `INCONCLUSIVE` is an honest
  result and is never promoted.

## 5. Stop

- The global kill switch stops new execution. In-flight work is left in
  `RECOVERY_REQUIRED` and is **not** replayed.
- `zetsu recovery` inspects in-flight state. Reconcile it as a human decision:
  only the operator knows whether a request reached the target.
- A poisoned live transport refuses every later call; discard it and start a
  fresh one rather than retrying.

## 6. Export and handoff

- [ ] Every finding references verified Evidence.
- [ ] The credential scan over state, Evidence, exports, and logs is clean.
- [ ] Findings are human-reviewed before any report leaves Zetsu. There is no
      auto-submission path.
- [ ] The engagement report and raw evidence stay outside Git.

## 7. Sign-off

Record, in the engagement notes:

- the commit tested;
- the suite result and soak result;
- the enabled class set (above);
- every residual risk accepted, including the class-specific limits documented
  in `docs/architecture/real-world-readiness-plan.md` (coincident-id BFLA,
  researcher-asserted identities, anonymous 404/302 hiding an auth boundary,
  recon's first fetch of a state-changing link).
