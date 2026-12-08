# Phase 19: environment discovery, skill assessment, and D07

## What this pass added

Three capabilities from the researcher's directive, plus the D07 gap they sat
next to. Nothing here activates live capability, and nothing bypasses an approval
gate.

### Environment discovery and adaptation (`environment_discovery.py`)

Zetsu runs inside a host it does not own. `probe_environment()` takes a
`HostFacts` record — supplied by a host-specific `EnvironmentProbe` — and returns
an `EnvironmentReport`: the interface kind, an assessed capability list, and MCP
*candidates*.

Four properties are enforced rather than documented:

- **Discovery is not adoption.** A discovered capability is described and ranked.
  Nothing registers it, and `SharedToolCatalog` remains the only thing that can
  authorise a call. A test asserts the catalog is still empty after discovery.
- **Presence is not permission.** A network binary (`curl`, `nmap`, `ssh`, …) in
  the host is recorded as `NOT_BENEFICIAL` with a warning, because using it would
  bypass the Egress Broker entirely.
- **An unrecognised capability is not assumed useful.** It is reported `LOW` with
  the reason "not assumed useful", rather than being quietly treated as available.
- **An unclassifiable MCP server stays `UNKNOWN`.** It is not labelled `READ_ONLY`
  for reassurance; a researcher has to look.

The module imports no MCP client, no HTTP library and no socket module, asserted
by AST inspection rather than string matching — because the module docstring
legitimately *mentions* the absence of those things.

### Installed Skill assessment (`skill_assessment.py`)

A Skill is inspected, never executed. `SkillAssessor.assess()` returns one of four
verdicts; `record()` creates a `research_knowledge` row only for
`ADOPT_KNOWLEDGE`, at stage `INSIGHT` and trust `UNTRUSTED_EXTERNAL`.

- **Unsafe wins over everything.** One instruction-override phrase disqualifies the
  whole material, and the matched signals are recorded.
- **Most installed material is rejected.** Redundancy and low value are the
  expected verdicts, not failures.
- **A rejection leaves no residue.** A refused Skill creates no knowledge row,
  asserted by test, because a rejection that left a record behind could influence
  later reasoning.
- **The mechanism is environment-independent.** `SkillSource` is a protocol; the
  Skills visible in this host are its first input, not its scope.

Verified end to end through the CLI: three Skills assessed, one adopted
(`INSIGHT` / `UNTRUSTED_EXTERNAL`), two rejected, one knowledge row created.

### D07 — the investigation state machine consumes finding qualification

`investigation_planner.py` derives the next step from the findings that trace to
the investigation's hypotheses:

| Stored state | Next step | Recommended state |
|---|---|---|
| confirmed but not reportable | `REPORT` | `INVESTIGATING` |
| refuted, nothing confirmed | `REINVESTIGATE` | `REOPENED` |
| unqualified findings | `CONTINUE` | `INVESTIGATING` |
| all reportable | `CLOSE` | `READY_TO_CLOSE` |
| no findings | `CONTINUE` | `INVESTIGATING` |

It is a planner, not an actuator. The investigation state is a control state that
other workflows branch on, so the decision is returned with its reasoning and
applied explicitly. The conservative direction is deliberate: nothing here can make
an investigation look further along than its evidence allows, and only a confirmed
finding can justify closure.

## What was NOT built, and why

**No parallel-execution subsystem.** A first draft of the plan proposed building a
`WorkstreamRunner` to coordinate development workstreams. Inspection showed
`task_orchestrator.py` already provides dependency-aware, bounded-parallel agent
task execution — built for *investigation* work, which is what the architecture
asks for. Turning it into development scaffolding would have put development-only
purpose into an approved runtime. W1/W2/W3 were instead executed through the
development environment's own agent parallelism, leaving no artifact in the
repository.

That is worth recording as a finding rather than an omission: **the plan's most
expensive proposed component turned out to be unnecessary, and checking before
building saved a workstream.**

## Verification

- New tests: `test_environment_discovery.py` (18), `test_skill_assessment.py`
  (13), `test_investigation_planner.py` (11).
- 55 new guards revert-tested: each removal fails a specific test, every patched
  file restored byte-identically. One guard was found *not* load-bearing on the
  first attempt (the `CLOSE` branch), and a test was added for it rather than
  leaving it unproven.
- 170 tests pass across the new modules and their dependants.
- Registry regenerated; `D07` now cites its eight tests and states what remains.

## Still open

- **`D12` residual**: Lead lifecycle history has no role-separated review.
- **`DDR-07` residual**: `MinimumHarmPlanner` ranks but does not act, and the
  ownership-intelligence the decision requires is not built.
- **`DDR-03` residual**: no external provider; controlled practice not built.
- **`DEF-060`**: free-text audit status columns.
- **Thirteen adapters, ten class runtimes**: blocked on the live boundary.
- **The live path itself**: `Sender` has no implementation, `LiveHttpRuntime` is
  not wired into `factory.py`, and no safety review has been defined.
