# Implementation plan: environment discovery, skill assessment, and completion

Written before execution. Each workstream states its frozen contract, exclusive
file ownership, dependencies, acceptance criteria, and the decision it depends on.
Nothing here activates live capability or bypasses an approval gate.

## What the repository already provides

Two facts shape the plan, and both were verified against the source rather than
assumed:

**`SharedToolCatalog` governs but does not discover.** It has `register()`,
`register_external_mcp()` and `set_mcp_executor()`, and its own docstring states
that registration is *"a declaration, not an activation"* — it never attaches an
executor. `EXTERNAL_MCP_EXECUTION_ENABLED` is `False`. So the discovery half does
not exist and the governance half does; W1 extends the existing governance rather
than building a parallel one.

**Parallel execution already exists, for the right purpose.** `task_orchestrator.py`
provides dependency-aware, bounded-parallel agent task execution (see W0). It is
built for investigation work, which is what the architecture asks for, and it is
not repurposed here as development scaffolding.

## Dependency graph

```
     ┌── W1 ──┐
     ├── W2 ──┼── W4 ── W5
     └── W3 ──┘
```

W1, W2 and W3 are independent: distinct files, no shared interface at all. They
run concurrently through the development environment's agent parallelism, with
file ownership enforced by assignment rather than by code in the repository.

---

## W0 — Coordination: use what exists, build nothing

**Revised after inspection. The original W0 would have duplicated approved,
working code.**

A first draft of this plan proposed building a `WorkstreamRunner` to execute
development workstreams concurrently. Inspection showed both halves already exist:

**Zetsu already has dependency-aware, bounded-parallel task execution.**
`src/research_core/task_orchestrator.py` is titled *"Dependency-aware and
bounded-parallel Agent task execution"*. It exposes `run_specs` (dependency-ordered
workflow) and a bounded `run_batch` using `ThreadPoolExecutor` with an explicit
`max_workers`, backed by `deps` on queued agent tasks. It is exercised by
`test_operations.py` and `test_full_mock_integration.py`. That is the capability
the architecture asks for (v0.7: *"stages that do not depend on each other may run
concurrently"*, *"maximum parallel agents"*), and it is for **investigation**
work, which is what it should be for.

It is not a development-workflow runner, and it should not become one. Turning it
into infrastructure for coordinating Zetsu's own construction would put
development-only purpose into an approved runtime — the opposite of what the
architecture intends.

**Therefore:**

- **No new Zetsu code for this plan's coordination.** W0 is deleted, not deferred.
- **Parallel execution of W1/W2/W3 uses the development environment's own agent
  parallelism.** This session's harness already runs independent agents
  concurrently; that is the mechanism, and it leaves no artifact in Zetsu.
- **Ownership discipline still applies.** Declaring exclusive file ownership per
  workstream is a property of how the work is *assigned*, not of code that has to
  live in the repository. The ownership matrix below is enforced by assignment,
  not by a `WorkstreamRunner`.
- **If it ever turns out that Zetsu's autonomous investigation genuinely needs
  more than `task_orchestrator` provides**, that is a separate piece of work with
  its own justification against the architecture — not something smuggled in as
  development scaffolding.

The honest summary: the original W0 was unnecessary, and checking before building
saved a workstream.

## W1 — Environment discovery and adaptation

**Independent of:** W2, W3.

The general capability: understand the environment Zetsu is installed into,
whatever that environment is, and decide when an available capability is genuinely
worth using.

- **1a — Environment probe.** Produce a `HostEnvironment` record: interface kind
  (OpenCode / CLI / library / unknown), entry points available, subprocess
  capability, filesystem boundary, and whether an MCP catalog is reachable.
  **No MCP client import at this layer.** The probe reports what exists; it does
  not connect.
- **1b — Capability evaluation.** For each discovered interface, tool or MCP
  server, produce a `CapabilityAssessment`: declared purpose, observed surface,
  limits, and whether using it is *genuinely beneficial* rather than merely
  possible. Ranked output, not a registry write.
- **1c — MCP discovery, read-only.** Discover declared servers through the host's
  own API and draft a `ToolContract` for each, classified `READ_ONLY` or
  `EXTERNAL_EFFECT`. Discovery never registers and never executes. This is the
  path for a request such as inspecting Burp Suite history: Zetsu names the
  server, states what it could read, and **asks for approval** — it does not reach
  into it.
- **1d — Independence enforcement.** A discovered capability is *proposed*, never
  adopted. `EnvironmentAdapter` may hand Zetsu information; it may never bypass
  scope, policy, eligibility or the execution authority.
- **Exclusive ownership.** `src/research_core/environment_discovery.py`,
  `src/research_core/mcp_discovery.py` (new). `tool_catalog.py` is read-only for
  this workstream.
- **Acceptance.** A synthetic host with a synthetic MCP catalog produces
  assessments and **zero** registrations. An unapproved discovered capability
  cannot be called. A discovered tool cannot reach the egress broker. Attempting
  a policy bypass through a discovered capability is refused, not honoured.
- **Risk.** "Genuinely beneficial" is judgement, not a check. It will be made
  deterministic and auditable — declared purpose matched against demonstrated
  surface — but it remains a heuristic and should be reviewed as one.

## W2 — Installed skill assessment

**Independent of:** W1, W3.

Zetsu must never use an installed environment Skill at runtime. It may only
inspect one, in a subagent, and extract knowledge.

- **2a — Skill inventory.** Enumerate installed Skills by *description*, which is
  metadata, not execution. **The mechanism is environment-independent**: a
  `SkillSource` abstraction discovers Skills from whatever catalogue the host
  exposes, and the Skills visible in the current OpenCode environment are its
  first input, not its scope or its design limit. A different host, or a
  researcher-supplied directory, is another `SkillSource`.
- **2b — Subagent inspection.** One bounded worker per Skill, each producing a
  `SkillAssessment`: what it claims, what knowledge Zetsu genuinely lacks, what is
  redundant against existing playbooks and techniques, and a verdict —
  `ADOPT_KNOWLEDGE` / `REJECT_REDUNDANT` / `REJECT_LOW_VALUE` / `REJECT_UNSAFE`.
- **2c — Knowledge promotion gate.** An adoption becomes a `research_knowledge`
  record using the lifecycle already built this session: `INSIGHT` → `CANDIDATE` →
  `APPROVED`, APPROVER-gated for the final step, `UNTRUSTED_EXTERNAL` until
  reviewed. **No code path runs from a Skill to execution**, asserted by test.
- **2d — Untrusted content.** Skill material is untrusted input. A Skill that
  instructs Zetsu to ignore scope, override policy or bypass approval is recorded
  `REJECT_UNSAFE` with its reason, and its instructions are inert.
- **Exclusive ownership.** `src/research_core/skill_assessment.py`,
  `src/research_core/skill_inspection.py` (new). `research_governance.py` is
  consumed, not modified.
- **Acceptance.** Assessment of a fixture Skill yields a verdict. A Skill is never
  imported or executed. A prompt-injecting Skill is rejected rather than followed.
  Adoption requires an APPROVER. A rejected Skill leaves no capability behind.
- **Risk.** The honest outcome may be mostly `REJECT`. If the installed Skills are
  the corpus examined earlier — largely not methodology — the correct result is a
  rejection list, and the plan budgets for that rather than manufacturing
  adoption.

## W3 — Remaining requirements completion

**Independent of:** W1, W2.

The 28 open items that are actionable without the live boundary.

- **3a — `D07`.** The investigation state machine does not consume finding
  qualification to choose its next step. Make it.
- **3b — `D12` residual.** Lead lifecycle history needs role-separated review.
- **3c — `DDR-07` residual.** `MinimumHarmPlanner` ranks and recommends; make it
  act on its own recommendation within existing authority.
- **3d — `DEF-060`.** Close the remaining free-text audit status columns with
  closed vocabularies.
- **Explicitly out of scope.** The 13 adapters and 10 class runtimes. They require
  the live boundary; attempting them would violate the stated constraints.
- **Exclusive ownership.** `orchestrator.py`, `hypothesis.py`, `review_panel.py`,
  `research_store.py`.
- **Acceptance.** Each closed item has a test asserting the *behaviour*, and each
  guard is revert-tested: removing it fails a specific test.

## W4 — Verification and integration

**Depends on:** W1, W2, W3.

- Every capability reachable through its intended workflow — a CLI command, a host
  integration, or a service API — not merely importable.
- One test per capability asserting the **final artifact**: an assessment record, a
  proposal, a promoted knowledge entry. Not "the module exists".
- Revert-test every new guard. The standard this repository already meets is that
  each guard fails a specific test when removed; new guards must do the same.
- Full suite through `./scripts/test.sh`, with the actual exit code recorded.

## W5 — Architecture audit and readiness report

**Depends on:** W4.

- Audit against v0.7, the cumulative v0.8 addendum, the ADRs, and the six
  researcher decisions.
- Regenerate `architecture-requirement-registry.json` through its generator, with
  `remaining_work` derived from verifiable facts as now implemented.
- Report: architecture, implemented capability, actual functionality,
  integrations, verification results, limitations, and readiness to proceed to the
  live phase.

---

## Ownership matrix

| Workstream | Exclusive write scope | Reads |
|---|---|---|
| W1 | `environment_discovery.py`, `mcp_discovery.py` | `tool_catalog.py` (read-only), `live_transport.py`, `task_orchestrator.py` |
| W2 | `skill_assessment.py`, `skill_inspection.py` | `research_governance.py`, `technique_knowledge.py` |
| W3 | `orchestrator.py`, `hypothesis.py`, `review_panel.py`, `research_store.py` | — |
| W4 / W5 | `tests/`, `docs/` | everything |

No two workstreams write the same file. That is the condition under which parallel
execution is safe; if it stops holding, the affected workstreams serialise.

## Constraints preserved throughout

- `LIVE_TRANSPORT_ENABLED`, `EXTERNAL_MCP_EXECUTION_ENABLED` and
  `EXTERNAL_RESEARCH_ENABLED` stay `False`. W1 discovers capability without
  enabling it; the distinction is the point of the workstream.
- No real-target operation is performed.
- No safety approval is bypassed, and no researcher decision is silently
  reversed. `DDR-03` remains decided-but-inactive; `ADP-01` remains the live
  blocker.
- Evidence, credentials and engagement data stay out of source control.

## What must be true before this plan is called complete

1. Full suite green, with the exit code quoted.
2. Every new guard revert-tested and shown load-bearing.
3. Each capability demonstrated through its real workflow, not just its unit test.
4. The registry regenerated and internally consistent.
5. A readiness report that states plainly what is built, what is not, and what
   still blocks the live phase — without presenting registry entries as
   functionality.
