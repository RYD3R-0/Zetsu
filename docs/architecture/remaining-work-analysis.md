# Remaining work: what is actually left

## Why this note exists

The requirement registry holds 334 `PARTIAL` entries, which sounds like a large
backlog. Measured by `remaining_work`, it is not:

Counts below were measured from the registry in this pass; they drift as entries
are reworded, so re-measure rather than quoting these numbers from memory.

- **0 of 334** carry the same placeholder string, which is now retired: every
  entry carries either specific prose or a statement derived mechanically from
  registry facts (runtime status, cited test count, resolvable evidence paths)
  (`"See the implementation matrix and Phase 5 report ..."`).
- **29** carry specific remaining work. Closed or decided items such as
  `DDR-02`, `DDR-05`, `D11` and `DDR-07` keep their residual notes only where
  open; the remaining **305** carry a derived statement assembled from verifiable
  registry facts instead of the retired shared sentence.
- **4** `PARTIAL` entries cite no test at all; the rest cite at least one.

So the useful backlog is 29 specific items, not 334; this note records what they
are and why they are open, so planning does not mistake label count for work.

## The 29 specific items

**13 adapters (`ADP-01` … `ADP-13`)** — each concerns an external or platform
integration: live engagement/gateway isolation, resolver and egress review,
browser process isolation, IMAP credentials, an external provisioner, provider
secrets, external research privacy, source licensing, external MCP approval,
storage key custody, platform API onboarding, or submission credentials.
`ADP-01` is active after the reviewed live safety design and remains gated by
token/scope/policy/permit/approval; `ADP-03` has an opt-in read-only MCP browser
adapter with active browser DAST still disabled; `ADP-05` remains
`SYNTHETIC_OR_MOCK` with external provisioner integration remaining; the other
adapters are contracts or local-only paths with their external integrations
absent or deliberately disabled. Do not treat the registry-wide `DISABLED`
count as an adapter count.

**12 class-runtime entries (`CLS-*`)** — `CLS-INJ`, `CLS-XSS`, `CLS-SSRF`,
`CLS-XXE`, `CLS-TRAV`, `CLS-DESER`, `CLS-BRW`, `CLS-CACHE`, `CLS-MIS`,
`CLS-CLOUD`, `CLS-AUTH-SESSION`, `CLS-BUSINESS`. The reviewed read-only sweep
covers 23 classes; DOM XSS uses a governed browser probe; AUTH-05 and XXE
request bodies have approval-bound loopback workflows; and BL-01/BL-03/BL-06
have a governed loopback scenario runner. Remaining limits are explicit: DOM
probing needs an explicitly configured host browser, XXE body testing and
AUTH-05/session and scenario workflows are loopback-only with exact approvals,
clickjacking/request-smuggling/INJ-10 remain unrepresentable, and cloud provider
inventory plus stored-XSS live execution are absent.

**2 researcher-owned decisions with open work (`DDR-03`, `DDR-07`)** — both are
now decided. `DDR-03`'s governance machinery (sanitisation, source registry,
knowledge lifecycle) is implemented, and external egress is still disabled by
explicit decision, so what remains is the provider, controlled practice, and the
separate safety review. `DDR-07`'s classification, escalation and live
state-changing approval model is implemented and enforced at the permit and
transport effect boundary; it remains `PARTIAL` because the ownership
intelligence and autonomous minimum-harm planning the decision also requires
are not built.

`DDR-02` (taxonomy ownership), `DDR-05` (composite-chain conclusion semantics)
and `DDR-07` (live state-changing approval model) were decided. DDR-02 and DDR-05
are implemented: subclass IDs are now a permanent, APPROVER-gated, append-only
identity with a retired-entry rule and an adaptive proposal engine
(`taxonomy_intelligence.py`), and chains aggregate by weakest link across
`SUPPORTED` / `NEGATED` / `UNTESTED` steps instead of collapsing "tested and
negated" into "never tested". DDR-07's classification, escalation and
live state-changing approval model is implemented and enforced at the mock
egress broker and live permit/transport effect boundary
(`effect_authorisation.py`, `live_transport.py`), but it stays `PARTIAL` because
the ownership-intelligence and autonomous minimum-harm planning the decision
also requires are not built yet.

**2 requirement entries (`D07`, `D12`)** — their specific residual notes cover
making the investigation state machine consume finding qualification and
requiring verified Evidence for `CONFIRMED_VULNERABILITY`; the Critic ownership,
Evidence binding and review panel closed with `D11`.

Totals: 13 + 12 + 2 + 2 = 29.

## Conclusion

Apart from those 29, the remaining `PARTIAL` labels reflect requirements whose
local/mock portion is implemented and tested, with the remaining external or
broader live capability unavailable by design. The honest statement is:

> Mock-only scope is nearly exhausted. The remaining work is the live boundary
> and the researcher decisions that gate it.

That is why the current build effort is concentrated on the live transport and
its safeguards rather than on adding more mock fixtures. Adding mock breadth now
would increase the label count without increasing real capability.

## Derived descriptions are not a substitute for engineering decisions

305 entries carry mechanically derived statements assembled from registry facts.
They no longer share one placeholder sentence, but they still distinguish only
runtime status, cited tests and resolvable evidence paths; a derived description
is not a judgement that the remaining live semantics are implemented. Keep the
29 specific items and the per-requirement evidence fields as the engineering
backlog, and re-measure after each capability increment.
