# Remaining work: what is actually left

## Why this note exists

The requirement registry holds 335 `PARTIAL` entries, which sounds like a large
backlog. Measured by `remaining_work`, it is not:

Counts below were measured from the registry in this pass; they drift as entries
are reworded, so re-measure rather than quoting these numbers from memory.

- **0 of 332** carry the same placeholder string, which is now retired: every
  entry carries either specific prose or a statement derived mechanically from
  registry facts (runtime status, cited test count, resolvable evidence paths)
  (`"See the implementation matrix and Phase 5 report ..."`).
- **27** carry specific remaining work. Four were closed or decided in this
  pass: `DDR-02` and `DDR-05` are implemented and no longer carry open work,
  `D11` is complete now that the review panel exists, and `DDR-07` keeps a
  specific residual because live transport is disabled. The remaining **305**
  carry a derived statement assembled from verifiable registry facts instead of
  the retired shared sentence.
- **4** `PARTIAL` entries cite no test at all; the rest cite at least one.

So the useful backlog was 30 items, not 335; two were decided and
implemented this pass, leaving 28. This note records what they are and
why they are open, so planning does not mistake label count for work.

## The 27 specific items

**13 adapters (`ADP-01` … `ADP-13`)** — every one requires a live external
integration: live engagement/gateway isolation review, resolver and egress
review, browser process isolation, IMAP credentials, external provisioner,
provider secrets, external research privacy, source licensing, external MCP
approval, storage key custody, platform API approval workflow, submission
credentials. Twelve are `DISABLED`; `ADP-05` is `SYNTHETIC_OR_MOCK` and its
remaining work is external provisioner integration. None can close in
mock-only scope. (The registry-wide `DISABLED` count is 16 — 12 adapters plus
`DDR-03/05/07` and `RA21.03` — so do not use 16 as an adapter count.)

**10 class-runtime entries (`CLS-*`)** — `CLS-INJ`, `CLS-XSS`, `CLS-SSRF`,
`CLS-XXE`, `CLS-TRAV`, `CLS-DESER`, `CLS-BRW`, `CLS-CACHE`, `CLS-MIS`,
`CLS-CLOUD`. All are `SYNTHETIC_OR_MOCK`. Each wants live semantics: a real
parser, a browser engine, egress mediation and callback evidence, transport
differential design, provider metadata. Mock fixtures exercise the control plane
and prove nothing about real application behaviour.

**2 researcher-owned decisions with open work (`DDR-03`, `DDR-07`)** — both are
now decided. `DDR-03`'s governance machinery (sanitisation, source registry,
knowledge lifecycle) is implemented, and external egress is still disabled by
explicit decision, so what remains is the provider, controlled practice, and the
separate safety review. `DDR-07`'s classification and escalation model is
implemented, but it stays open because the live transport it governs is disabled
and the ownership intelligence and autonomous minimum-harm planning the decision
also requires are not built.

`DDR-02` (taxonomy ownership), `DDR-05` (composite-chain conclusion semantics)
and `DDR-07` (live state-changing approval model) were decided. DDR-02 and DDR-05
are implemented: subclass IDs are now a permanent, APPROVER-gated, append-only
identity with a retired-entry rule and an adaptive proposal engine
(`taxonomy_intelligence.py`), and chains aggregate by weakest link across
`SUPPORTED` / `NEGATED` / `UNTESTED` steps instead of collapsing "tested and
negated" into "never tested". DDR-07's classification and escalation model is
implemented and enforced at the mock egress broker
(`effect_authorisation.py`), but it stays `PARTIAL` because the live transport it
governs is still disabled and the ownership-intelligence and autonomous
minimum-harm planning the decision also requires are not built yet.

**2 requirement entries (`D07`, `D12`)** — these carried the shared
placeholder until this session gave them specific `remaining_work` text, so they
are counted in the 28 rather than the 305: `D07` needs the investigation state
machine to consume the finding qualification, `D11` needs CriticEngine ownership,
Evidence binding, and a review panel, and `D12` needs
`CONFIRMED_VULNERABILITY` to require a verified finding.

Totals: 13 + 10 + 2 + 2 = 27.

## Conclusion

Apart from those 27, the remaining `PARTIAL` labels reflect requirements whose
mock-scope portion is implemented and tested, with the live portion unavailable
by design. The honest statement is:

> Mock-only scope is nearly exhausted. The remaining work is the live boundary
> and the researcher decisions that gate it.

That is why the current build effort is concentrated on the live transport and
its safeguards rather than on adding more mock fixtures. Adding mock breadth now
would increase the label count without increasing real capability.

## Registry placeholder is itself a defect

305 entries (measured in this pass) suppress their real state behind a shared
string. A registry whose "remaining work" column cannot distinguish "needs a live
browser engine" from "needs a researcher decision" cannot drive planning.
Populating those 305 is worth doing, but only after the live boundary work,
because the live work determines what the correct text is.
