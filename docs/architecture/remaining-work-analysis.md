# Remaining work: what is actually left

## Why this note exists

The requirement registry holds 335 `PARTIAL` entries, which sounds like a large
backlog. Measured by `remaining_work`, it is not:

Counts below were measured from the registry in this pass; they drift as entries
are reworded, so re-measure rather than quoting these numbers from memory.

- **305 of 335** carry the same placeholder string
  (`"See the implementation matrix and Phase 5 report ..."`).
- **30** carry specific remaining work.
- **4** `PARTIAL` entries cite no test at all; the rest cite at least one.

So the useful backlog is 30 items, not 335. This note records what they are and
why they are open, so planning does not mistake label count for work.

## The 30 specific items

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

**4 researcher-owned decisions (`DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`)** —
explicitly deferred to a human. `DDR-07` is the state-changing approval model,
which blocks any live mutating operation.

**3 requirement entries (`D07`, `D11`, `D12`)** — these carried the shared
placeholder until this session gave them specific `remaining_work` text, so they
are counted in the 30 rather than the 305: `D07` needs the investigation state
machine to consume the finding qualification, `D11` needs CriticEngine ownership,
Evidence binding, and a review panel, and `D12` needs
`CONFIRMED_VULNERABILITY` to require a verified finding.

Totals: 13 + 10 + 4 + 3 = 30.

## Conclusion

Apart from those 30, the remaining `PARTIAL` labels reflect requirements whose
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
