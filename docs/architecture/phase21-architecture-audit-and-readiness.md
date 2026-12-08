# Architecture audit and live-phase readiness

Written against the repository state at commit `96acdd4`, with the D07 pipeline
wiring added after it. This is the audit the researcher asked for: what is built,
what actually works, what is integrated, what is verified, and what still blocks
the live phase.

The standard applied throughout: **a capability counts only if it is reachable
through its intended workflow and does something.** A module, a registry entry or a
test of a constructor is not a capability.

---

## 1. Where the system actually stands

| Dimension | Value |
|---|---|
| Registry entries | 353 |
| `COMPLETE` | 20 |
| `LOCAL_REAL_IMPLEMENTATION` | 205 |
| `SYNTHETIC_OR_MOCK` | 132 |
| `DISABLED` | 15 |
| `BLOCKED` | 1 |
| Tests | 1384 passing, exit 0 |
| Researcher decisions deferred | 2 |

Those numbers need reading carefully. `LOCAL_REAL_IMPLEMENTATION` means the code
does real work against real local state — not that it reaches a target. The 132
`SYNTHETIC_OR_MOCK` entries are the ones whose *semantics* are simulated: they
exercise the control plane faithfully but stand in for something the system cannot
yet do.

## 2. What is genuinely functional, verified through its real path

Each of these was exercised end to end, not merely imported:

**The investigation pipeline.** A `full-demo` run produces 10 findings, 40 panel
reviews (4 roles × 10), 10 reports, 157 hypotheses, and an event stream. Findings
reach `REPORTABLE` with a `VERIFIED` verification behind each one; readiness
returns `ready: True` with no failed checks.

**The review panel.** REPRODUCE, NOVELTY, CRITERION and IMPACT each run as
independent deterministic components over stored state. A panel PASS is bound to a
snapshot digest, so editing a finding invalidates it. All four are required;
`INSUFFICIENT` is a distinct blocking outcome from `FAIL`.

**The investigation planner (D07).** After the wiring added in this pass, the
learn stage derives each investigation's next step and publishes
`INVESTIGATION_NEXT_STEP`. Verified on a real run: 10 events, each advising
`CLOSE` / `READY_TO_CLOSE`, which is correct because all 10 findings are
reportable.

**Effect authorisation (DDR-07).** Three tiers with the researcher as sole
approval authority: READ_ONLY runs autonomously, STATE_CHANGING needs a recovery
plan and escalates to an approval only when the risk assessment says so, and
DESTRUCTIVE requires explicit researcher approval bound to the exact request
fingerprint. Approvals are bound to the request, policy is checked before
approvals are counted, and an unclassifiable operation is refused rather than
assumed safe. Enforced at the mock egress broker **and** at the live permit
boundary via `LivePermitIssuer`.

**Research governance (DDR-03).** A sanitisation gate that fails closed, a source
registry with provenance and trust, a knowledge lifecycle of
INSIGHT → CANDIDATE → APPROVED with APPROVER-gated promotion, and the invariant
that research knowledge is never engagement Evidence.

**Environment discovery and skill assessment.** Both general mechanisms, not
one-off scripts. Discovery proposes MCP servers and registers nothing; skill
assessment inspects Skills and adopts only knowledge, never execution. Verified
through the CLI: three Skills assessed, one adopted at `INSIGHT` /
`UNTRUSTED_EXTERNAL`.

**The live sender.** `SocketSender` exists and satisfies the transport's
`Sender` protocol. Verified against real loopback sockets: DNS pinning with an
unresolvable hostname still connecting, a self-signed certificate refused, a 2 MB
body truncated to exactly 1,048,576 bytes, caller framing headers stripped,
`Host` override blocked.

## 3. Integration findings — the part that matters

Auditing integration rather than presence turned up several things worth stating.

**Three registry entries were stale and are now fixed.** `D07` claimed free-text
audit columns remained after DEF-060 closed them. The registry generator skipped
`_ENTRY_TEXT_OVERRIDES` for researcher-decision entries *and* for supplemental
entries, so `DDR-02`, `DDR-05`, `DDR-03`, `DDR-07` and `ADP-01` all kept reporting
their pre-work descriptions. Both branches are fixed and the committed registry now
regenerates byte-identically.

**`ADP-01` was understated.** The registry said the transport adapter was
disabled; in fact `live_transport.py` is 1556 lines implementing a complete
hardened gate, `LivePermitIssuer` implements both `issue` and `consume`, and the
only missing piece was a sender — which now exists.

**`ADP-02` is also closer than recorded.** `StrictResolver` is a complete
implementation: refuses private addresses, refuses legacy numeric forms, returns an
ordered all-public pin set. What remains is wiring, not building.

**Several capabilities were reachable only through a service call.** The planner
was one; it is now consulted by the ordinary task pipeline. A capability reachable
only by direct API invocation is not integrated, and that distinction is not
visible from the registry.

## 4. What is verified, and how

- **1384 tests, exit 0**, through `./scripts/test.sh`.
- **67 new guards revert-tested** across the last two sessions. 65 were
  individually load-bearing. The response cap was the exception, and for a good
  reason: it has three independent enforcement points, so removing any one leaves
  the bound intact. Defence in depth is the correct design for a security limit,
  and the test detects removal of all three.
- **Two of my own guards were wrong**, found by the full suite: one rejected `None`
  for an optional parameter, one omitted a status the code genuinely writes. Both
  fixed, and the test that should have caught the second now derives its vocabulary
  from actual call sites rather than from an inventory.
- **One real sender bug** was found by testing rather than review: the first read
  loop truncated bodies to ~64 KB when the response declared no `Content-Length`.

## 5. Readiness for the live phase

### What is ready

The **gate** is complete and hardened. `LiveTransport` refuses to construct while
`LIVE_TRANSPORT_ENABLED` is `False`, even when handed a correct activation token, a
resolver, an allowlist and a sender. Its 40+ refusal codes, single-use permits,
one-at-a-time lock, real-clock timeouts, poison-on-uncertainty and pinned-address
DNS are all implemented and tested.

Every component of the live stack now exists and composes: `StrictResolver` →
`SocketSender` → `LiveTransport` → `LiveHttpRuntime`, with `LivePermitIssuer` as
the authority.

### What blocks it

**Not code.** The read-only live path is complete. What blocks activation:

1. **A signed-off safety review.** `docs/architecture/live-capability-design-and-review.md`
   is written and asks four questions only the researcher can answer: whose
   credentials, what first target, whether the first live send needs human
   approval, and the rollback story.
2. **An explicit destination allowlist.** `resolve_and_validate` refuses to run
   without one, and inventing it would defeat the point.
3. **Two deliberate source edits** — the flag and the activation token. The token
   reads `I_HAVE_COMPLETED_THE_SAFETY_REVIEW`; asserting it on the researcher's
   behalf would make the mechanism meaningless.

### What is not built and cannot be, without live

- **13 adapters** — `ADP-01` needs activation; `ADP-02` needs wiring; `ADP-03`
  (browser) is genuinely new work with its own isolation problem; `ADP-04`, `05`,
  `06`, `07`, `08`, `09`, `10`, `11`, `12`, `13` each need an external service or
  credentials.
- **10 class runtimes** (`CLS-*`) — each needs a real verifier: a parser, a browser
  engine, egress mediation for callbacks. They are downstream of `ADP-01` and
  `ADP-03`.
- **59 recon-workflow entries** — mock because they plan over fixture data. They
  cannot be de-mocked before there is real traffic to plan over.

The dependency order is stark and worth stating plainly: **de-mocking the 132
synthetic entries requires the live path first.** There is no way to build the
real versions before the capability they exercise exists.

## 6. Residuals, stated honestly

- **Checkpoint key custody.** The HMAC authenticates the holder of the local key
  file, not a remote identity.
- **Two-approver distinctness.** Enforced as distinct identities, not distinct
  people. Enabling two accounts defeats it.
- **Sanitisation is a detector, not a guarantee.** Unlabelled high-entropy
  strings, base64 or percent-encoded identifiers, and split tokens are not matched.
  Latent rather than live, because external research is disabled.
- **`CRITERION` and `IMPACT` are presence and phrasing checks.** A hollow finding
  can satisfy them; they raise the floor without replacing human review.
- **`D12`** — Lead lifecycle history remains single-writer with no role-separated
  review.
- **`DDR-07`** — the ownership intelligence the decision calls for (distinguishing
  researcher-controlled from third-party resources, evidence-backed ownership
  graphs) is not built beyond account-session records. `MinimumHarmPlanner` ranks
  but does not act.
- **`DDR-03`** — no external provider exists; controlled practice is not built;
  RA18/RA19 still consume the local fixture path rather than the governance layer.

## 7. Conclusion

Zetsu is a **verified mock-scope system with a complete, dormant live gate.**

The honest summary of its capability: it can plan investigations, generate and test
hypotheses against deterministic local fixtures, verify findings, review them
through four independent gates, record evidence with content-addressed integrity,
enforce scope, policy and effect authorisation, checkpoint and restore its own
state with signed integrity, learn methodology under governance, and assess the
environment it runs in.

It cannot send a request to a target. That is not a gap in the code — the code
exists — it is an authorisation that has not been given, and the architecture was
deliberately built so that nobody but the researcher can give it.
