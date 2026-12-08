# Phase 20: live sender, DEF-060 preconditions, and two guard bugs

## Two guard bugs I introduced, and how they were caught

Worth recording first, because they are the most instructive thing in this pass.

In the previous pass I closed seven free-text lifecycle columns with closed
vocabularies, and I tested each **in both directions**: bogus values refused, and
every value the code writes still accepted. The full suite then found two
failures — both in my own guards:

1. **`update_knowledge_item.confidence` rejected `None`.** The parameter is
   `str | None`; `None` means "leave the stored value alone", which is a
   legitimate call. I had guarded an optional parameter as though it were
   required, and broke a real title-only update.
2. **`create_report_outcome.status` rejected `REJECTED`.** That is a real status
   `learning.record_outcome` writes and a test exercises. My vocabulary was built
   by reading the module and simply missed it.

Both are fixed. The reason they matter: my "every value is accepted" test only
covered the values **I had thought of**. Finding the rest required a test that
derives the vocabulary from actual call sites rather than from my inventory, which
is now what
`test_every_status_the_codebase_writes_is_accepted` does — it scans
`record_outcome(...)` call sites for literal statuses and asserts the guard accepts
every one.

The first version of that scan was also wrong: it scanned every `status="..."`
literal in the repository, which collects every table's vocabulary and proves
nothing. Scoping it to *this method's* call sites is what made it meaningful.

## Live sender (`live_sender.py`)

Correcting an earlier assessment: the live side was far more complete than I
reported. `live_transport.py` is 1556 lines implementing a complete, hardened
gate, and `LivePermitIssuer` already implements **both** `issue` and `consume`.
The entire missing piece was a `Sender` — a protocol with zero implementations.

`SocketSender` now exists and satisfies the transport's contract:

| Guarantee | How it is enforced | How it is proven |
|---|---|---|
| Dial only pinned addresses | `_require_pinned` refuses an empty set; the module contains **no** resolution call | An unresolvable hostname with a valid pin still connects; AST check asserts no `getaddrinfo` |
| No redirects | `follow_redirects` is refused outright | Test |
| TLS verify, no downgrade | `CERT_REQUIRED` + `check_hostname`; no constructor flag can disable | Self-signed certificate refused end-to-end |
| Bounded response | Three independent cap points | 2 MB body truncated to exactly 1,048,576 bytes |
| Sender owns framing | Caller-supplied `Content-Length`/`Transfer-Encoding`/`Host` dropped | Verified on the wire |
| Query string preserved | Request target derived via `urlsplit` | Verified on the wire |

**A real bug found by testing rather than review:** the first read loop stopped
after one `recv` when the response had no `Content-Length`, truncating bodies to
~64 KB. A target chooses whether to declare a length, so the cap could not depend
on it. Fixed by reading to EOF or the cap.

**A test that had to be strengthened:** the cap test initially used a response
that declared its length, and the chunked read never overshot — so disabling both
cap points left the test *passing*. The test now uses a streaming response with no
`Content-Length`, which is the case that actually exercises the bound.

The sender is **inert**: `factory.py` does not import it, `LIVE_TRANSPORT_ENABLED`
is `False`, and tests assert both. Writing it is not the same act as enabling it.

## DEF-060 precondition residuals closed

The vocabulary half was closed last pass. Three *ordering* preconditions remained,
where a valid value could be written in an invalid order:

- **`complete_recon_run`** now requires `RUNNING`, so a run cannot be completed
  twice or completed without starting.
- **`acknowledge_notification`** is idempotent for the same identity and refuses
  a different one, so an attribution record cannot be overwritten. Idempotent
  rather than a flat refusal because retrying an acknowledgement is normal, and a
  failing retry teaches callers to ignore errors.
- **`consume_specialist_work_product`** refuses an already-consumed or
  non-`PRODUCED` product, so one product cannot appear to have produced two
  follow-ups.

## Registry

The generator now applies `_ENTRY_TEXT_OVERRIDES` to **supplemental** entries as
well as requirement and decision entries. It previously skipped them, so `ADP-01`
kept reporting its original description after the sender existed. `ADP-01` is now
`PARTIAL` / `DISABLED` with its 13 tests cited and its activation prerequisites
stated.

## Still not activatable, deliberately

`LIVE_TRANSPORT_ENABLED` is `False`, the activation token is unacknowledged, and
the sender is unwired. `docs/architecture/live-capability-design-and-review.md`
states the four decisions the researcher must make (credentials, first target,
human approval for the first send, rollback) and the two source edits activation
requires. The token reads `I_HAVE_COMPLETED_THE_SAFETY_REVIEW`; asserting that on
the researcher's behalf would make the mechanism meaningless.
