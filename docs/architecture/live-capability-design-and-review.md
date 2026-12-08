# Live capability: design and safety review

Status: **design and review, for the researcher's decision.** Nothing in this
document is activated. `LIVE_TRANSPORT_ENABLED` and `ACTIVATION_TOKEN` remain
unchanged, and the sender it specifies is not wired into `factory.py`.

This is the "separate safety review, explicit design, and enforcement tests"
that `AGENTS.md` requires before an external-effect capability is implemented.
It is written so the researcher can approve or reject it on stated grounds rather
than on confidence in the implementer.

---

## 1. What already exists

A correction to an earlier assessment, measured against the source:

`live_transport.py` is 1556 lines and 40 top-level definitions. It is a complete,
hardened **gate**:

- 40+ stable `RefusalReason` codes with exact-match assertions in tests
- `LivePermitIssuer` implements **both** `issue` and `consume` — the protocol's
  full contract, not just half
- single-use permits bound to operation id, intent fingerprint, destination, TTL
- one-request-at-a-time lock; a second caller is refused, not queued
- hard timeouts measured on the real monotonic clock so a test double cannot
  extend them
- a poison flag after any timeout or uncertain effect: never retried
  automatically
- DNS resolution that refuses without *both* an injected resolver and an explicit
  allowlist, and refuses every non-globally-routable address independently
- no redirect following; hop-by-hop and framing headers refused
- `LiveHttpRuntime` adapter exists, is complete, and is **not** wired into
  `factory.py`

**What does not exist: a `Sender`.** The protocol is defined; there are zero
implementations in `src/`. The only senders anywhere are `FakeSender` and
`SentinelSender` in tests.

So the gap between today and a live request is one object, deliberately left
unwritten. That is the whole of the remaining implementation.

## 2. What will be built

### 2.1 `SocketSender` — the sender

`src/research_core/live_sender.py`, implementing the existing `Sender` protocol:

```python
class SocketSender:
    """One-shot HTTP/1.1 sender, pinned to validated addresses."""

    def __init__(self, *, permit_tls: bool = True, user_agent: str = "zetsu/…"): ...

    def __call__(self, request: TransportRequest) -> tuple[int, dict[str, str], bytes]:
        ...
```

**Contract it must satisfy, all enforced by the transport and re-asserted in the
sender's own tests:**

1. **Connect only to `request.pinned_addresses`.** Never re-resolve. The address
   the transport validated is the address dialled, which is what closes DNS
   rebinding between validation and connection.
2. **Send exactly one request.** No retries, no connection reuse, no redirects.
   `request.follow_redirects` is always `False` and the sender refuses if it is
   not.
3. **TLS verify on, no fallback.** `ssl.create_default_context()`; a certificate
   failure is a refusal, never a downgrade. There is no option to disable
   verification.
4. **Bounded response.** Stop reading at `MAX_RESPONSE_BYTES`, report
   `body_bytes_discarded`, never buffer past the cap.
5. **Bound to the request's own values.** `Host` from `request.host`, method from
   `request.method`, path from the validated URL. The sender cannot be told to
   send somewhere else.
6. **No proxy, no environment proxy.** `urllib`'s proxy handling is not used;
   a raw socket connection is made to the pinned address.

**Deliberately excluded:** HTTP/2, connection pooling, cookies, authentication
headers beyond what the intent carries, and request bodies (the transport is
read-only, `GET`/`HEAD` only).

### 2.2 `Resolver` implementation

A `getaddrinfo`-based resolver already exists as `live_resolver.py`. Wiring it is
one line; it is not new work.

### 2.3 Factory wiring, behind the gate

`factory.py` gains a `build_live_runtime(...)` that constructs
`SocketSender` → `LiveTransport` → `LiveHttpRuntime` with `LivePermitIssuer`, and
**returns nothing unless** `LIVE_TRANSPORT_ENABLED is True` and the activation
token matches. The default build path is untouched: the mock system is still what
`build_mock_system` returns.

## 3. Threat model, stated plainly

**What this design defends against**

| Threat | Defence |
|---|---|
| SSRF to internal services | Globally-routable-only check, independent of the allowlist |
| DNS rebinding | Pin to validated addresses; sender never re-resolves |
| Request smuggling via header injection | Framing headers refused at validation; sender builds its own framing |
| Redirect to an unvalidated host | No redirects followed |
| Accidental repeat | Single-use permit consumed before the send |
| Retry storm after a timeout | Poison flag; no automatic retry |
| Scope drift between authorisation and send | Permit fingerprint includes the full intent |

**What it does not defend against, and cannot**

- **A malicious target.** Response bodies are attacker-controlled. They are
  evidence only after redaction, and the existing pipeline treats them that way.
- **A wrong-but-authorised request.** If an in-scope request is destructive, the
  transport is not the thing that stops it — the effect tiers from DDR-07 are,
  and they are enforced at the authority, not here.
- **TLS interception by a user-controlled CA store.** Verification uses the
  system trust store.

## 4. The decisions this design asks the researcher to make

These are the questions I should not answer alone. Each has a recommended default
and a reason.

### 4.1 Whose credentials, and where do they live?

The transport is read-only and sends no auth by default. Any authenticated live
testing needs session material for `ADP-04`/`ADP-05`, and **there is no
credential custody design today.**

*Recommendation:* build live capability **unauthenticated first**. Anonymous
read-only reads prove the plumbing end to end without creating a secrets problem.
Authenticated capability waits for a custody design.

### 4.2 What is the first allowed target?

`resolve_and_validate` refuses to run without an explicit allowlist, and I will not
invent one.

*Recommendation:* the researcher supplies a single, self-owned domain for the first
run. Not a client's, not a bug bounty target — something where a mistake costs
nothing.

### 4.3 Does the send require human approval, or only the permit?

Today the permit is issued by `LivePermitIssuer` on scope + engagement state alone;
no human is in the loop.

*Recommendation:* for the first live run, require the `approvals` row as well —
binding to the same fingerprint the permit uses — so the first live request cannot
happen without an explicit human act. Remove that requirement only after the
plumbing is proven.

### 4.4 What is the rollback story?

The transport is read-only, so there is nothing to roll back on the target. The
risk is on Zetsu's side: a poisoned transport, a stuck operation, an engagement
left in an odd state.

*Recommendation:* document, and test, that a poisoned transport is discarded and a
fresh one built; that in-flight operations are marked and reconciled; and that the
kill switch still stops everything.

## 5. Enforcement tests, before any activation

Each of these is a test that must fail if the corresponding defence is removed —
the standard this repository already holds (65 guards revert-tested).

1. Sender refuses when `pinned_addresses` is empty.
2. Sender connects to the pinned address, not a re-resolved one (resolution is
   stubbed to return a different address after validation; the sender must still
   dial the pinned one).
3. TLS verification failure refuses rather than connecting.
4. Response larger than `MAX_RESPONSE_BYTES` is truncated and reports discarded
   bytes.
5. `follow_redirects=True` is refused by the sender.
6. A second request on a consumed permit raises before any socket is opened.
7. A timeout poisons the transport and the next call refuses.
8. `build_live_runtime` returns `None` while the flag is `False`.
9. `build_live_runtime` returns `None` when the token is wrong.
10. The mock system is unchanged: no `Sender` is reachable from
    `build_mock_system`.

## 6. What activation requires from the researcher

Two deliberate source edits, and I will not make either:

```python
# src/research_core/live_transport.py
LIVE_TRANSPORT_ENABLED = True
```

and a `LiveTransport(..., activation_token="I_HAVE_COMPLETED_THE_SAFETY_REVIEW")`
at the construction site.

The token's wording is the point: it records that a human read this review, agreed
with the decisions in §4, and accepted the residual risk in §3. If I set it
myself, the mechanism would mean nothing and the next reader would have no way to
tell a considered activation from an accidental one.

## 7. Honest statement of residual risk

Even with everything above, enabling this changes Zetsu from a system that cannot
affect the world to one that can. The first real request will be made against
infrastructure someone owns, from a network someone is responsible for, and if the
allowlist is wrong or the scope rules are wrong, Zetsu will faithfully send a
request where it should not.

The gate is strong. The gate is not omniscience, and no amount of code review
makes it so.
