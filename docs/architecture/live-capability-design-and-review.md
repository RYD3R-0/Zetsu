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
- the uncertain operation is never retried automatically. For a read-only
  request a timeout or unparseable response cannot have changed remote state, so
  the transport records the uncertainty and stays usable for *other* requests;
  it poisons the instance only for a non-read-only operation, which the
  transport refuses before sending today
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

### 2.3 Wiring, and what is deliberately absent

**There is no factory wiring, and there will not be any until the researcher asks
for it.** An earlier draft of this section described a `build_live_runtime(...)`
that would be added to `factory.py`; no such function exists. That is the correct
state, not an omission: if the default build path could produce a live runtime,
then enabling the flag would be enough to reach a target from any code that calls
the factory, and the second gate — the acknowledgement argument — would stop
meaning anything.

So the live stack is assembled explicitly by whoever activates it:

```python
SocketSender() → LiveTransport(..., activate=...) → LiveHttpRuntime(...)
```

with `LivePermitIssuer` as the authority. `build_mock_system` continues to return
the mock system and nothing else, and `tests/test_live_sender.py` asserts that
`sender` does not appear in `factory.py` at all, so a future change that wires it
in has to do so visibly.

## 3. Threat model, stated plainly

**What this design defends against**

| Threat | Defence |
|---|---|
| SSRF to internal services | Globally-routable-only check, independent of the allowlist |
| DNS rebinding | Pin to validated addresses; sender never re-resolves |
| Request smuggling via header injection | Framing headers refused at validation; sender builds its own framing |
| Redirect to an unvalidated host | No redirects followed |
| Accidental repeat | Single-use permit consumed before the send |
| Retry storm after a timeout | The timed-out operation is not retried and is recorded as uncertain; a read-only transport is not poisoned for unrelated requests |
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
risk is on Zetsu's side: an uncertain request, a stuck operation, an engagement
left in an odd state.

*Implementation:* a read-only timeout is recorded (`last_uncertainty`) and the
operation is not retried; unrelated requests continue on a fresh one-shot socket.
A non-read-only uncertain outcome still poisons the instance. In-flight operations
are marked `RECOVERY_REQUIRED` by the recovery service, never replayed. The kill
switch (`LIVE_TRANSPORT_ENABLED`) is re-checked at the effect boundary, so
flipping it stops everything immediately.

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
7. A read-only timeout leaves the timed-out operation un-retried and does not
   poison unrelated requests; a non-read-only uncertain outcome poisons the
   instance.
8. `LiveTransport.__init__` raises `LiveTransportDisabled` while the flag is
   `False`, so no live transport object can exist.
9. `LiveTransport.__init__` raises `LiveTransportDisabled` when the
   acknowledgement argument is wrong or missing.
10. The mock system is unchanged: no `Sender` is reachable from
    `build_mock_system`.

## 6. What activation requires from the researcher

**Corrected against the source.** An earlier draft of this section was wrong in
three ways, each of which would have cost the reader time: it named the parameter
`activation_token` where the constructor takes `activate`, it described two source
edits where only one is a source edit, and it referred to a `build_live_runtime`
that does not exist in `factory.py`.

Exactly one source edit, which I will not make:

```python
# src/research_core/live_transport.py, line 115
LIVE_TRANSPORT_ENABLED = False   # -> True
```

And the acknowledgement, which is an argument rather than an edit:

```python
LiveTransport(
    store,
    activate=ACTIVATION_TOKEN,   # parameter is `activate`
    resolver=StrictResolver(),
    allowed_cidrs_or_hosts=("your-target.example.com",),
    sender=SocketSender(),
)
```

The token's wording is the point: it records that a human read this review, agreed
with the decisions in §4, and accepted the residual risk in §3. If I set it
myself, the mechanism would mean nothing and the next reader would have no way to
tell a considered activation from an accidental one.

### There is no configuration layer

Verified by search: no `os.environ` or `getenv` appears in `live_transport.py`,
`live_runtime.py`, `live_resolver.py` or `live_sender.py`, and nothing outside
those modules constructs a `LiveTransport`. The allowlist, resolver, sender and
token are all constructor arguments, and the only way to supply them is to write
an activation script. That is deliberate — the module's own comment says the token
"cannot be defaulted, read from the environment, or inferred from configuration" —
but it means activation is a Python integration task, not a configuration change.

### The live path is read-only today

`READ_ONLY_METHODS = frozenset({"GET", "HEAD"})`, and `_require_read_only` refuses
every other method. So live mode currently means **live read-only GET/HEAD**.
Post-activation, DDR-07's state-changing tiers are unenforceable on this path
because nothing mutating can reach it.

### The scope validator is not optional in spirit

`LivePermitIssuer` calls a caller-supplied predicate and requires a truthy answer;
it implements no scope rules itself. A `lambda intent, target: True` therefore
disables scope checking for the live path. The validator must apply the
engagement's own rules, mirroring `egress.py`:

```python
def scope_validator(intent, target):
    rules = store.get_scope_rules(intent.engagement_id)
    if not rules:
        return False
    if any(r.excluded and r.matches(target) for r in rules):
        return False
    return any(not r.excluded and r.matches(target) for r in rules)
```

### The suite pins the safe default

`tests/test_live_transport.py` asserts `LIVE_TRANSPORT_ENABLED is False`. Flipping
the flag makes that test fail, which is the test doing its job. Run the suite
before the edit, expect the one failure after, and update the assertion to match
what the file declares rather than a hard `False`.

## 7. Honest statement of residual risk

Even with everything above, enabling this changes Zetsu from a system that cannot
affect the world to one that can. The first real request will be made against
infrastructure someone owns, from a network someone is responsible for, and if the
allowlist is wrong or the scope rules are wrong, Zetsu will faithfully send a
request where it should not.

The gate is strong. The gate is not omniscience, and no amount of code review
makes it so.

## 8. Researcher decision recorded 2026-12-11

The researcher approved the recommended defaults in section 4:

1. live capability is built unauthenticated first;
2. the first live run targets a domain the researcher owns;
3. the first live request requires the human `approvals` row in addition to the
   permit;
4. the rollback story is the existing kill switch and no-replay recovery.

This authorizes the design, not a blanket live run. The first self-owned target has
not yet been supplied, and class-runtime activation additionally requires the
orchestrator to be given the live stack plus per-class read-only probe plans and
evidence contracts. The mock runtime remains the default until those exist.
Authenticated live testing still waits on a credential-custody design (section 4.1);
the authenticated recon validation used a researcher-supplied session bound to
exact hosts, stored no credential in state or Evidence, and removed the file
afterwards.
