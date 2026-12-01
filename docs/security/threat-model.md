# Threat model (initial foundation)

## Assets

- Engagement scope and policy configuration.
- Local application state and audit records.
- Raw evidence artifacts and their integrity metadata.
- Researcher account/session material that may be introduced in future phases.

## Trust boundaries and threats

| Boundary | Threat | Current mitigation | Remaining gap |
|---|---|---|---|
| Researcher input → policy | Ambiguous destination or falsely labelled read-only action treated as allowed | Exact-origin comparison, stricter URL rejection, method/class checks | Known SR-03 parser cases now reject; SR-13 caller-asserted class and SR-14 snapshot issue remain |
| Target-controlled data → system | Content influences policy or execution authority | No target content/model agent path exists | Prompt-injection controls needed before any Agent/runtime |
| Execution request → runtime | Caller skips policy checks or state changes after authorization | CLI's current demo uses the gateway; bundled runtime is mock-only | SR-01/SR-02: direct runtime calls/injection and check-to-dispatch race; no OS egress isolation |
| Runtime → evidence persistence | Runtime completes but Evidence registration fails | Durable PREPARED/STARTED state and append-only operation events | If Evidence fails, EVIDENCE_CAPTURE_FAILED is recorded when DB is available; DB failure can leave STARTED (SR-04) |
| Evidence registration → storage | Path escape, artifact alteration, or metadata rewrite | Canonical UUID/ownership checks, resolved-root/symlink checks, POSIX owner-only path validation, create-exclusive files, hashes, SQLite triggers | Store API path/link cases and POSIX modes hardened; DB-owner modification, encryption, key management remain |
| Engagement → engagement | Cross-engagement data mixing | Store activation serialization, policy active-count check, Evidence ownership validation | Direct DB modification remains possible; no composite DB constraint |
| Audit/evidence views | Secrets copied into ordinary local records | Ordinary policy/operation metadata omits URL path/query/purpose; CLI operation view is minimized | Raw Evidence retains complete URLs in plaintext local files; encryption/access auditing, non-POSIX controls, and full secret classification remain open |
| Local files → Git | Secrets/evidence accidentally committed | `.gitignore`, separated default data directory, docs | Human review and automated secret scanning still needed |

## Out of scope for this first threat model

The first slice does not implement a live browser, HTTP client, scanner, remote
service, Agent, or model integration. It is not safe to treat the current
in-process gateway as sufficient for future network access.

## Security assumptions

- The local OS account and Python runtime are not compromised.
- A future researcher reviews the actual program scope before activation.
- Synthetic demonstration scope is not real authorization.
- Mock evidence contains no real credentials or target data.

The current implementation does not satisfy a threat model where another
process under the same OS identity can modify the SQLite database or storage
tree. Review `implementation-security-review.md` before treating evidence or
policy state as tamper-resistant.
