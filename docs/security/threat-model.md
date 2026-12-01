# Threat model (initial foundation)

## Assets

- Engagement scope and policy configuration.
- Local application state and audit records.
- Raw evidence artifacts and their integrity metadata.
- Researcher account/session material that may be introduced in future phases.

## Trust boundaries and threats

| Boundary | Threat | Current mitigation | Remaining gap |
|---|---|---|---|
| Researcher input → policy | Ambiguous destination or falsely labelled read-only action treated as allowed | Exact-origin comparison and several method/class checks | SR-03: URL ambiguity; SR-13: caller-asserted class; SR-14: no immutable/versioned scope snapshot |
| Target-controlled data → system | Content influences policy or execution authority | No target content/model agent path exists | Prompt-injection controls needed before any Agent/runtime |
| Execution request → runtime | Caller skips policy checks or state changes after authorization | CLI's current demo uses the gateway; bundled runtime is mock-only | SR-01/SR-02: direct runtime calls/injection and check-to-dispatch race; no OS egress isolation |
| Runtime → evidence persistence | Runtime completes but evidence registration fails | Hash-checked local mock artifacts | SR-04: operation row may be absent after runtime call |
| Evidence registration → storage | Path escape, artifact alteration, or metadata rewrite | Create-exclusive files, hashes, SQLite triggers | SR-05/SR-09/SR-10: path not confined on write, pre-existing permissions unchecked, triggers removable |
| Engagement → engagement | Cross-engagement data mixing | Records carry IDs and individual foreign keys | SR-06/SR-07: multiple active engagements and mismatched evidence links accepted |
| Audit/evidence views | Secrets copied into ordinary local records | Evidence files use restrictive mode when newly created | SR-08/SR-09: query values can be logged; existing DB/directory modes may be permissive |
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
