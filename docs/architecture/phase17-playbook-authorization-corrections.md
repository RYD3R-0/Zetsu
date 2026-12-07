# Phase 17 — correcting the playbook and authorization layer

This phase corrects three defects that made earlier claims stronger than the
code supported. It is a correctness pass, not a feature expansion. The
Mock-Only boundary is unchanged.

## 1. One attempt no longer marks every playbook step performed

**Defect (reproduced before fixing).** A five-step playbook reported five
`PERFORMED` rows after only two operations ran. The old logic said: *if the
attempt has any operation and its result is `SUPPORTED`/`NOT_SUPPORTED`, mark
every step `PERFORMED`*. That is the "names, not behaviour" failure this system
exists to prevent.

**Fix.** `playbook_steps.py` now requires an explicit binding per step:

- `PERFORMED` — the step is bound to an operation id that is present in **this
  attempt's** evidence, and the cited evidence belongs to the attempt.
- `INCONCLUSIVE` — the attempt completed but no operation is bound to this step,
  so its performance is unknown.
- `BLOCKED` / `FAILED` / `NOT_EXECUTED` — policy, execution error, or no result.

The probe binds only the two operations it actually performs (owner baseline,
alternate-context request) to the first two steps. Verified: **2 performed,
3 unknown** for the same five-step plan.

Recording failures are no longer swallowed. `_record_probe_steps` emits
`PLAYBOOK_STEPS_RECORDING_FAILED` instead of silently passing.

## 2. Source provenance is no longer mislabelled

**Defect.** `import_sourced_playbooks()` stored an *authored summary* and labelled
it `review_state=REVIEWED` with provenance `retrieved from <url>`. A hash of our
own text was standing in for verification of someone else's page.

**Fix.** The stored note is now labelled `AUTHORED_SUMMARY`, its review state is
`UNREVIEWED`, and its provenance says plainly that it is not a captured page and
names the URL a reviewer must open. Playbook `sources` now carry
`artifact_kind`, `source_review_state`, and `external_access: false`. A test
asserts each of these.

## 3. Playbook guidance is resolved server-side

**Defect.** `create_test_plan` accepted caller-supplied guidance whose only
check was "the hash is 64 characters". Forged methodology under a legitimate
playbook ID would have been accepted.

**Fix.** `_resolve_playbook_guidance` looks up the stored version by id and
version, requires `APPROVED` + `integrity_ok`, requires the supplied hash to
equal the stored `content_hash`, and rebuilds the guidance body from stored
content. The caller's text is discarded.

Verified behaviours (`tests/test_trusted_guidance.py`, 5 tests):

| Input | Result |
|---|---|
| Valid approved hash + forged methodology | forged text discarded, stored content used |
| Mismatched hash | rejected |
| Draft/unapproved version | rejected |
| Nonexistent playbook | rejected |
| Accepted plan | carries advisory-only markers and source references |

## 4. A genuine authorization vertical slice

Earlier "slice" tests exercised pieces separately, and the mock access-control
runtime produced its verdict from a construction flag. That could not show a real
secure-vs-vulnerable difference.

**Changes:**

- `MockAccessControlRuntime` now derives its decision from identity versus
  resource ownership (`secure=True` returns 403 for a non-owner). A single
  runtime can produce both outcomes from the request, not from wiring.
- The probe authenticates REST claims with real synthetic auth session tokens,
  uses the **owner** for the baseline and the **principal** for the alternate,
  and targets the claim's resource. It records an `INCONCLUSIVE` result rather
  than fabricating one when a session cannot be established.
- `tests/test_authorization_slice.py` drives the REST BOLA surface end to end.

Observed vulnerable exchange pair:

```
baseline   acct account-a  owner account-a  authorized True   cross False
alternate  acct account-b  owner account-a  authorized False  cross True
```

That is a real ownership comparison: same resource, different identity,
different authorization outcome.

## 5. Capability matrix separates draft from approved

The matrix previously reported any playbook as coverage. It now reports, per
subclass, `approved_playbook_ids`, `draft_playbook_ids`, and
`playbook_source_review`. A gap exists only when there is **no approved**
playbook.

Current honest state: **35 subclasses have draft methodology, 0 have approved
methodology, 18 have none, 0 are live-capable.**

## 6. Regression discipline

Changing the probe affected the mock demo. The first attempt produced 5 findings
instead of 10 because surface headers (class-fixture and GraphQL) were computed
before per-request headers were copied. After restructuring so surface headers
are final before per-identity headers are built, `full-demo` returns exactly the
baseline outcome set:

```
Account profile            SUPPORTED
Authentication and sessions SUPPORTED
Checkout workflow          SUPPORTED
File attachments           SUPPORTED
GraphQL profile            INCONCLUSIVE  (pre-existing)
Notifications              SUPPORTED
Organization administration SUPPORTED
REST tenant administration SUPPORTED
Search and pagination      SUPPORTED
Synthetic class fixtures   SUPPORTED
```

## Verification

- `tests/test_playbook_steps.py` (7) — includes the original defect as a regression.
- `tests/test_trusted_guidance.py` (5)
- `tests/test_authorization_slice.py` (8)
- `tests/test_capability_matrix.py` (10), `test_sourced_playbooks.py` (9)
- Focused suites: 60 tests OK; capability + sourced: 20 OK.
- Full suite: see §7.

## 7. Full suite

`set -o pipefail; ./scripts/test.sh` is run after these changes. The result is
recorded in the log referenced by the session report; this document does not
assert a pass count it did not observe.

## Still open

- All 25 sourced playbooks are drafts with authored (unreviewed) source notes.
  A human must open each cited source and approve.
- Only the REST BOLA path has a genuine ownership runtime; other classes still
  use fixed marker fixtures.
- No class is lab- or live-validated. `live_capable` is 0 everywhere.
- Earlier tool-authority, verification-snapshot and stop-reason findings are
  unchanged by this phase.
