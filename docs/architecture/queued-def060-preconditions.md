# Queued work: DEF-060 precondition residuals

Prepared while certification runs (no edits applied during a run). Three
precondition gaps remain after the vocabulary half of DEF-060 closed. They are
distinct defects — each allows a *valid* value to be written in an *invalid
order* — and each has an exact patch below.

## 1. `complete_recon_run` — repeatable, no `RUNNING` precondition

**Location:** `src/research_core/research_store.py`, `complete_recon_run`.

**Current:** selects only `engagement_id`, then unconditionally writes
`state = 'READY'`. A run can be completed twice, and a run that was never started
can be marked ready.

**Lifecycle, verified:** `start_recon_run` inserts with `state = 'RUNNING'` and
`completed_at = NULL`; `complete_recon_run` is the only writer of `'READY'`.

**Patch:**
```python
row = connection.execute(
    "SELECT engagement_id, state FROM recon_runs WHERE recon_run_id = ?",
    (recon_run_id,),
).fetchone()
if row is None:
    raise KeyError("Recon run does not exist")
if str(row["state"]) != "RUNNING":
    raise ValueError(
        f"Recon run must be RUNNING to complete; found {row['state']}"
    )
```

**Risk:** an existing caller that completes an already-complete run would now
raise. `RECON_RUN_READY` is emitted once per run today, so the risk is low but the
test suite must confirm it.

## 2. `acknowledge_notification` — overwrites the acknowledger

**Location:** `src/research_core/research_store.py`, `acknowledge_notification`.

**Current:** writes `ACKNOWLEDGED`, `acknowledged_at` and `acknowledged_by`
unconditionally. A second caller silently replaces the first acknowledger, which
destroys an attribution record.

**Patch:** make acknowledgement idempotent for the *same* identity and refuse a
different one:
```python
if str(row["state"]) == "ACKNOWLEDGED":
    if str(row["acknowledged_by"]) == acknowledged_by.strip():
        return dict(row)          # same person, same result, no rewrite
    raise ValueError(
        "Notification was already acknowledged by "
        f"{row['acknowledged_by']}; a different identity cannot overwrite it"
    )
```
**Why idempotent rather than a flat refusal:** retrying an acknowledgement is a
normal thing for a client to do, and failing a retry teaches callers to ignore the
error. Overwriting a *different* person's acknowledgement is the actual defect.

## 3. `consume_specialist_work_product` — no already-consumed check

**Location:** `src/research_core/research_store.py`,
`consume_specialist_work_product`.

**Current:** selects the row, then unconditionally writes `CONSUMED`. Products are
produced with `state = 'PRODUCED'`; consuming twice re-stamps `consumed_at` and
can attach a second `follow_up_action_id`, so one product appears to have produced
two follow-ups.

**Patch:**
```python
if str(row["state"]) == "CONSUMED":
    raise ValueError(
        "Specialist work product was already consumed at "
        f"{row['consumed_at']}"
    )
if str(row["state"]) != "PRODUCED":
    raise ValueError(
        f"Specialist work product must be PRODUCED to consume; found {row['state']}"
    )
```

**Risk:** `specialists.py` consumes in a loop over products it just selected as
unconsumed, so a double consume would indicate a real bug rather than a legitimate
retry. Refusing is the correct direction.

## Test plan

One test module addition covering, for each of the three:

- the invalid order is refused (complete a completed run; overwrite another
  acknowledger; consume a consumed product)
- the valid path still works
- the idempotent path for notifications returns the same record without rewriting

Then revert-test each guard: disabling it must fail a specific test.

## Deliberately not included

Nothing here changes a vocabulary, an event, or a schema. These are ordering
preconditions only, which is why they can be three small patches rather than one
broad change.
