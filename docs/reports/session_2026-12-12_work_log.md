# Session 2026-12-12 — review hardening and the first real-target findings

Code commit: `93c3359`. Engagement: `b40a3b6c-06f6-47e4-83c9-34ba3895f20e`
(Linktree). Findings: `~/Desktop/Zetsu-Engagement/findings/`.

## Clean start

The old test engagements and scratch state were deleted at the researcher's
direction: `Zetsu-Auth`, `Zetsu-Auth2`, `Zetsu-Linktree`, `Zetsu-Recon`,
`Zetsu-Recon2`, and the `/tmp/opencode` logs. The pre-fix contaminated evidence
went with them. A fresh engagement was onboarded from the program page and
activated.

Authenticated reconnaissance recorded 13 assets, 4 applications, and 47 features.
The session was bound to `linktr.ee` only; the store kept the label and header
name, never a credential value. The supplied cookie is outside Git and was
owner-only.

## What the target run found

The read-only live pipeline plus the bounded class sweep produced **36
findings**, every one `MIS-04` (a document response missing browser-security
headers). Each is `SUPPORTED` at the attempt, `VERIFIED` by the deterministic
verifier, and `CONFIRMED` at the finding. No debug exposure, backup exposure,
CORS, open redirect, authentication bypass, or IDOR finding was confirmed on the
target in this run.

The findings report labels all 36 as **informational header hardening** and does
not present them as submittable vulnerabilities. Evidence is
`RUNTIME_EXCHANGE`; bodies are projected or hashed, and no session value appears
in the report. The same URL can appear under more than one feature title when
discovery reached it through both a sitemap and a link crawl.

## Fixes landed

- **MIS-05 false positive / false negative:** `body_is_html` now comes only from
  the safe `content-type` projection, parses the media type before `;`, and
  accepts only `text/html` / `application/xhtml+xml`. A `text/plain;
  name="backup.html"` response is no longer skipped, and a real non-HTML dump
  beginning with `<html` is still evaluated. The test drives the projection
  through the MIS-05 verifier.
- **Live hunt safety:** `--resume` is explicit; non-ACTIVE engagements are
  refused without it and the sweep cannot run without it. `--allow-host` only
  narrows the scope-derived allowlist and refuses any out-of-scope or malformed
  entry. `--session-host` must be covered. Negative limits are refused before
  any network. A failed sweep exits 1.
- **Credential-safe errors and hand-back:** live paths emit only the exception
  type; a last-resort wrapper catches an escaped failure and returns an ACTIVE
  engagement to `AWAITING_RESEARCHER`. A returned transition failure is also
  handed back. The post-pipeline skips a redundant await when the engagement is
  already awaiting.
- **Authenticated browser surfaces:** `--browser-url` seeds the real browser
  with an absolute, allowlisted, credential-free page. Seeds are matched by
  scheme/host/port; cookies are attached only when the seed host is in
  `--session-host`. A non-matching seed spends no page budget.
- **Session reaches class probes:** the orchestrator passes
  `live_request_headers` to `LiveClassAttemptService.execute`, so class probes,
  not only recon, carry the researcher's session. Scope, endpoint, and
  application still come from stored records.
- **Verification wording:** a live class is verified against the registered
  class verifier's live baseline and alternate exchanges. The stored rationale
  for the 36 pre-fix findings still says "mock Evidence"; the report substitutes
  the live wording and records that the stored text predates the fix.

## Review record

- `R-18d00e9` found four blocking issues: raw-body HTML detection, silent
  resume, raw exception text, and a widening `--allow-host`. All four were
  fixed and re-tested.
- `R-all-3` reviewed the full 1,042-line diff and returned **APPROVE with
  notes**. The material notes were applied: media-type parsing, guarded second
  resume, hand-back on returned failure, port/query seed validation,
  auth-host normalization, fixed error text, and JSON-safe sweep fallback.
- `R-delta-2` returned **APPROVE** on the fixes.
- `R-delta-3` is the final tiny re-check of the live rationale, engine port, and
  fallback-type changes.

## Validation observed

- 100 helper/recon/projection/verifier/live tests.
- 44 focused live tests, including the live class end-to-end and the
  session-threading assertion.
- 20-test live-orchestration suite.
- Full suite on `93c3359`: **2,233 tests, OK (1 skipped), 0 failures** in
  6,749 s.
- The code commit is `93c3359`; the documentation commit follows it.

## Security state

The supplied session's access token expired during the session. The refresh
token is valid until 2027, but the token exchange is not implemented in the
read-only path. The owner-only session file remains outside Git and should be
shredded after rotation; the researcher must rotate the session before the next
authenticated phase. No new evidence leak was observed. The old contaminated
records were deleted with the old engagement.

## Remaining work

- **P3 auth/IDOR:** needs a second identity/session for cross-identity object
  tests. The live classes are AUTH-01/05, AZ-01/02/04/06, and MIS-06; the first
  read-only increment is AUTH-01 plus session custody.
- **Authenticated admin SPA:** the `/admin` browser seed navigated but returned
  no rendered text in the 1.5 s capture window. Add a bounded render wait (and
  perhaps a second snapshot) and retest with a fresh session.
- **P4 inert payloads, P5 state-changing classes, P6 report path, P7 soak/fuzz**
  remain as described in `docs/architecture/real-world-readiness-plan.md`.
