# Development boundaries

- Read `docs/architecture/` before changing architecture-sensitive behavior.
- The v0.7 and v0.8 specifications are cumulative; preserve both originals.
- Keep policy decisions deterministic and enforced in application code.
- The current execution runtime is mock-only. Do not add a live HTTP client,
  browser egress, scanner, or target-testing workflow as an incidental change.
- Any future external-effect capability requires a separate safety review,
  explicit design, and enforcement tests before implementation.
- Keep raw evidence and local databases outside Git. Never add real credentials,
  cookies, tokens, or engagement evidence to fixtures or tests.
- Preserve separate scope, eligibility, policy, execution, evidence, and
  investigation state dimensions.
- Run `./scripts/test.sh` after code changes and report actual results.
