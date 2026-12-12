# Working on Q-TRUST

- Keep changes inside this project. Use synthetic records for all workflows and test fixtures.
- Route each protected operation through `Gateway.evaluate`. Keep HTTP operator controls and signed-agent entry points explicit.
- Use Node's native cryptographic APIs. Preserve signature domain separation, nonce semantics and database transaction boundaries.
- Run `npm test` after changes. Update benchmark JSON only with output from `benchmarks/evaluate.mjs`.
- Keep simulated and measured results labeled. Record verification status in `TEST_REPORT.md`.
