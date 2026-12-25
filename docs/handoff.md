# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 1. Tasks 1.1 to 1.7 are built: PostgreSQL, organisations separated by row-level security,
one server for several organisations, a complete audit record with a timeline (`docs/audit.md`), and
decisions by OPA with signed policies (`docs/policy.md`), and passwords from a vault (`docs/vault.md`, ADR-0019 to 0025). In `internal/server`, reach everything of an organisation through the
`organisation` that `pipeline` or `gateway` returns. Read the body of a request before anything that
waits for the database: otherwise an abandoned request is not noticed.
**Next:** task 1.8 in `docs/plan/step-1.md`: sign-in for people through OIDC.
**Open problems:** a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
