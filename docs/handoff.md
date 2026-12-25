# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 1. Tasks 1.1 to 1.4 are built: PostgreSQL, organisations separated by row-level security,
one server for several organisations, and a complete audit record with a timeline (`docs/audit.md`,
ADR-0019 to 0022). In `internal/server`, reach everything of an organisation through the
`organisation` that `pipeline` or `gateway` returns. Read the body of a request before anything that
waits for the database: otherwise an abandoned request is not noticed.
**Next:** task 1.5 in `docs/plan/step-1.md`. It needs a new Go module, which the owner must approve.
**Open problems:** a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
