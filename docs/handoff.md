# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 1. Tasks 1.1 to 1.3 are built: PostgreSQL, organisations separated by row-level security,
and one server for several organisations, taken only from the verified key or certificate
(`docs/organisations.md`, ADR-0019 to 0021). In `internal/server`, reach everything of an organisation
through the `organisation` that `pipeline` or `gateway` returns.
**Next:** task 1.4 in `docs/plan/step-1.md`. The hash chain in the database exists already.
**Open problems:** a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
