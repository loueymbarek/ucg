# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 1. Tasks 1.1 and 1.2 are built: the server keeps everything in PostgreSQL, separated by
organisation (`internal/store`, `docs/database.md`, ADR-0019 and 0020). The gateway keeps its own file.
**Next:** task 1.3 in `docs/plan/step-1.md`. `Postgres.Organisation(name)` gives the store of one
organisation; the server must choose it from the verified key or certificate. Policy, keys, signing key
and gateway names are still for one organisation.
**Open problems:** a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
