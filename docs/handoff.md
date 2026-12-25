# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 1. Task 1.1 is built and reviewed: the server keeps everything in PostgreSQL
(`internal/store`, `docs/database.md`, ADR-0019). The gateway keeps its own file.
**Next:** task 1.2 in `docs/plan/step-1.md`. The database user must then lose its owner rights, so
migrations and normal work need two different users.
**Open problems:** a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
