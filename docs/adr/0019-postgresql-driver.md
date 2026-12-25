# ADR-0019: PostgreSQL through pgx, one connection for one server

Status: accepted, 25 December 2026. Builds on ADR-0003 (PostgreSQL) and ADR-0018 (Go).

**Driver:** `github.com/jackc/pgx/v5` 5.13.0, because Go has no PostgreSQL driver. It adds
`pgpassfile`, `pgservicefile` and `golang.org/x/text`. Version 5.14.0 was hours old and was not used.
Migrations are numbered SQL files inside the program and need no other library.

**One connection:** all work runs on the connection that holds a database lock. A server that
loses the lock can then not write, and two servers can never sign grants from one database.

**Changed by ADR-0020:** migrations run with a separate command and user.

**Cost:** requests are handled one after another, and a second server cannot share the load. A
connection pooler in transaction mode (PgBouncer) does not work, because the lock belongs to a session.
