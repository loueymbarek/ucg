# The server's database

`ucg-server` keeps releases, gateway positions and the audit record in PostgreSQL. It was tested with
PostgreSQL 16. The gateway does not use this database; it has its own ledger file.

## Prepare

Create an empty database and a user that owns it, for this server only:

```sh
sudo -u postgres createuser ucg
sudo -u postgres createdb -O ucg ucg
```

Set `"database"` in `server.json`. On the same machine, use the socket:
`postgres:///ucg?host=/var/run/postgresql&user=ucg`. On another machine, encryption with a checked
certificate is required: `postgres://ucg@db.example.tn/ucg?sslmode=verify-full&sslrootcert=/path/ca.crt`.
Do not write a password in the address. Use a password file: `&passfile=/path/pgpass`.

Connect directly, not through a pooler in transaction mode.

## Upgrade and go back

The server runs missing migrations when it starts, each completely or not at all. It refuses to start
if a migration was edited or the database was made by a newer version. **Make a backup before each
upgrade.** There are no automatic steps back: to go back, stop the server, restore that backup and start
the old version.

## Backup and restore

Use `pg_dump` or your usual PostgreSQL backup. Stop the server before a restore.

After restoring an **older** copy, the server has forgotten the newest releases. The gateway still
refuses to deploy a request twice, but a pipeline that repeats a forgotten request gets a new release.
Check the gateway's ledger and production before you start the pipelines again.

## When a change was not confirmed

If the connection breaks at the moment of saving, the server cannot know whether the change was saved.
It answers `OUTCOME_UNKNOWN`, and `ucg` ends with code 13. The release may still be deployed. A script
that uses `curl` should send an `Idempotency-Key` and repeat the request with the same key.

## When the server stops working with the database

- **"another ucg-server is using this database"**: only one server may run. After a crash of its
  machine, PostgreSQL is set to free the lock after about 30 seconds (not tested on a real network).
- **"the database was damaged, edited or restored"**: keep a copy as evidence and find the cause before
  you restore a backup. While the server runs, it checks the end of the audit record at each change and
  the original request before each grant. It checks everything when it starts.
