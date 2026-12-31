# The server's database

`ucg-server` keeps releases, gateway positions and the audit record in PostgreSQL. It was tested with
PostgreSQL 16. The gateway does not use this database; it has its own ledger file.

## Prepare

Use two database users. The **owner** changes the structure. The **server** user only reads, adds and
updates what the server needs. It cannot change an audit event, and can delete only sessions, roles of people and [connections](connections.md) with what was copied from them and their messages.

```sh
sudo -u postgres createuser ucg_owner
sudo -u postgres createuser ucg_server
sudo -u postgres createdb -O ucg_owner ucg
```

PostgreSQL must let each of them sign in, for example with a password or a mapping in `pg_ident.conf`.
**The system account that runs the server must not be able to sign in as the owner.** Otherwise someone
who takes over the server could remove every protection. Run `migrate` and `organisation` from an
administrator's account, and keep the owner's password out of the server's password file.
Put the address with the **server** user in `"database"` in `server.json`, and never the owner's. On the
same machine, use the socket: `postgres:///ucg?host=/var/run/postgresql&user=ucg_server`. On another machine, encryption with a checked
certificate is required: `postgres://ucg_server@db.example.tn/ucg?sslmode=verify-full&sslrootcert=/path/ca.crt`.
Do not write a password in the address. Use a password file: `&passfile=/path/pgpass`.

Then prepare the database. This makes the tables, the first organisation listed in `server.json`, and
the rights of the server user:

```sh
ucg-server migrate -config server.json -owner "postgres:///ucg?host=/var/run/postgresql&user=ucg_owner"
```

The server refuses to start if its user is an administrator, owns the tables or has more rights than
these, and if a table lost its protection.

Connect directly, not through a pooler in transaction mode.

## Upgrade and go back

Upgrade the server and all its gateways together. A gateway refuses a policy with settings that it does not know, so sign
a policy with new settings only after that.

Stop the server, run `ucg-server migrate` of the new version, and start it. Each migration runs
completely or not at all. The server refuses to start if one is missing or was edited, or if the
database was made by a newer version. **Make a backup before each
upgrade.** Migration 14 writes the audit record new: it needs time and about as
much free disk as that table has now. There are no automatic steps back: to go back, stop the server, restore that backup and start
the old version. Going back to a version before task 1.3 also needs the steps in
[organisations.md](organisations.md).

From the version with one organisation: keep its database user as the owner, create `ucg_server`, and
change `"database"` to the new user. All records go to the first organisation listed in
`server.json`.

## Several organisations

```sh
ucg-server organisation add  -owner <owner's address> -name client-b
ucg-server organisation list -owner <owner's address>
```

Each row names its organisation, and PostgreSQL shows a transaction only the rows of the organisation
that it named. A forgotten filter in the code therefore shows nothing of another client. Each
organisation has its own audit chain. A name cannot be changed later.

**What this does not stop:** the server chooses the organisation. An attacker who controls the whole
server program, or a database administrator, can reach every organisation in that database. A client
that needs more can have its own server and database.

The files that a new organisation needs are described in [organisations.md](organisations.md).

## Backup and restore

Use `pg_dump` as an administrator (other users see no rows) or your usual PostgreSQL backup. Stop the server before a restore.

After restoring an **older** copy, the server has forgotten the newest releases. The gateway still
refuses to deploy a request twice, but a pipeline that repeats a forgotten request gets a new release.
Check the gateway's ledger and production before you start the pipelines again.

**Keys and people come back too.** If you restore the key file from the same time, keys that you revoked since then work
again, and members that you removed have their role again, and so do removed [connections](connections.md) with their encrypted token. Nothing warns you. Keep the newest key
file when you restore the database, and remove those members again as soon as the server runs.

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
