# Connections to CI systems

A connection lets UCG ask GitLab or GitHub about projects and runs. It needs a token that **can only read**.

**Now UCG only keeps the token safely. It does not call GitLab or GitHub yet**, so a new connection says `not_checked`. The calls
come with tasks 2.5 and 2.7.

## Add one

1. The CI system must be in `ci_systems` of the [signed policy](identity.md). The policy alone decides where the token goes:
   to the `issuer` of a GitLab, or to `api.github.com`. Somebody who steals the session of an owner cannot send it elsewhere.
2. Make a token in GitLab or GitHub: only reading, only the projects that UCG needs, and with an end date.
3. An owner sends it, with the session cookie of the browser. There is no page for it yet.

| Call | Who | Meaning |
|---|---|---|
| `POST /api/v1/integrations` | owner | `{"name":"main","kind":"gitlab","ci_system":"<name in the policy>","token":"..."}` |
| `GET /api/v1/integrations` | owner, security admin | List them. The token is never shown |
| `PUT /api/v1/integrations/<ID>/token` | owner | `{"token":"..."}` replaces the token |
| `DELETE /api/v1/integrations/<ID>` | owner | Disconnect |
| `GET /api/v1/capabilities` | everybody who is signed in | What UCG can do with each CI system, what is missing, and when it was tested |

`needs_token` means that the saved token is not used: the address in the policy changed, the CI system is no longer in the
policy, or the server has another key. An owner enters a token again. When the policy has expired, UCG takes no new token.

## Disconnect

UCG deletes the encrypted token at once. **Delete the token in GitLab or GitHub too.** Only that stops every copy.
The rest (name, address, times) is deleted after 90 days, or after `"keep_removed_connections_days"` (1 to 3650) in `policy.json`. The server looks
every six hours. An organisation
can have 100 connections, and 1000 with the removed ones. The [audit record](audit.md) stays; it has the name and the address, never the token.

## The key

Each organisation has a key in `connection-tokens.key`, encrypted with the [passphrase of the server](keys.md). New
installations have it. For an older one, as the server's user:

```sh
ucg-server connection key -config server.json -organisation demo
```

Then restart the server. Without this key releases still work, but nobody can add a connection.

To replace the key: move the file away, run the command, restart, and enter each token again.

## What this does not protect

- **Somebody who controls the running server can read the tokens.** UCG must be able to use them. No person can read one
  through UCG.
- A backup of the database has the encrypted tokens of its time. Together with the key and its passphrase it opens them. Keep the
  three apart. A restored backup also brings back connections that were removed since.
- PostgreSQL can keep a deleted row on the disk for some time, until it cleans up.
- **UCG cannot see that a CI system in the policy is really a GitLab.** A connection of the kind `gitlab` to a Jenkins is accepted, and the
  token belongs to the address of that Jenkins. Check the address in the answer.
- UCG does not check that a token can only read. That comes with the first call to the CI system.
