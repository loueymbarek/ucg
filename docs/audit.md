# The audit record

Every organisation has its own list of events in the database. Each event includes the hash of the one
before it, so a changed, missing or moved event is found.

**Recorded:** new and revoked pipeline keys, the policy version when it changes, requests with the
decision, [approvals and rejections](approvals.md), grants, results, refused requests of a valid key, grants that the gateway refused, reports of
a gateway that the server refused, gateway ledgers, [sign-ins](sign-in.md) of people, changes of [members](roles.md) and [connections](connections.md), and what people were refused
because of their role.

```sh
ucg-server audit timeline -config server.json -organisation demo -id rel_...
ucg-server audit verify   -config server.json -organisation demo
```

Both work while the server runs. They check all records first and show nothing if something is wrong.

**Keep a copy elsewhere.** An administrator of the database can rewrite the whole record with new hashes.
`audit verify` prints the number of events and the last hash. Note them regularly in a place this
administrator cannot change.

## Good to know

- A new pipeline key works only after its creation was recorded. The server refuses a key whose entry in
  the key file was edited or moved to another client, and a revoked key that comes back, for example with a restored backup. Look
  for `PIPELINE KEY REFUSED` in its log. Make a new key instead. One exception: a moved key is not noticed
  while the records of its first client are damaged, or that client is not in `server.json`.
- Always use `key revoke`. A key that is deleted from the file by hand also stops, but no revocation is
  recorded.
- A revoked key stops at once, and so do its releases that wait for the gateway. A release whose grant the gateway
  already has can still be deployed: look at its timeline. The revocation is recorded within about 5 seconds, or when the server
  starts again.
- Each decision, grant and result shows the assurance level. On the web address for people, the lines for a grant and a result take it from
  the table of releases. Somebody who can change the database could show another one there. `audit timeline` and `audit verify` notice that.
- "not verified" after a name means: this was the user of the computer that ran the command.
- For each key, gateway and person, 60 refusals are saved in one hour, and for each gateway also 60 old ledgers. The record says when more were not saved.
  A key can have 20 unfinished releases, but the number of requests in one hour has no limit. Revoke a key that floods the server.
- An error answer has a `correlation_id`. Search for it in the server's log to find the cause. A recorded refusal
  has the same number: "error number ...".
- A request that is refused stays refused when the refusal cannot be saved. The server's log says so.
- "Not deployed" at the end of a timeline: no gateway collected the release in 10 minutes, its key was revoked, not enough people approved it, the policy changed, or the CI system did not confirm it any more. The first
  one is written when somebody asks for the result, or when the gateway comes back.

## Upgrade from task 1.3

Stop the server, make a backup, run `ucg-server migrate`, and start the new server. Then update the
gateways. A newer gateway works with an older server, but its reports about refused grants are lost.
To go back, restore the backup: an older version does not understand the new events, and refuses the database.
