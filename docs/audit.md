# The audit record

Every organisation has its own list of events in the database. Each event includes the hash of the one
before it, so a changed, missing or moved event is found.

**Recorded:** new and revoked pipeline keys, the policy version when it changes, requests with the
decision, grants, results, refused requests of a valid key, grants that the gateway refused, reports of
a gateway that the server refused, gateway ledgers, [sign-ins](sign-in.md) of people, changes of [members](roles.md) and what people were refused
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
- A revoked key stops at once. Its revocation is recorded within about 5 seconds, or when the server
  starts again.
- "not verified" after a name means: this was the user of the computer that ran the command.
- For each key, gateway and person, 60 refusals are saved in one hour. The record says when more were not saved.
  Well-formed release requests have no limit. Revoke a key that floods the server.
- An error answer has a `correlation_id`. Search for it in the server's log to find the cause. A recorded refusal
  has the same number: "error number ...".
- A request that is refused stays refused when the refusal cannot be saved. The server's log says so.
- A release that no gateway collected in time has no last event. Its timeline ends with the decision.

## Upgrade from task 1.3

Stop the server, make a backup, run `ucg-server migrate`, and start the new server. Then update the
gateways. A newer gateway works with an older server, but its reports about refused grants are lost.
To go back, restore the backup: an older version does not understand the new events, and refuses the database.
