# Several organisations on one server

The server learns the organisation only from something it checked: a pipeline key, an identity token, a gateway certificate, the session of a
person, or the secret address and signature of a message. A request cannot name one. Two organisations can use the same project, environment and gateway names.

Each has its own folder, `organisations/<name>/` next to `server.json`, with
`policy.signed.json`, `policy-signing.pub`, `grant-signing.key` and `connection-tokens.key`, and `sign-in.json` if its people [sign in](sign-in.md). It also has its own gateway, and its own records and audit chain in the database.

## Add one

```sh
ucg-server organisation add  -owner <owner's address> -name client-b
ucg-server organisation init -config server.json -name client-b -gateway site-1 \
  -ca-key <offline>/ca.key -out gateway-client-b -server https://ucg.example.tn:8443
```

Run `organisation init` on the administrator's machine with a copy of `server.json`, `ca.crt` and the server's
passphrase file (`passphrase_file`), not on the server: it needs the CA key and makes the policy key. Then copy the organisation's folder to the server.

1. Move the new gateway folder to the gateway's own machine or user. Put the CA key
   and the policy key in their safe place.
2. Register a command in `gateway.json`. List the projects in `<offline>/client-b/policy.json`, and
   [sign it](policy.md).
3. Add `client-b` to `"organisations"` in `server.json` and restart the server.
4. Make keys with `ucg-server key create -config server.json -organisation client-b -project ... -name ...`.

The new files belong to the user who ran the command, and only that user can read them. Give the
organisation's folder to the server's user if it is another one.

See its records with the commands in [audit.md](audit.md).

## Damaged records

If the records of one organisation were damaged or edited, the server writes `ORGANISATION REFUSED` to
its log with the name, answers that organisation with 503, and serves the others. See [database.md](database.md).

## From a version before task 1.3

Old pipeline keys and gateway certificates do not name an organisation, and the server refuses them.

1. Stop the pipelines. Wait until no release is pending or deploying, and at least 10 minutes. Otherwise a
   job that is repeated with its new key becomes a second release. Then stop the server and the gateway.
2. In `server.json`, replace `"organisation"`, `"signing_key"` and `"policy"` by
   `"organisations": ["<name>"]` and `"organisation_dir": "organisations"`. Keep the same name.
3. Run `organisation init` for that name, and sign your old policy for it ([policy.md](policy.md)).
4. On the gateway, replace `gateway.crt`, `gateway.key`, `grant-signing.pub` and `policy-signing.pub` by the new ones,
   and add `"policy_key": "policy-signing.pub"` to `gateway.json`.
   **Keep its `state` folder**: it remembers which grants were used.
5. Start the server and the gateway. Make new pipeline keys, then start the pipelines.

New keys are in `state/organisation-keys.json`. The old `state/pipeline-keys.json` is not used any more.
**If you go back to the old version, its old keys work again**, so do the same waiting first, and revoke
the ones you do not want.
