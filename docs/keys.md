# Signing keys

| Key | Where | It signs |
|---|---|---|
| `ca.key` | offline | certificates of the server and the gateways |
| `policy-signing.key` | offline, one for each organisation | policies |
| `grant-signing.key` | server, one for each organisation | grants |
| `connection-tokens.key` | server, one for each organisation | nothing: it encrypts the tokens of [connections](connections.md) |

All four are encrypted with a passphrase. UCG refuses a key that is not. **A passphrase cannot be recovered:**
keep it in your password manager.

**Offline keys.** The commands ask for the passphrase. It has 16 characters or more; five random words are good. Scripts use
`-passphrase-file`.

**The server's key.** The server must restart without a person, so it reads the passphrase from the file in
`"passphrase_file"` in `server.json`. `init` makes a random one. Only the server's user may read it.

- **Keep it out of the backups of the server's folder.** A copy with both is as good as a key without encryption.
- Keep it in your password manager too. You need it for a new organisation, a new gateway certificate and a new
  machine: `organisation init` runs with a copy of `server.json`, where `"passphrase_file"` must name a file on that machine.
- With systemd, no file with the passphrase is needed on the disk in readable form:

```sh
systemd-creds encrypt --name=ucg-passphrase passphrase /etc/credstore.encrypted/ucg-passphrase
```

```ini
[Service]
LoadCredentialEncrypted=ucg-passphrase
```

  Then set `"passphrase_file": "/run/credentials/ucg-server.service/ucg-passphrase"`, for a service with the name
  `ucg-server`, and delete the first file
  after you saved the passphrase in your password manager. The encrypted one works only on this machine.

## From a version before task 1.9b

Plan a short stop: releases wait until the end of these steps.

1. Stop the server and install the new version. Make a passphrase file outside the server's folder:

```sh
(umask 077; head -c 32 /dev/urandom | base64 > /etc/ucg-passphrase)
```

2. Give it to the server's user, and add `"passphrase_file": "/etc/ucg-passphrase"` to `server.json`.
3. Encrypt each `grant-signing.key`. Do this as the server's user, not as root: that user owns the folder, and root
   would trust it:

```sh
ucg-server encrypt -key organisations/<name>/grant-signing.key -passphrase-file /etc/ucg-passphrase
```

4. On the administrator's machine, run `ucg-server encrypt -key <file>` for `ca.key` and each `policy-signing.key`.
5. Start the server.
6. Delete old copies and backups. The old file can also remain on the disk until it is overwritten. If somebody could
   have read it, make new keys instead.

## What this does not protect

Somebody who controls the running server can read both files, or the key in memory. The keys of the TLS certificates
(`server.key`, `gateway.key`) are not encrypted: only their user may read them.
