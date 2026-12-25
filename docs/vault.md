# Production passwords in a vault

The gateway reads a production password from your HashiCorp Vault or OpenBao, for one deployment, after it
checked the grant and wrote it to its ledger. It signs in with its own certificate, so no vault token is
stored on its machine. The pipeline and the UCG server never see the password.

## Prepare the vault

An example for organisation `demo`, gateway `site-1` and the password `prod`. With OpenBao, write `bao` instead
of `vault`. `ca.crt` is the file next to `gateway.json`.

```sh
vault secrets enable -path=secret -version=2 kv
vault auth enable cert
vault policy write ucg-demo-site-1 - <<P
path "secret/data/ucg/demo/site-1/*" { capabilities = ["read"] }
P
vault write auth/cert/certs/ucg-demo-site-1 certificate=@ca.crt \
  allowed_uri_sans=ucg://gateway/demo/site-1 token_policies=ucg-demo-site-1 \
  token_ttl=60s token_max_ttl=60s
vault kv put secret/ucg/demo/site-1/prod value=-        # then type the password, and Ctrl-D
```

- **`allowed_uri_sans` is important.** Without it, every gateway of every organisation can sign in to this role.
- Give each gateway its own role, policy and folder. A policy for `ucg/demo/*` would open the passwords of all
  gateways of `demo`.
- The password is the text in the field `value`. A whole file, such as a kubeconfig, also works: `value=@file`.
- Switch on the vault's audit log. It then shows each read.

## Configure the gateway

In `gateway.json`, replace `"secret_dir"` by this, then restart the gateway:

```json
"vault": {
  "address": "https://vault.example.tn:8200",
  "ca": "vault-ca.crt",
  "role": "ucg-demo-site-1",
  "path": "ucg/demo/site-1"
}
```

A command with `"credential": "prod"` then reads `secret/ucg/demo/site-1/prod`. Three more fields are optional: `mount` (default
`secret`), `auth_mount` (default `cert`) and `namespace`. The vault must offer TLS 1.3, and must see the
gateway's certificate: a proxy that ends TLS in front of it does not work.

## When it does not work

Nothing is deployed and the pipeline sees "the production credential is not available". The grant is used, so ask for a
new release after the repair. The gateway's log names the step:

| The vault answered | Look at |
|---|---|
| 400 at "sign in" | the role or `allowed_uri_sans` |
| 500 at "sign in" | the gateway's certificate has expired |
| 403 | the policy does not allow this path |
| 404 | the name, `path` or `mount` is wrong, or the password was deleted |
| 503 | the vault is sealed |

The gateway also stops when it cannot give its vault token back, or when the vault needs more than 15 seconds.

## What it does not protect against

- If the connection breaks during the sign-in, the gateway cannot give the token back. It ends after 60 seconds.
- Someone who controls the gateway's machine can use its certificate to read this gateway's passwords.
- After a crash with a damaged ledger, the gateway does not start and removes nothing. Delete `state/staging` by
  hand: it can have a password.
- Someone with the offline CA key can make such a certificate.
- The deployment program gets the password in a file, `$UCG_CREDENTIAL_FILE`, that is deleted after the deployment.
  If the program prints the whole password, the gateway hides it in its log. It cannot recognise only a
  part of it, or the password in another form, such as base64 from `curl -v -u`.

## If a gateway's key was stolen

Its certificate works for up to one year, so a new certificate with the same name is not enough:

1. Delete the role in the vault: `vault delete auth/cert/certs/ucg-demo-site-1`. This stops the thief there.
2. Change the passwords that this gateway could read.
3. Make a certificate with **a new name**. There is no single command for this yet. In a new folder on the
   administrator's machine, with copies of `server.json`, `ca.crt`, `ca.key` and the server's passphrase file, run `ucg-server organisation init` with
   the same organisation and the new `-gateway` name. Use only the new `gateway.crt` and `gateway.key`, then delete the
   folder.
4. Put the new name in `"id"` in `gateway.json`, in a new role and folder of the vault, and in the signed policy. After
   its restart, the UCG server refuses the old certificate too.

`secret_dir`, with passwords in files, is for tests only. The gateway warns about it at the start.
