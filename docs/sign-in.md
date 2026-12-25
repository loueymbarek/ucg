# Sign-in for people

People sign in at the identity provider of their own organisation, with OpenID Connect. UCG has no
passwords of people. Tested with Keycloak 26.8.4 (`scripts/keycloak-e2e.sh`) and with Chromium.

A person who signed in can do nothing until an owner gives them a [role](roles.md). Releases do not
need sign-in.

## Set up

**1. A certificate that browsers accept.** The certificate that `ucg-server init` makes is good for gateways and
pipelines, but Chromium does not open a page with it. Put a normal one, from your
company or a public CA, in `"cert"` and `"key"` in `server.json`. Then give its CA to each gateway (`"ca"` in
`gateway.json`) and to the pipelines (`UCG_CA`). **Never change `"client_ca"`:** it decides who is a gateway.

**2. The address of the server**, in `server.json`:

```json
"public_address": "https://ucg.example.tn:8443"
```

**3. A client at the identity provider**, one for each organisation: confidential, with the authorization code flow,
PKCE with S256, and only the redirect address of this organisation, without a wildcard:
`https://ucg.example.tn:8443/auth/callback/<organisation>`. **Never register the address of another organisation:** the
separate addresses stop a hostile provider from stealing sign-ins of another one.

**4. Two files** in the organisation's folder on the server, `organisations/<name>/`:

`sign-in.json`
```json
{
  "issuer": "https://login.client-a.example/realms/staff",
  "client_id": "ucg",
  "acr_values": ["2"]
}
```

`sign-in.secret` has the client secret, and only the server's user may read it (`chmod 600`).

| Setting | Meaning |
|---|---|
| `issuer` | Exactly as the provider writes it, also the last `/` |
| `acr_values` | Accepted sign-in strengths. The token must have one of them |
| `amr_values` | Accepted ways to sign in, for example `["otp", "hwk"]`. The token must have one of them |
| `ca` | File with the CA of a private provider, if this computer does not trust it |

**5.** After an upgrade run `ucg-server migrate` ([database.md](database.md)). Restart the server. People open
`https://ucg.example.tn:8443/auth/login/<organisation>`.

## The provider decides who comes in

- **Everybody who can sign in at this issuer for this client can sign in to UCG.** Limit it at the provider. Do
  not use an issuer that is open to everybody, such as private Google accounts.
- **Second factor:** the provider asks for it, and UCG checks `acr_values` or `amr_values`. Without both, UCG
  accepts a password alone and writes a warning to its log. The meaning of the values differs between
  providers: try a sign-in without the second factor, and see that it is refused.
- Two organisations cannot use the same client ID at the same issuer. UCG then lets nobody of either sign in.

## Sessions

- A session ends after 30 minutes without use, after 8 hours, at sign-out, or when the same browser signs in again. Signing out of UCG does not sign
  out at the provider.
- **A person who is blocked at the provider can keep an open session for up to 8 hours.** To end all sessions of
  one organisation now, stop the server and run as the database administrator (the owner sees no rows):
  `delete from ucg.sessions where tenant_id = '<organisation>';`
- A signing key that the provider withdraws is accepted for up to one more hour.
- The browser has a random cookie. The database has only its hash. Tokens of the provider are not kept.

## The audit record

Sign-ins, sign-outs and refused sign-ins, with the fixed ID of the person at the provider and never the name.
A session that ends by time has no event. When it is not known who tried, all those refusals share one limit
of 60 in an hour. A sign-in that did not begin in the same browser, took more than 10 minutes, repeats an
answer, or answers at the address of another organisation is only in the server's log.

## When it does not work

Look in the server's log.

| Log | Cause |
|---|---|
| `SIGN-IN REFUSED` at the start | A mistake in `sign-in.json`, `sign-in.secret` or `public_address` |
| `another issuer name` | `issuer` is not exactly what the provider says |
| `certificate is not trusted` | Set `ca` |
| `did not accept the client ID or the client secret` | Wrong `client_id` or `sign-in.secret` |
| `not strong enough` | The provider did not ask for the second factor, or uses other values |
