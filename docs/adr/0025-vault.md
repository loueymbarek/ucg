# ADR-0025: production credentials from a vault

Status: accepted, 25 December 2026. Carries out FR-104.

**Sign in with the gateway's certificate.** Other ways need a second secret on the gateway's machine. The vault
limits a role to one gateway with the name in the certificate.

**A small client, no library.** Three calls: sign in, read, give the token back. HashiCorp Vault and OpenBao have
the same calls. `scripts/vault-e2e.sh` tests both with fixed versions; UCG does not ship them.

**Nothing is kept between deployments**, so a password that changes in the vault needs no restart.

**Everything unclear stops the deployment**, also a token that cannot be given back. Errors name the step and the
HTTP status, never the text of the vault, because it could repeat a secret.

**Password files stay, for tests,** with a warning. Both together are refused.

**Later:** passwords that the vault makes for one deployment, and the secret managers of the clouds.
