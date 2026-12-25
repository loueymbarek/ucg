# ADR-0026: people sign in at the provider of their organisation

Status: accepted, 25 December 2026. Carries out FR-003 and SEC-015.

**No passwords in UCG.** Each organisation has its own OpenID Connect provider. The organisation of a person
comes from the provider where the sign-in began, never from the token or a later request.

**Libraries in the server only:** `go-oidc`, `oauth2` and `go-jose`. A test keeps them out of `ucg` and
`ucg-gateway`. UCG checks what `go-oidc` leaves to its caller: nonce, other audiences, `azp`, the age of the
token and the exact issuer.

**Sign-ins that began are in an encrypted cookie**, so a visitor cannot fill the server's memory. The key is new at each
start: a restart stops sign-ins that are half done, not sessions.

**Sessions are in the database**, by the hash of their cookie, and each belongs to its audit event. UCG compares both
at every use. The server's user may delete rows of this table only: that ends a session and removes the name.

**A cookie that the server does not know costs no work of the database**, because anybody can send one.

**Requests of other websites** that could change something are refused before the cookie is read.

**Each organisation has its own redirect address.** With one for all, a hostile provider could get the code of a
person of another organisation, and an attacker could sign in with it. A test does this attack. The client secret and PKCE
do not stop it. UCG also checks the name of the provider in the answer, and insists on it if the provider promises it.

**Later:** roles (1.9), and to end a session when a person is blocked at the provider.
