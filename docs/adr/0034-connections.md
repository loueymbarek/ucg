# ADR-0034: connections to CI systems

Status: accepted, 29 December 2026. For FR-020, 025, 027, 028, AT-010 and AT-029. Builds on ADR-0024, 0027 and 0028.

**The signed policy decides where a token goes.** A person gives a name from `ci_systems`, not an address. The address is saved with the
token. The token is not used while the policy says
another one.

**One key for each organisation, in a file of its own.** Not the signing key: one key for one purpose. Not in the database: a stolen
database alone opens nothing. AES-256-GCM from the standard library, with a random nonce. The organisation, connection, kind and
address are part of the seal, so a token that somebody copied to another row does not open.

**The server can read the tokens.** AT-010 says that it cannot. But it must send them to the CI system. The owner accepted this: no person can read one through
UCG, and the limit is written down. A separate program for the tokens would only move the problem.

**A missing key does not stop the server.** Releases do not need it.

**Nothing repeats a token.** Errors about the body of such a request are always the same sentence, because the errors of the JSON library
can quote it. In the code, a token is a type that prints as `[hidden token]`.

**The audit event has the hash of the encrypted token.** So a row that was changed is noticed, like in every other table. The hash says nothing
about the token, because the encryption is random.

**Rows are deleted and written again, never updated.** The server's database user has no right to update them.

**Disconnecting works without a policy and without the key.** It only takes something away. Deleting the rest needs the policy, which
says how long to keep it.

**A list for each operation says "planned" until it was tested with a real system.** FR-025 forbids to claim more.

**Open for 2.5** (solved in ADR-0035): the policy does not say which kind a CI system is, so the kind is what the owner of the connection says. The code that uses a token
must check the end of the policy, the address and the key itself.

**The interface has only reading, and no words of one CI system.** It can still change: nothing uses it before 2.5.
