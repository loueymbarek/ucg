# ADR-0040: Signed evidence

Date: 31 December 2026. Status: accepted by the owner (plan of step 3, task 3.1).

UCG accepts signed evidence about a file from any tool, checks it itself, and keeps it (FR-138, 061, 066, 068).

**An open format.** An in-toto statement in a DSSE envelope, as cosign and SLSA use it. UCG reads one kind of content now: `urn:ucg:check-result:v1`,
the result of a check. Another kind is kept and marked `TYPE_NOT_READ`, until a later task reads it.

**The signed policy lists the keys**, with the projects and the checks that each may sign. So a new key needs the policy key, which is not on the server.
Ed25519 and ECDSA P-256 only. The evidence can name a key, but UCG does not use that hint: it tries the keys of the policy.
Nothing in the statement is read before a good signature was found.

**Who sends it proves nothing.** The build job may bring the evidence. Only the signature says who made it.

**Self-attested.** The policy says for each key if the build job can use it (`build_job`) or not (`independent`). UCG cannot find that out. Evidence that only a
`build_job` key signed is marked, and stays marked when the policy changes later.

**Checked again when it is shown.** A key that is gone from the policy makes its old evidence `KEY_NOT_VALID`. The record of it stays.

**Nothing is hidden.** Evidence with another commit or run is kept with its problem. What an independent key signed when it arrived is first in the
list of 100, so many self-attested pieces cannot push it out. A stolen independent key could. So no decision may use this list: task 3.2 searches for each check itself, and
takes the newest by the signed time, because anybody can send an old result again.

**In PostgreSQL.** The audit event has the facts and a hash of the envelope; the envelope is in its own table, at most 1.5 MiB each. The server can add rows,
but not change or delete them, and compares all of them with the audit events when it starts. The same text with the same signers is kept once. When an independent key
signed, the signature of the build job is left out. One pipeline or key can add 100 pieces and 20 MiB in an hour.

**It decides nothing yet.** Task 3.2 makes checks required, on the server and again on the gateway.

Not chosen: the public Sigstore (it would publish names of projects, and needs the internet), keys in the database (whoever controls the server could add one), and Chainloop (one more system to run).
