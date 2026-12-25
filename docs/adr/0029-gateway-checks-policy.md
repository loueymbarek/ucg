# ADR-0029: the gateway checks the signed policy itself

Status: accepted, 25 December 2026. Completes FR-102.

**The problem.** A grant names a policy version, and only the server knew what that meant. A server under an attacker's
control could sign grants that no policy allows.

**The server delivers, the gateway checks.** The signed policy travels with the grants. The server cannot change it,
because the key is offline. A copy by hand to each gateway would be one more step that people forget.

**The newest policy is in the ledger.** The ledger already notices damage, and the server notices an old copy of it.
A new epoch takes the newest policy along.

**A small package without OPA.** The gateway holds production credentials, so it has no other libraries. It
compares the settings itself (`policyfile.Permits`). A test compares that with the Rego rules for many cases.

**Exactly the same version, not only "allowed by the new one".** A person who changes the policy can then be sure that
nothing decided under the old one is deployed, once a gateway has seen the new one. The price: waiting releases must be asked for again.

**Not solved:** the gateway cannot check which level a pipeline proved. That needs the proof itself in the grant.
