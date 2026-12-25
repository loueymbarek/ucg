# ADR-0024: signed policies

Status: accepted, 25 December 2026. Carries out FR-035 and the first part of AT-015.

**One Ed25519 key for each organisation, kept offline.** The server has only the public half (SEC-014). The key
that signs grants is on the server, so the server refuses it for policies.

**The same envelope as grants (DSSE), with its own type.** No new library. The signature covers the exact
text of `policy.json`, the organisation, the time of signing and an end date.

**No return to an older policy.** The audit record keeps the time of signing of each policy that was used.
The server refuses an older one, also after a restart. Going back is a new signature, so it is a decision
of a person.

**A bad policy stops one organisation, not the server.** An expired policy denies new releases with a reason,
and gateways can still report what they did.

**Not solved here:** who signed, and approval by a second person. Tasks 1.8 and 1.9 bring people and roles.
