# ADR-0022: One audit record for every sensitive action

Status: accepted, 25 December 2026. Carries out FR-009 and FR-109, and extends ADR-0019.

**Record first.** A key or policy is used only after the audit record has it. The server writes these
events, because only it holds the lock on the database. The `key` commands still only change the key file.

**The record wins over the key file.** An edited key, or a revoked key that comes back, is refused.

**`REFUSED` is a new state in the results of a gateway.** It is for a grant that was used before or has no
valid signature. It is only recorded and never changes the release, so a replayed grant cannot turn
"succeeded" into something else. Every other refusal is still `FAILED`, so that the pipeline does not wait.

**Refusals have a limit** of 60 in one hour for each key or gateway, so that they do not bury the real
events. Well-formed release requests have no limit: a stolen key can still make the record grow.

**The timeline is a command, not an API**, until people can sign in and have roles (tasks 1.8 and 1.9).

**Cost:** one migration without new tables, so that an older program refuses the database clearly.
