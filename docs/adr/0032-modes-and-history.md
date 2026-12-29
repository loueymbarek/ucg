# ADR-0032: four modes, and the way back to an old policy

Status: accepted, 29 December 2026. For FR-038, FR-137 and AT-020. Builds on ADR-0024 and ADR-0029.

**A mode only relaxes the level.** An unknown environment or a project that is not listed is blocked in every mode. A mode that
the program does not know blocks too.

**Canary names projects, not a percentage.** With a percentage, the same project would be blocked at one time and not at another, and
nobody could plan for it. A named project must also be in `projects`, so a typing mistake is found when the policy is signed.

**The gateway applies the mode itself**, with its own code (`policyfile.Enforces`). A test compares it with the Rego rules.

**Observe mode is silent for the pipeline.** `ucg` shows the problem only in warn and canary mode. The answer of the API has it always:
it is no secret, and a program may want it.

**The audit record keeps the signed file.** Before, it had only hashes, so nobody could see what an old policy said. The file
has no secrets, and the hash chain protects it.

**Going back is a new signature.** The server and the gateways still refuse an older file. `policy sign -again` takes the saved file and first
checks that a policy key signed it for this organisation. The administrator says that it is an old policy, not the file: otherwise a file
without a signature would skip the check. So a server under an attacker's control cannot slip in
a "previous" policy that never existed. It could offer another real one: the command prints what it signs, so read it.

**Not solved:** nobody has to approve a policy. The rules in the program are not in the history, only their hash in the version: after an
upgrade, an old policy is decided by the new rules.
