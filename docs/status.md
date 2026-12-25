# Status of building step 1

| Requirement | State |
|---|---|
| FR-083 artifact named by digest | Done for files; images are passed to the deployment command by digest |
| FR-101, 102, 103, 141 grant and ledger | Done and tested |
| FR-142 new epoch after a restore | Done; see the limit below |
| FR-105, SEC-020 password and grant stay out of the pipeline | Done and tested |
| FR-104 password from a vault after the grant check | Partly: from a file; Vault still to come |
| FR-143, SEC-021, SEC-022 registered commands | Done and tested |
| FR-133, 135 any pipeline, registered key | Done and tested with `ucg` and with `curl` |
| FR-006, SEC-004 separate identities with mutual TLS | Done |
| FR-034, 035, 036 policy | Partly: small built-in rules; OPA and signed policies still to come |
| FR-009, 109, 150 audit record | Partly: append-only table with a hash chain; no export yet |
| FR-130 PostgreSQL storage, one organisation | Partly: storage and migrations done; more organisations are task 1.2 |
| FR-001, 002, 008, 010 several organisations | Not started |
| FR-003, 004, 005 people, sign-in, roles | Not started |
| FR-100 decision independent of the pipeline's own status | Partly: the job status is never used, but security evidence is step 3 |

## Known limits

- **Registered keys only (L1).** Anyone who steals a key can request a release of any
  artifact in the gateway's registry folder until the key is revoked.
- **No artifact signatures yet.** A compromised server could approve another file with
  the registered name if an attacker can also write to the artifact folder.
- The gateway checks that a grant names a policy version, but not which version.
- The hash chain finds damage and simple edits. It does not stop an administrator who
  rewrites everything. The server checks all records when it starts. While it runs, it checks
  the end of the chain at each change and the original request before each grant.
- Pipeline keys are still in a file, not in the database.
- A restored ledger is noticed if it lacks an entry the server has seen. A copy that
  lacks only the deployment in progress is not noticed. Always start a new epoch.
- One server for each database, one database operation at a time, and no request rate limit.
- The server reads the whole audit record when it starts, so starting gets slower with the years.
- One gateway serves each environment, and it deploys one release at a time.
- Tested on Linux only. No outside security review.
