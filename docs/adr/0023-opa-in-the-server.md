# ADR-0023: OPA as a library in the server

Status: accepted, 25 December 2026. Carries out ADR-0006 and FR-034.

**Library, not a second program.** One file to install, and no connection that can fail or be attacked.
`github.com/open-policy-agent/opa` v1.23.3, only its `rego` and `ast` packages.

**The rules are built in, the settings stay in `policy.json`.** Its strict checks remain. Rego written by
clients would need signatures and tests first.

**The server trusts OPA's answer only when it is complete and consistent.** Everything else is a denial. An
obligation that the server does not know is also a denial.

**Rules get only the OPA functions that they need.** A new function must be added to a short list.

**Cost:** 20 more libraries in `ucg-server`, and Go 1.26. `ucg` and `ucg-gateway` do not have OPA; a test
checks this. Look for security updates of OPA regularly.
