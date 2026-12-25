# Step 1: finish the core

One task is one branch. Do them in order. A task is finished when its tests pass, the reviews are
done and the owner has committed it. "Who" says which agents help the main session.

| Task | What is built | Requirements | Proof | Who |
|---|---|---|---|---|
| 1.1 | PostgreSQL storage behind an interface, with versioned migrations. The file journal stays for the gateway | FR-130 | Server tests pass on a real database, also after a restart | attack-tester, security-reviewer |
| 1.2 | Organisations: tenant key on every row, forced row-level security, database user without bypass rights | FR-001, 002, 010 | AT-001 | attack-tester, security-reviewer |
| 1.3 | The organisation always comes from the verified key or certificate, never from the request | FR-008 | AT-001 | attack-tester, security-reviewer |
| 1.4 | Audit record in the database, with the hash chain, and a timeline for each release | FR-009, 109 | AT-009, first part of AT-034 | attack-tester, security-reviewer |
| 1.5 | OPA engine behind the existing policy interface. The built-in rules become a Rego policy | FR-034 | AT-004, AT-020 | attack-tester, security-reviewer |
| 1.6 | Signed policy files. An unsigned or changed policy is refused | FR-035 | AT-015 | attack-tester, security-reviewer |
| 1.7 | Production credentials from HashiCorp Vault or OpenBao | FR-104 | AT-010 | attack-tester, security-reviewer |
| 1.8 | Sign-in for people through OIDC, with PKCE | FR-003 | AT-022 | attack-tester, security-reviewer |
| 1.9 | The seven roles, checked on the server for each organisation and project | FR-004, 005 | AT-022 | attack-tester, security-reviewer |
| 1.9b | Gaps found when the book was compared with the code: encrypted signing keys, a warning for weak policies, error numbers in the log, the API contract, checks on GitHub | SEC-009, 014, 024 | AT-020 | attack-tester, security-reviewer |
| 1.9c | The gateway checks the signed policy itself. Proposed; the owner did not decide yet | FR-102 | AT-009 | attack-tester, security-reviewer |
| 1.10 | Real GitLab and Jenkins run the demo | FR-133, 135 | AT-017 | owner, module-builder |
| 1.11 | Close the step: remove each protection and see a test fail, end-to-end checks, documents, film the demo | all of step 1 | `./scripts/check.sh all` | attack-tester, scribe |

FR-100 is finished in step 3, when security evidence exists.
Tasks 1.1, 1.5 and 1.8 need new Go modules. The owner approves each one.
