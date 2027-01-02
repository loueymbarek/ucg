# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 3, proof and supply chain. Tasks: `docs/plan/step-3.md`. Tasks 3.1 to 3.5 are built (proof of step 2: `docs/step-2-proof.md`).
**Next:** task 3.6, origin (SLSA). Ask the owner before a new package. The owner allowed commit, push and merge without asking when all checks pass.

Where things are, and what to keep:
- `internal/server`: reach everything of an organisation through the `organisation` that `pipeline`, `gateway` or `person` returns. Read the body before
  anything that waits for the database. A new address for people starts with `s.may(...)`; a new right goes into the table of `internal/roles`.
- A new address or error code also goes into `contracts/openapi.json`: the tests of `internal/lab` compare every answer with it.
- Decisions: OPA with signed policies (`internal/policy`, `internal/policyfile`). The gateway checks the signed policy again (ADR-0029).
- Identity tokens: `internal/citoken`, `internal/server/identity.go` (ADR-0031). Level L3: `internal/server/cross.go` asks GitLab before a decision (never with
  the lock) and again before a grant; `policyfile.Reaches` says who can have it (ADR-0038).
- Approvals: `internal/store/approval.go`, in the same step as the audit event (ADR-0033). `Release.Until` says when a waiting release ends.
- Connections: `internal/connector` (ADR-0034 to 0037). Change a line in its list of abilities only after a test with the real system. Print or save a
  `connector.Token` nowhere. Copies (`sync.go`) and messages (`messages.go`) are only hints, never evidence.
- Evidence: `internal/evidence` checks it, `internal/store/evidence.go` keeps it, keys in `policyfile/evidence.go` (ADR-0040). `evidence.Judge` gives the state of a required check, for the server (`internal/server/checks.go`) and the gateway (ADR-0041). Cosign signatures: `internal/evidence/cosign.go` (ADR-0042). SARIF and SBOM: `internal/report` (ADR-0043); declared and used dependencies: `internal/report/compare.go` (ADR-0044).
- Web pages: `web/src`, finished files in `web/dist` (ADR-0039). Run `./scripts/web-check.sh` after a change of them or of the contract, and commit both.
- Not in `check.sh`: `./scripts/pipelines-e2e.sh` (real GitLab and Jenkins; after a change of `cmd/ucg`, `examples/`, tokens or connectors) and
  `./scripts/keycloak-e2e.sh` (after a change of the sign-in).
- `go run scripts/protections.go <text>` removes each protection and shows which test notices it: run it for the files you changed (all: about 20 minutes).

**Open problems:** the job `github` is red until the owner sets the four values of the test App (names in `.github/workflows/check.yml`).
It must pass before GitHub gets L3 in `policyfile.Reaches`; then also change its line in `connector.Systems`, `docs/status.md` and `docs/connections.md`. Also: a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
`./scripts/keycloak-e2e.sh` is not in `check.sh`: run it after a change of the sign-in.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
