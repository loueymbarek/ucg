# Handoff

Read this first. Keep it under 40 lines. Replace old text; do not add a history.

**Now:** step 1. All tasks are built (proof: `docs/step-1-proof.md`): PostgreSQL, organisations separated by row-level security,
one server for several organisations, a complete audit record with a timeline (`docs/audit.md`), and
decisions by OPA with signed policies (`docs/policy.md`), and passwords from a vault (`docs/vault.md`), and sign-in for people (`docs/sign-in.md`, ADR-0019 to 0027), and roles (`docs/roles.md`): a new address for people
starts with `s.may(...)`, and a new right goes into the table of `internal/roles` and its test. In `internal/server`, reach everything of an organisation through the
`organisation` that `pipeline`, `gateway` or `person` returns. Read the body of a request before anything that
waits for the database: otherwise an abandoned request is not noticed.
Signing keys are encrypted (`docs/keys.md`, ADR-0028). A new address or error code also goes into
`contracts/openapi.json`: the tests of `internal/lab` compare every answer with it.
The gateway checks each grant against the signed policy (`internal/policyfile`, ADR-0029).
`./scripts/pipelines-e2e.sh` runs the examples in a real GitLab and Jenkins (`docs/pipelines.md`). Like Keycloak, it is not
in `check.sh`: run it after a change of `cmd/ucg`, `examples/` or the API for pipelines.
A release that waits can end as "expired": late, or its key was revoked (ADR-0030).
`go run scripts/protections.go <text>` removes each protection and shows which test notices it: run it for the files you
changed (all of them: about 15 minutes), and do not edit Go files meanwhile.
**Step 2** (`docs/plan/step-2.md`): 2.1 is built. Pipelines prove who they are with identity tokens (`docs/identity.md`, ADR-0031): the
settings are in the signed policy, the checks in `internal/citoken`, the answers in `internal/server/identity.go`.
2.2 is built: four modes (`policyfile.Enforces` and `release.rego`), and the signed policies in the audit record (ADR-0032).
2.3 is built: approvals (`docs/approvals.md`, ADR-0033). The rules ask for them with an obligation; who may answer is decided in
`internal/store/approval.go`, in the same step as the audit event. `Release.Until` says when a waiting release ends.
2.4 is built: connections (`docs/connections.md`, ADR-0034). `internal/connector` has the common interface and the list of abilities: change a line
there only after a test with the real system. Print or save a `connector.Token` nowhere.
2.5 is built: UCG copies from GitLab (ADR-0035). `internal/connector/gitlab.go` asks, `internal/server/sync.go` says when, and
`internal/store/copy.go` saves. `gitlabtest` is a GitLab for tests. The copies are no evidence: 2.8 must ask GitLab itself.
2.6 is built: signed messages of GitLab (ADR-0036, no NATS). `internal/connector/message.go` checks them, `internal/server/messages.go` takes and
handles them, `internal/store/message.go` keeps them. They are hints only. A new CI system needs its own form in `connector.Open`.
2.7 is built: GitHub with an App (ADR-0037). `internal/connector/github.go` asks, `client.go` is common for all, `githubtest` is a GitHub for tests.
2.8 is built: level L3 for GitLab (ADR-0038). `internal/server/cross.go` asks before a decision (never with the lock) and again before a grant; `policyfile.Reaches` says who can have L3.
2.9 is built: web pages (`docs/web.md`, ADR-0039). Sources in `web/src`, finished files in `web/dist`: run `./scripts/web-check.sh` after a change of them or of the contract, and commit both.
**Next:** 2.10, when the owner asks for it.
**Open problems:** the job `github` is red until the owner sets the four values of the test App (names in `.github/workflows/check.yml`).
It must pass before GitHub gets L3 in `policyfile.Reaches`; then also change its line in `connector.Systems`, `docs/status.md` and `docs/connections.md`. Also: a hanging network between server and database was not tested on real machines.
**Learned:** run `./scripts/check.sh`, not the single commands. It starts the test database and prints
much less. Tests need `UCG_TEST_DATABASE`; each test makes its own database.
`./scripts/keycloak-e2e.sh` is not in `check.sh`: run it after a change of the sign-in.
**Computer:** prepared by `./scripts/setup.sh`. `/start` begins or continues the work.
