# Universal CI/CD Security Guardian (UCG)

A gate between any CI/CD pipeline and production. The pipeline asks for a release.
A separate gateway deploys that exact artifact, once. The pipeline never gets the
production password.

> **Early development. Do not protect a real production with it yet.** This is the
> first working part. It has not been reviewed by an outside security expert.

## See it work

You need Go 1.26 or newer and PostgreSQL on Linux. `./scripts/db.sh start` starts a private test
database without administrator rights.

```sh
./scripts/db.sh start && export UCG_TEST_DATABASE=$(./scripts/db.sh url)
go run ./cmd/attack-lab    # one good release, five attacks blocked
./scripts/e2e.sh           # the three real programs together (needs jq and curl)
./scripts/web-check.sh     # the web pages in a real browser (needs Node.js 22 and Chrome)
go test -race ./...        # all tests
```

## How it works

```
any pipeline ──request──▶ ucg-server ──signed one-time grant──▶ ucg-gateway ──▶ production
             ◀──result───  (no production password)              (own ledger, own list)
```

1. The pipeline names one artifact by its sha256 digest. Tags are refused.
2. The server checks who asks and the policy: a registered key (level L1), an identity token of the CI system (L2), or a token that
   GitLab itself confirmed (L3). The policy can also ask for one or two people.
3. The gateway collects a signed grant that is valid for 10 minutes, for itself only.
4. The gateway checks the grant, writes it to its ledger, copies the artifact and
   checks its digest. Only then does it read the production password.
5. It runs a deployment command registered by an administrator, without a shell.

## Install it for a test

```sh
go build -o bin/ ./cmd/ucg ./cmd/ucg-server ./cmd/ucg-gateway
./bin/ucg-server init -dir data -organisation my-company -gateway site-1
```

- The server needs a PostgreSQL database with two users. Create them and run `ucg-server migrate`
  first: see [docs/database.md](docs/database.md).
- `init` asks for a passphrase for the keys in `data/offline`: the CA key and the policy key. Keep it safe:
  nobody can recover it. Move `data/offline` away from both machines.
- `data/server-passphrase` opens the server's signing key. Keep it out of the backups of `data/server`:
  see [docs/keys.md](docs/keys.md).
- `data/offline/my-company/policy.json` lists environments and projects. New installations need
  level 2: the pipeline proves who it is ([docs/identity.md](docs/identity.md)). For a test with a
  registered key, set `min_level` to 1. Then sign it: `init` prints the command ([docs/policy.md](docs/policy.md)). The server does not start without a signed policy.
- `data/gateway/gateway.json` needs at least one registered command.
  See [examples/deploy](examples/deploy). The production password comes from your HashiCorp Vault or
  OpenBao: see [docs/vault.md](docs/vault.md). Files in `secrets` are for tests only.

```sh
./bin/ucg-server run -config data/server/server.json
./bin/ucg-gateway -config data/gateway/gateway.json run
./bin/ucg-server key create -config data/server/server.json -project payments -name gitlab
```

Then copy an example for [GitLab CI](examples/gitlab-ci/.gitlab-ci.yml),
[Jenkins](examples/jenkins/Jenkinsfile) or [any script](examples/plain-script/release.sh).
The steps for each are in [docs/pipelines.md](docs/pipelines.md).

One server can serve several organisations: see [docs/organisations.md](docs/organisations.md).
People sign in with the identity provider of their organisation: see [docs/sign-in.md](docs/sign-in.md)
and [docs/roles.md](docs/roles.md). They can approve releases: see [docs/approvals.md](docs/approvals.md).
Scanners can send signed results: see [docs/evidence.md](docs/evidence.md).
UCG can copy projects and runs from GitLab, and GitLab can tell UCG about new runs: see [docs/connections.md](docs/connections.md).

**The gate only works if the pipeline has no other way in.** Remove production
passwords from your CI variables and change them.

## Exit codes of `ucg`

| Code | Meaning |
|---|---|
| 0 | Deployed (or accepted, with `-wait=false`) |
| 2 | The request itself is wrong |
| 10 | Denied |
| 11 | People did not approve it in time ([docs/approvals.md](docs/approvals.md)). It can still be deployed when they approve later |
| 12 | Not deployed: blocked or failed at the gateway |
| 13 | Result unknown, for example because an answer was lost or the key was revoked meanwhile: check before you ask again |
| 20 | UCG is not available; nothing new was authorized |

## After restoring a gateway backup

Always run `ucg-gateway -config <file> new-epoch` before starting it. An old ledger
has forgotten which grants were used. The gateway notices most old copies and refuses
to work, but it cannot notice a copy that is only one deployment old.

## What is missing

See [docs/status.md](docs/status.md). What proves each part: [step 1](docs/step-1-proof.md) and [step 2](docs/step-2-proof.md). Licence: Apache 2.0.
