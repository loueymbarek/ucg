# Connect a pipeline

Any pipeline that can run a program or send a web request works. All follow the same rules.
Working examples: [GitLab CI](../examples/gitlab-ci/.gitlab-ci.yml), [Jenkins](../examples/jenkins/Jenkinsfile) and
[a plain script](../examples/plain-script/release.sh).

**Better than a key:** with GitLab, GitHub Actions and Jenkins, the pipeline can prove who it is. Then there is no key to
steal, and the release has level L2: [identity.md](identity.md). This page is about keys (L1).

## Before you start

1. **Make one key for each pipeline.** Do not share a key: you could not revoke it for one pipeline only.

```sh
ucg-server key create -config server.json -organisation <name> -project payments -name gitlab-payments
```

2. **Let the build put the file where the gateway reads it:** the folder `artifacts` of the gateway, or an image registry.
   The gateway deploys only the file with the digest from the request.
3. **Remove the production password from the CI system.** The gateway reads it from the vault. While the CI
   system still has it, a pipeline can go around UCG.
4. For GitLab and Jenkins, install the program `ucg` where the job runs, readable for everybody (`chmod 755`).

## GitLab CI

In **Settings > CI/CD > Variables**, add:

| Key | Value | Settings |
|---|---|---|
| `UCG_KEY` | the key | **Protected** and **Masked** |
| `UCG_CA` | the content of `ca.crt` | type **File** |

Copy the job from the example, and change the address, the project and the file name.

- **Protected** means that only protected branches and tags get the key. Protect the branch that you deploy from, and
  check who may push to it.
- **Masked** hides the key in the job log. A person who may change the job can still send it somewhere else, so protect
  the branch too.

## Jenkins

Needs the plugins *Pipeline* and *Credentials Binding*. In **Manage Jenkins > Credentials**, add:

| ID | Kind | Value |
|---|---|---|
| `ucg-key` | Secret text | the key |
| `ucg-ca` | Secret file | `ca.crt` |

Copy the stage from the example, and change the address, the project and the file name. Add the credentials to the folder of
the job, not for all of Jenkins: every job that can use the credential can ask for a release.

## A plain script

`release.sh` needs only `curl` and `jq`. Give it the key in `UCG_KEY`, never as an argument: other users of the machine can
see arguments.

## What the pipeline sees

| Exit code of `ucg` | Meaning |
|---|---|
| 0 | deployed |
| 2 | wrong use, such as a missing `UCG_KEY` or `UCG_TOKEN` |
| 10 | denied by the policy, or rejected by a person, with the reason |
| 11 | people did not approve it in time. It still waits, and may be deployed later: [approvals.md](approvals.md) |
| 12 | allowed, but not deployed, for example because the file was changed |
| 13 | the result is not known. Check production before you ask again. Also when the key was revoked while `ucg` waited |
| 20 | UCG is not available, and nothing was deployed |

One key can have 20 unfinished releases. The next request ends with code 20 ("try again later").

Every code except 0 makes the job fail. `release.sh` uses 1 for all of them, and shows the reason. The job never sees a grant or the production password.

## What was tested

`./scripts/pipelines-e2e.sh` runs the three examples with real programs: GitLab CE 19.7.0 with a shell runner, and Jenkins
2.580.3. Only the address changes, plus one deliberate mistake for each check. It needs Docker and about 6 minutes, plus the first download.
GitLab and Jenkins then also prove who they are, without a key. The same check runs in GitHub Actions for GitHub.
A registered key always gives level L1.
