# Pipelines that prove who they are (level L2)

A registered key says only: "somebody has this key". An identity token is signed by the CI system and says which project,
branch, pipeline file and run is asking. It lives for minutes, and there is no secret to store. A stolen key
is then useless where the policy needs L2 and the mode is `enforce` (or `canary` with this project).

## 1. Tell UCG whom to believe

Add two parts to `policy.json`, [sign it](policy.md), copy it to the server and restart the server.

```json
{"environments": {
   "production": {"gateway": "gateway-1", "projects": ["payments"], "min_level": 2, "mode": "enforce"}},
 "ci_systems": {
   "gitlab": {
     "type": "gitlab",
     "issuer": "https://gitlab.example.tn",
     "audience": "https://ucg.example.tn:8443/my-company",
     "claims": {"project": "project_id", "branch": "ref_path", "pipeline_file": "ci_config_ref_uri",
                "run": "pipeline_id", "commit": "sha", "starter": "user_id"},
     "require": {"ref_protected": "true"}}},
 "pipelines": {
   "payments-main": {
     "ci_system": "gitlab",
     "projects": ["payments"],
     "from": {"project": "42", "branch": "refs/heads/main",
              "pipeline_file": "gitlab.example.tn/shop/payments//.gitlab-ci.yml@refs/heads/main"}}}}
```

| Setting | Meaning |
|---|---|
| `issuer` | the address of the CI system, exactly as in its tokens |
| `audience` | for whom the token is. Any https address that **ends with the name of your organisation** in UCG. UCG never opens it |
| `claims` | the names of the claims that say project, branch, pipeline file and run. `commit` is optional, and so is `starter`: who started the run, for [approvals](approvals.md) |
| `require` | optional: claims that must have exactly this value |
| `ca` | optional: the certificate of a private CA, as PEM text. Then only this CA is believed for this system |
| `keys` | optional: the public keys (JWKS), when the server cannot reach the CI system. When the CI system changes its key, sign the policy again |
| `from` | exact values, no patterns. One pipeline can release several projects |

To put a certificate into the policy: `jq --rawfile ca ca.crt '.ci_systems.gitlab.ca = $ca' policy.json`

The server must reach the issuer over https, unless `keys` is there.

## 2. Settings for each system

| | GitLab | GitHub Actions | Jenkins |
|---|---|---|---|
| `issuer` | the address of GitLab | `https://token.actions.githubusercontent.com` | the address of Jenkins and `/oidc` |
| `project` | `project_id` | `repository_id` | `sub` |
| `branch` | `ref_path` | `ref` | `sub` |
| `pipeline_file` | `ci_config_ref_uri` | `workflow_ref` | `sub` |
| `run` | `pipeline_id` | `run_id` | `build_number` |
| `commit` | `sha` | `sha` | leave it out |
| `starter` | `user_id` | `actor_id` | leave it out |
| `require` | `"ref_protected": "true"` | `"event_name": "push"` | |
| Example | [identity.gitlab-ci.yml](../examples/gitlab-ci/identity.gitlab-ci.yml) | [deploy.yml](../examples/github-actions/deploy.yml) | [Jenkinsfile.identity](../examples/jenkins/Jenkinsfile.identity) |

- **Use numbers, not names, for the project.** After somebody deletes or renames a project, another one can get its name.
- **GitLab:** use `ref_path`, not `ref`. A tag can also be called `main`. Keep `"ref_protected": "true"`: in a merge request,
  `ref_path` is the name of the source branch, and a stranger can call the branch in a fork `main`.
- **All jobs of one pipeline file look the same to UCG.** In GitLab, set `id_tokens` only in the job that deploys. In GitHub, give
  `id-token: write` only to that job, never to the whole file.
- **GitHub:** keep `"event_name": "push"`. Other events, such as `pull_request_target`, can run for strangers on the main branch.
- **Jenkins:** install the plugin *OpenID Connect Provider*. The address of the job (`https://jenkins.example.tn/job/payments/`) stands for all
  three, so write it three times. Who may change the job may then release. The commit stays a claim of the job.
- **Another system:** look up its issuer and claims in its documentation. It needs no new version of UCG.

## 3. Change the job

Give the token to `ucg` in `UCG_TOKEN`, and remove `UCG_KEY`: `ucg` refuses both together. The token never belongs on the command
line or in a log. Then revoke the old key.

## 4. Level L3: UCG asks GitLab itself

With L3, UCG does not only believe the token. It asks GitLab whether the run exists, for this branch and commit, whether a job of it is running, and whether the branch is protected.
It asks again before the gateway gets a grant, unless the first answer is newer than 30 seconds. **Use L3 for production.** It works only with GitLab now; GitHub follows.

**Update the gateways before the server:** an older gateway refuses grants with L3.

1. Add `"type": "gitlab"` to the CI system in `policy.json`, and use `project_id` for the project.
2. Set `"min_level": 3` for the environment, and sign the policy.
3. An owner [adds a connection](connections.md) with a token that can only read.

The release has `cross_check`: `confirmed`, the reason in `detail` when it is not, and `warnings` for the person who approves, for example "somebody can push to the branch without a review".
In GitLab, protect the branch and set "Allowed to push" to "No one".

| `detail` | What to do |
|---|---|
| UCG has no connection to this CI system | step 3 |
| the connection: ... | see the status of the connection; often its token ended |
| the run: ... does not have this, or does not show it | the token of the connection may not see this project |
| no job of this run is running now | ask for the release from inside the job |
| the branch is not protected | protect it in GitLab |

When GitLab does not answer, a release that needs L3 is denied. One that needs only L2 goes on, with L2. A release that already has L3 gets no grant until GitLab answers again. To stop a release that waits, cancel its pipeline or its job, or reject it. Starting the pipeline again does not bring the release back. More in [ADR-0038](adr/0038-cross-check.md).

## When it is refused

| Code | Meaning |
|---|---|
| `UNAUTHENTICATED` (401) | the token expired, was changed, is for another audience, or the CI system is not in the policy. The message says which, when that is known |
| `PIPELINE_NOT_ALLOWED` (403) | the token is real, but this project, branch or pipeline file is not in the policy. The message shows what the token says: compare it with `from` |
| `IDENTITY_MISMATCH` (403) | the request names another commit or run than the token |
| `CI_SYSTEM_DISAGREES` (403) | level L3: UCG asked the CI system, and it says another branch or commit than the token. At every level: the run was cancelled |
| `WRONG_PROJECT` (403) | the pipeline may not release this project |
| `UNAVAILABLE` (503) | the server cannot read the keys of the CI system. The reason is in the server's log |

## Good to know

- UCG reads the keys again after one hour, and for an unknown key or a wrong signature after ten seconds.
- A token must say its time, and it cannot be valid for more than 24 hours.
- The token may end while the pipeline waits. The answer has a `read_token` that only reads that release. `ucg` uses it by itself.
- A pipeline that you remove from the policy gets no grant any more, also for requests that wait.
- **Limits:** a token that is stolen while it is valid works like the pipeline. With level L3 (section 4), its run must also be going on now.
  Do not share a Jenkins job or a GitLab project with people who may not release.
