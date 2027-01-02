# Status

What proves each requirement: [step 1](step-1-proof.md) and [step 2](step-2-proof.md).

| Requirement | State |
|---|---|
| FR-083 artifact named by digest | Partly: digest, commit, run and key are saved. References to a provenance come in step 3. Images are passed to the deployment command by digest |
| FR-101, 102, 103, 141 grant and ledger | Done and tested |
| FR-142 new epoch after a restore | Done; see the limit below |
| FR-105, SEC-020 password and grant stay out of the pipeline | Done and tested |
| FR-104, 105 credentials from a vault | Done and tested with HashiCorp Vault 2.2.3 and OpenBao 2.7.4 ([vault.md](vault.md)). Cloud secret managers: not started |
| FR-143, SEC-021, SEC-022 registered commands | Done and tested |
| FR-133, 135 any pipeline, registered key | Done and tested with GitLab CE 19.7.0, Jenkins 2.580.3 and a plain `curl` script ([pipelines.md](pipelines.md)). |
| FR-134, SEC-023 pipelines prove who they are | Done and tested with real identity tokens of GitLab CE 19.7.0 and Jenkins 2.580.3 ([identity.md](identity.md)). GitHub Actions: the test runs in this repository on each push, see the job `identity` |
| FR-006, SEC-004 separate identities with mutual TLS | Done |
| FR-137, 038 levels, modes and policy history | Done and tested: observe, warn, canary (named projects) and enforce, on the server and on the gateway; every used policy is in the audit record ([policy.md](policy.md)). A report to download comes later |
| FR-137 level L3 | Done and tested with GitLab CE 19.7.0: UCG asks GitLab itself about the run, before the decision, and again before the grant when the answer is older than 30 seconds (ADR-0038). GitHub: L2 until its test with the real one ran. Jenkins: L2 |
| FR-034 decisions by OPA/Rego | Done: decision, reasons, reason codes and one obligation, the approval ([policy.md](policy.md)) |
| FR-035 signed policies | Done and tested; one signature for each organisation, with an end date. Nobody has to approve a policy yet |
| FR-036 CI cannot change policies | Done: no API changes a policy, and the signing key is not on the server |
| FR-009 audit record | Done for everything that exists: keys, policy, requests, grants, results, refusals and sign-ins |
| FR-109 timeline of a release | Done with `ucg-server audit timeline`; with approvals; detections join when they exist |
| FR-138, 061, 066, 068 signed evidence | Done and tested: UCG checks and keeps signed results of checks, and marks what only the build job signed ([evidence.md](evidence.md)). The web pages do not show it yet |
| FR-060, 062, 063, 064 required checks | Done and tested: each environment can need signed results, with six states; server and gateway both check them ([evidence.md](evidence.md)). For a project and an environment, not for a branch or a workflow |
| FR-081 Declared and used dependencies | Partly: the lists of scanners are compared, and a library that nobody declared makes the check fail. What a program loads when it runs comes with the sensor in step 4 |
| FR-082 Languages | Done for Node.js, Python, Java (Maven), Go and Rust, tested with lists of real tools. C and C++: only the declared list, because no tool sees the libraries in the program ([ADR-0044](adr/0044-dependencies.md)) |
| FR-084 Cosign signatures | Done and tested with files of the real Cosign 2.6.6 and 3.1.7: an environment can need a signature of the company's own key, without the public Sigstore ([evidence.md](evidence.md)). Not: a private certificate authority |
| FR-067, 080 SARIF, CycloneDX, SPDX | Done and tested with files of gosec, gitleaks, npm, syft and cyclonedx-gomod: the command reads the report and signs the result; signed lists of parts are kept. Scans that did not finish were tested with files made by hand ([evidence.md](evidence.md)). Not SPDX 3. The web pages do not show it yet |
| FR-150 export of the audit record | Not started; `ucg-server audit verify` checks it |
| FR-001, 002 several organisations | Done and tested, in the database and through the API |
| FR-010 dedicated boundaries | Possible: one server and one database for each organisation |
| FR-130 one organisation at first, more later | Done in the database; `ucg-server organisation add` |
| FR-008 organisation from the verified identity | Done and tested for pipeline keys, gateway certificates and people |
| FR-003, SEC-015 people sign in through OIDC | Done and tested with Keycloak 26.8.4 ([sign-in.md](sign-in.md)). Rights come from roles |
| FR-004, 005 roles | Done and tested for what exists: members, audit record and reading releases ([roles.md](roles.md)). Approvals: see FR-145 |
| FR-145 approvals | Partly: one or two people, with roles and environments. Nobody approves their own release when the CI system says who started it (GitLab, GitHub). For a key or Jenkins, two people must approve, and one of them can be the requester ([approvals.md](approvals.md)). With a page ([web.md](web.md)). No message to people yet |
| Section 9.8 web app, NFR-017 accessibility | Partly: releases, approvals, connections, audit record and your account ([web.md](web.md)), tested in Chromium with each role, the keyboard and automatic checks for WCAG 2.2 AA. Not tried with a screen reader or another browser. The other pages come with their parts |
| FR-007, SEC-003 messages from CI systems | Done and tested with GitLab CE 19.7.0: only signed ones, each counts once in 7 days, and they are only hints ([connections.md](connections.md)). GitHub: built and tested with a small GitHub of our own, **not yet with the real one**. Inside UCG they wait in PostgreSQL, not in NATS (ADR-0036) |
| FR-020 connections, FR-027, FR-028 | Done for GitLab, FR-027 partly (a token that can read more than needed is accepted): tokens are encrypted, checked, replaced and deleted, and never shown ([connections.md](connections.md)). GitHub: the same with an App, not yet tested with the real one |
| FR-021 GitHub: repositories, workflows, runs, jobs, runners, branch rules | Built (ADR-0037). **Tested only with a small GitHub of our own**; the test with the real one is ready (`scripts/github-e2e.sh`) and needs an App |
| FR-022, 026 GitLab: projects, runs, jobs, runners, branch rules | Done and tested with GitLab CE 19.7.0. The copies are only for reading; level L3 asks GitLab itself |
| FR-025 what each CI system can do | Done: `GET /api/v1/capabilities`; GitLab says "yes", the others "planned". GitHub stays "planned" until its test with the real one ran |
| FR-100 decision independent of the pipeline's own status | Partly: the job status is never used, but security evidence is step 3 |
| SEC-014 signing keys | Encrypted with a passphrase, for the CA, policies and grants ([keys.md](keys.md)). No hardware module, and no command that replaces a key of a running server |
| SEC-024 warning for a weak policy | Done, when signing and in the log of the start. It always warns now: evidence cannot be required yet |
| Section 6.5 API contract | Done: `contracts/openapi.json`, compared with every answer in the tests. Not compared: which error codes belong to which address |
| Section 10.4 checks on every change | Partly: formatting, tests, known weaknesses and secrets run on GitHub. Containers, their scan and an SBOM come with the first release |

## Known limits

- **Anyone who steals a registered key (L1)** can request a release of any artifact in the gateway's registry folder until the key is
  revoked. A stolen identity token (L2) can do the same for its project, but only until it ends.
- The gateway cannot check that people approved a release, and UCG knows who started the run, not who wrote the code
  ([approvals.md](approvals.md)).
- Somebody who may push to the protected branch can release with L3. UCG only warns about that. For L2, it does not check the branch itself, or who may change a Jenkins job.
- UCG believes the policy about which evidence keys the build job cannot use. If a bad result is never sent, UCG does not know it, and a compromised server can hide one from the gateway. With a registered key (L1), the pipeline itself says the commit and the run ([ADR-0041](adr/0041-required-checks.md)).
- Evidence is never deleted, and there is no total limit yet. A stolen pipeline key together with an evidence key can add 20 MiB each hour until one of them is
  removed. The server reads all evidence when it starts, so watch the size of the database.
- **No artifact signatures yet.** A compromised server could approve another file with
  the registered name if an attacker can also write to the artifact folder.
- The gateway checks the signed policy itself (FR-102), but believes the server that an identity token was checked, and that GitLab confirmed the run (L3). A
  server that an attacker controls can hide a new policy from a gateway until the old one expires.
- The hash chain finds damage and simple edits. It does not stop an administrator who
  rewrites everything. The server checks all records when it starts. While it runs, it checks
  the end of the chain at each change and the original request before each grant.
- The server program chooses the organisation. Row-level security stops mistakes in the code, not an
  attacker who controls the whole server.
- The audit record names who made a pipeline key by the user of the computer. That is a claim, not a
  proof. The same is true for the first tenant owner. Other changes of members name the person who signed in.
- Pipeline keys and policies are still changed with commands on the server, not by a role.
- A valid key can make the audit record grow with well-formed requests that are denied, or that finish. The gateway
  can do the same by reporting new ledger positions.
- A grant that the gateway already has cannot be taken back when the key is revoked. It is valid for at most 11 minutes.
- Somebody with the database user of the server can set a finished release back to "waiting". The ledger refuses it, but
  after a new epoch within 10 minutes it is deployed again. The next start of the server notices the change.
- Calls without a valid key or certificate, and calls of a gateway that is not in the policy, are only
  in the server's log.
- All organisations share one database connection. A very busy one can slow down the others; there
  are no limits for each organisation yet.
- A person who is blocked at the identity provider can keep an open session for up to 8 hours.
- The certificate that `init` makes does not work in Chromium. People need a normal one ([sign-in.md](sign-in.md)).
- Anybody who can reach the server can begin sign-ins, and each answer makes UCG call the provider. There is no
  limit yet. A person who can sign in can make the audit record grow.
- Somebody who controls the running server can read the tokens of connections ([connections.md](connections.md)).
- Somebody with the secret for messages can make UCG ask GitLab so often that L3 fails for some time ([connections.md](connections.md)).
- A connection accepts each token that can only read. It does not ask for the smallest one, and a token that GitLab could not check yet is saved, but not used before the check.
- The copies from a CI system are not protected by the audit record, and one connection can fill 5000 projects and 1000 runs for each
  project of the policy.
- Somebody who knows the address for messages can send many false ones. They cost no question to the database, but some work, a line in the log each, and with 80 in a second
  they can keep true messages of that connection out. There is no limit for each sender. The copy every 15 minutes still works.
- Vault passwords are fixed ones. The vault does not make a new one for each deployment yet.
- A deployment program that prints a part of the password, or another form of it such as base64, leaves that in
  the gateway's log.
- The Rego rules are built into the server. A client can change `policy.json`, not the rules.
- The server does not decide a release again when the policy changes. The gateway refuses it, but only after it got the
  new policy, which comes with the grants.
- Someone who controls the whole server can replace the public policy key. The audit record shows the new
  key, but does not stop it.
- A policy that is refused at the start is only in the server's log, not in the audit record.
- A new or changed organisation or policy needs a restart of the server.
- Gateway certificates are valid for one year, and there is no command yet that only renews one.
- Pipeline keys are still in a file, not in the database.
- The passphrase protects a stolen copy or backup of a signing key, not a server that an attacker controls. The keys of
  the TLS certificates of the server and the gateways are not encrypted.
- Reading the passphrase from a systemd credential was tested only with a folder that looks like one.
- Commits have no sign-off line (section 10.5), and nobody waited one day before merging tasks 1.1 to 1.8.
- The speed targets of section 9 were not measured.
- A restored ledger is noticed if it lacks an entry the server has seen. A copy that
  lacks only the deployment in progress is not noticed. Always start a new epoch.
- One server for each database, one database operation at a time, and no request rate limit.
- The server reads the whole audit record when it starts, so starting gets slower with the years.
- One gateway serves each environment, and it deploys one release at a time.
- Tested on Linux only. No outside security review.
