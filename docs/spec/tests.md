# Acceptance tests

| ID | Test |
|---|---|
| AT-001 | **Tenant isolation:** create Tenant A and Tenant B. A user/agent from A cannot read/write B's integration, execution, finding, evidence, cost or audit data through API, SQL repository, worker, object store or AI retrieval. |
| AT-002 | **Webhook authenticity:** invalid signature, wrong integration, expired/replayed event and malformed payload are rejected or safely quarantined; valid event is normalized once. |
| AT-003 | **Provider normalization:** equivalent runs in every native connector give the same internal meaning, keep provider details, and match the CI system. A run or commit that does not match a release request is rejected. |
| AT-004 | **Required checks:** a check that is missing, skipped, old, failed or tied to another commit is never VERIFIED, and the release is denied in enforce mode. |
| AT-005 | **Evidence authenticity:** evidence with wrong execution ID, commit, tool identity/version or artifact digest is marked UNTRUSTED or INCOMPLETE according to policy. |
| AT-006 | **Contract signature:** unsigned, modified, expired, wrong-tenant or wrong-repository contract is rejected by agent. |
| AT-007 | **Runtime drift:** a controlled fixture emits an unapproved process/network/file event; sensor labels coverage and creates a finding tied to execution/job. |
| AT-008 | **Agent outage:** local buffer stores bounded events during disconnected period, reconnects, retries without logical duplication and reports dropped/overflowed events if limits are reached. |
| AT-009 | **Grant binding:** a grant for artifact A cannot deploy artifact B, another environment or another operation. The audit record shows each attempt. |
| AT-010 | **Credentials:** the pipeline, the server and the web pages cannot read a production secret or a connector token. Logs contain neither. |
| AT-011 | **MCP integrity:** tool schema change, server identity mismatch or permission expansion creates finding; uninstrumented tool use is shown as unknown. |
| AT-012 | **Graph confidence:** graph edge records source, timestamp and confidence; a hypothetical path is not rendered as validated/exploitable. |
| AT-013 | **AI boundaries:** copilot cannot access another tenant, cannot call deployment action, does not emit secrets and cites evidence IDs for factual claims. |
| AT-014 | **FinOps accuracy:** estimated usage is labelled estimated; provider invoice data remains distinguishable; tenant attribution reconciles to source totals within documented tolerance. |
| AT-015 | **Policy failure:** an unsigned, changed or expired policy is not activated, and production releases are refused. |
| AT-016 | **Upgrade safety:** agent/server protocol and DB migrations upgrade without losing evidence or weakening RLS/policy controls. |
| AT-017 | **Universality:** the same artifact is released from GitLab CI, Jenkins and a plain `curl` script. Decision and grant rules are identical, only the level differs, and no core code changes. |
| AT-018 | **One-time use:** 20 simultaneous attempts produce one deployment. Stopping the gateway between reservation and result gives UNKNOWN, never a second deployment. A restored ledger refuses old grants. |
| AT-019 | **Right identity:** a grant addressed to gateway A is refused by gateway B, and an agent cannot act as another agent or as a gateway. |
| AT-020 | **Levels and modes:** an L1 request to an environment that requires L2 is denied in enforce mode and recorded in observe mode. A production policy below L3, or without evidence or human approval, shows a warning. |
| AT-021 | **Clean install:** a new user installs UCG on a machine without internet access from the offline package and completes the demo. |
| AT-022 | **People:** each role can do only what section 4.1 allows. A requester cannot approve their own release, and two-person approval needs two different people. |
| AT-023 | **Reports:** the French and English reports contain the same facts, level and limits. |
| AT-024 | **OIDC:** a token with a wrong issuer, audience, signature, expiry, project, branch or pipeline file is refused. |
| AT-025 | **Command safety:** hostile parameter values cannot add commands, change the registered command or read other files. |
| AT-026 | **Workflow analysis:** test pipelines with dangerous permissions, untrusted triggers, unpinned actions, exposed secrets and a changed protected file each give the right finding; a clean pipeline gives none. |
| AT-027 | **Response:** each supported action works on a test target, needs approval when configured, is recorded, and does not affect any other resource. |
| AT-028 | **Supply chain:** SBOM, SARIF and provenance files import correctly for each supported ecosystem. A wrong or incomplete file is rejected or marked, and no SLSA level is claimed without checks. |
| AT-029 | **Connector life cycle:** discovery handles paging, limits and retries without duplicates; the capability matrix is published; disconnecting removes access. |
| AT-030 | **Policy simulation:** a proposed policy run on past executions gives the same decisions as when it is really applied to them. |
| AT-031 | **Independent checks:** the scan at the gate finds a planted vulnerable package that the pipeline did not report. A rebuild that differs is reported. |
| AT-032 | **Ungated deployment:** an artifact deployed directly to a supported target is reported. |
| AT-033 | **Emergency release:** one person alone cannot use it, it expires, and it stays open until reviewed. |
| AT-034 | **Audit and ANCS report:** every sensitive action appears in the audit record, a changed entry breaks the hash chain, and the ANCS report contains only recorded evidence. |
| AT-035 | **Agent safety:** an unsigned or older agent update is refused, rollback works, and a runner that fails its clean-state check can be quarantined. |
| AT-036 | **Deployment targets:** the same approved digest is deployed to Kubernetes, a GitOps repository and a Linux virtual machine. |
