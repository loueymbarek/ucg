# Functional requirements

All 114 belong to the launch. "Step" is the building step. Find one with `grep FR-104 docs/spec/requirements.md`. Do not read the whole file.

## Platform, organisations and access

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-001 | 1 | AT-001 | The platform MUST support multiple tenants with tenant-scoped resources and operations. |
| FR-002 | 1 | AT-001 | Every tenant-owned database row MUST carry a tenant key and be protected by PostgreSQL RLS. |
| FR-003 | 1 | AT-022 | Human users MUST authenticate through OIDC/OAuth2 Authorization Code + PKCE and MFA-capable identity provider. |
| FR-004 | 1 | AT-022 | The platform MUST support roles: Tenant Owner, Security Admin, Security Analyst, Platform/DevOps Engineer, Developer, Auditor and Billing Viewer. |
| FR-005 | 1 | AT-022 | API authorization MUST combine role, tenant and resource scope; role name alone is insufficient for sensitive operations. |
| FR-006 | 4 | AT-019 | Machine-to-machine agent communication MUST use individual agent identity and mTLS or equivalent short-lived certificate authentication. |
| FR-007 | 2 | AT-002 | Provider webhook authenticity MUST be verified before accepting a payload; replay and duplicate delivery MUST be handled. |
| FR-008 | 1 | AT-001 | Tenant identity MUST be derived from verified integration/agent/user context, never trusted from a caller-provided tenant_id. |
| FR-009 | 1 | AT-034 | Administrative, policy, identity, authorization and response actions MUST be audited. |
| FR-010 | 1 | AT-001 | An installation MAY use dedicated database/storage/key boundaries. |
| FR-130 | 1 | AT-001, AT-021 | A new installation MUST be ready with one organisation. An administrator MAY add more, fully separated, for example one for each client. |
| FR-132 | 9 | AT-021 | UCG MUST install on one Linux host with Docker Compose and on Kubernetes with Helm. It MUST run without internet access once images, policies and vulnerability data are loaded. |

## Connections and CI/CD connectors

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-020 | 2 | AT-017 | The connector framework MUST expose provider-neutral interfaces for repository, workflow, run, job, runner and webhook/event resources. |
| FR-021 | 2 | AT-003, AT-029 | GitHub Actions adapter MUST support installation, webhook verification, repository/workflow discovery, run/job lifecycle normalization and look-up of branch protection. |
| FR-022 | 2 | AT-003, AT-029 | GitLab CI/CD adapter MUST support token/OAuth-based integration, webhook verification, project/workflow/pipeline/job lifecycle normalization and look-up of branch protection within available API permissions. |
| FR-023 | 8 | AT-003, AT-029 | Jenkins adapter MUST support job, build and node discovery and lifecycle normalization, without changing core domain entities or event contracts. |
| FR-024 | 8 | AT-003, AT-029 | Gitea Actions adapter MUST support repository, workflow and run discovery and lifecycle normalization, without changing core domain entities or event contracts. |
| FR-025 | 2 | AT-029 | Each adapter MUST publish a capability matrix describing supported operations, missing provider fields and evidence limitations. |
| FR-026 | 2 | AT-029 | Connector sync MUST be idempotent and tolerate rate limits, retries and pagination. |
| FR-027 | 2 | AT-010 | Connector tokens MUST be scoped to minimum required provider permissions and stored encrypted; tokens MUST never be exposed to UI logs or worker logs. |
| FR-028 | 2 | AT-029 | Provider disconnect MUST revoke local access and schedule deletion/retention handling according to tenant policy. |
| FR-133 | 1 | AT-017 | Any system able to run a command or send an HTTPS request MUST be able to request a release, through the `ucg` command or the documented API. |
| FR-134 | 2 | AT-017, AT-024 | A generic OIDC verifier MUST accept a new CI system by configuration only: issuer, keys, audience and claim mapping. |
| FR-135 | 1 | AT-017, AT-020 | Systems without OIDC MUST be able to use a registered key. Each key MUST belong to one pipeline, expire, be revocable and be labelled L1. |
| FR-136 | 8 | AT-003, AT-029 | Azure DevOps adapter MUST support project, pipeline and run discovery and lifecycle normalization, without changing core domain entities. |
| FR-137 | 2 | AT-020 | Every request, decision and report MUST show its assurance level (L1 to L4). Each environment MUST enforce a minimum level. |

## Workflow analysis and policy

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-030 | 3 | AT-026 | Analyze supported workflow configuration for dangerous permissions, untrusted triggers, unpinned actions, secret exposure patterns, external downloads and suspicious execution constructs. |
| FR-031 | 3 | AT-026 | Compare protected workflow files with trusted baselines and identify unexpected changes. |
| FR-032 | 3 | AT-026 | Findings MUST identify rule ID, affected resource, evidence location, confidence, severity and remediation guidance. |
| FR-033 | 3 | AT-026 | Static analysis MUST distinguish confirmed configuration facts from heuristic indicators. |
| FR-034 | 1 | AT-004 | Policy evaluation MUST be performed by OPA/Rego and return a structured decision, reason codes and obligations. |
| FR-035 | 1 | AT-015 | Policies MUST be versioned, tested, reviewable and signed before distribution to runner agents. |
| FR-036 | 1 | AT-015 | CI jobs and repository content MUST NOT be able to create, modify, approve or distribute platform security policies. |
| FR-037 | 6 | AT-030 | Policy simulation MUST evaluate proposed policy changes against stored historical executions where relevant evidence exists. |
| FR-038 | 2 | AT-020 | Enforcement rollout MUST support observe, warn, canary and enforce modes, with policy version and rollback history. |

## Execution contracts and runtime

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-040 | 4 | AT-006 | The platform MUST create a signed execution contract bound to tenant, integration, repository, workflow identity/revision, run and validity window. |
| FR-041 | 4 | AT-006 | The contract MUST define the expected execution profile, permitted identities/runner class, required controls, allowed credential scopes, artifact conditions and relevant network/action constraints. |
| FR-042 | 4 | AT-006 | The runner agent MUST verify contract signature, signer trust, scope, expiry, policy version and replay protections before relying on a contract. |
| FR-043 | 4 | AT-007 | The runtime sensor MUST capture supported process, file, network and privilege-related events on supported Linux hosts. |
| FR-044 | 4 | AT-007 | The sensor MUST label telemetry with its collection mode, host/runner identity, job/run association and coverage limitations. |
| FR-045 | 4 | AT-007 | The system MUST compare observed events with contract constraints and create an execution-drift finding where configured boundaries are violated. |
| FR-046 | 4 | AT-007 | The platform MUST support metadata-only, in-job sensor and privileged host/eBPF sensor modes, with explicit capability declarations. |
| FR-047 | 4 | AT-010 | Runtime telemetry MUST be redacted/minimized; raw secret values and sensitive environment values MUST NOT be collected by default. |
| FR-048 | 4 | AT-008 | Agent events MUST be buffered locally during outages and retried with bounded disk usage, retention and backpressure. |
| FR-049 | 4 | AT-035 | Agent updates MUST be signed, versioned, rollback-capable and authenticated. |
| FR-050 | 4 | AT-035 | The platform MUST support runner health/clean-state checks and quarantine recommendations or actions according to policy. |

## Proof that security controls ran

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-060 | 3 | AT-004 | Tenant administrators MUST define required security controls per repository, workflow class, branch or release environment. |
| FR-061 | 3 | AT-004 | The platform MUST record control execution evidence including tool identity/version, run association, source revision, completion status and result reference where available. |
| FR-062 | 3 | AT-004 | The assurance engine MUST detect missing, skipped, failed, stale, substituted or mismatched control evidence. |
| FR-063 | 3 | AT-004, AT-005 | The engine MUST distinguish VERIFIED, FAILED, MISSING, INCOMPLETE, UNTRUSTED and NOT_APPLICABLE. |
| FR-064 | 3 | AT-004 | A control MUST NOT be VERIFIED solely because a CI job name or provider status says success. |
| FR-065 | 3 | AT-023 | A release assurance report MUST summarize required controls, evidence references, coverage level, policy revision, approvals, artifact identity and limits. It MUST be available in French and English, printable, and exportable as JSON. |
| FR-066 | 3 | AT-005 | Assurance decisions MUST preserve the evidence provenance and timestamp and support later audit. |
| FR-067 | 3 | AT-028 | The system SHOULD ingest SARIF, CycloneDX, SPDX (import), scanner result metadata and signed attestations through adapters. |
| FR-068 | 3 | AT-005 | The platform MUST report when evidence authenticity cannot be independently established (for example, evidence produced only by a potentially compromised runner). |
| FR-138 | 3 | AT-005 | UCG MUST accept signed in-toto attestations from any producer and verify the signature itself. Evidence signed only by the build job MUST be marked self-attested. |
| FR-139 | 8 | AT-031 | UCG MUST be able to scan the artifact itself at the gate, so that one check does not depend on the pipeline. |
| FR-149 | 8 | AT-034 | A report MUST group evidence by the ANCS audit reference document. An ANCS-listed auditor MUST review the mapping before it is published. |
| FR-150 | 8 | AT-034 | The audit record MUST be exportable with a hash chain so that later changes can be detected. |

## AI agent and MCP security

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-070 | 5 | AT-011 | The platform MUST maintain a tenant-scoped inventory of supported AI agents, MCP servers, tool definitions and versions. |
| FR-071 | 5 | AT-011 | The MCP registry MUST store server identity/origin, transport, tool names, schema fingerprints, description fingerprints, permissions and approval status where observable. |
| FR-072 | 5 | AT-011 | The platform MUST detect unapproved MCP server registration, tool schema/description changes, tool shadowing and permission expansion where telemetry is available. |
| FR-073 | 5 | AT-011 | Supported agent integrations MUST emit invocation metadata linking agent session, tool identity, timestamp, caller identity and result status. |
| FR-074 | 5 | AT-013 | Prompt/context content MUST NOT be captured by default. Optional capture requires explicit tenant configuration, data minimization and retention controls. |
| FR-075 | 5 | AT-011 | Agent security findings MUST distinguish observed facts from inferred or probabilistic assessments. |
| FR-076 | 5 | AT-011 | High-impact AI-agent actions MUST support deterministic policy checks and optional human approval outside the model. |
| FR-077 | 5 | AT-011 | The platform MUST not claim visibility into an agent or tool that is not instrumented or integrated. |

## Software supply chain

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-080 | 3 | AT-028 | Generate or ingest SBOMs using CycloneDX as the primary interchange format; support SPDX ingestion where practical. |
| FR-081 | 3 | AT-028 | Correlate declared, resolved and observed dependencies where ecosystem tooling and sensor coverage permit. |
| FR-082 | 3 | AT-028 | Support initial ecosystems: Node.js, Python, Java, Go, Rust and native C/C++ through tool adapters, with coverage documented per ecosystem. |
| FR-083 | 1 | AT-009 | Store artifact digest, source revision, builder identity and provenance/attestation references. |
| FR-084 | 3 | AT-005 | Verify Cosign/Sigstore signatures against configured identities and trust roots, including an organisation-managed key or private trust root. UCG MUST NOT depend on the public Sigstore service. |
| FR-085 | 3 | AT-028 | Parse and evaluate SLSA v1.2-compatible provenance where available; do not infer a SLSA level without verifying all applicable requirements. |
| FR-086 | 3 | AT-009 | Link source, workflow, execution, runner, dependency evidence, artifact and deployment into a traceable release record. |
| FR-087 | 8 | AT-031 | Independent reproducible rebuild and binary comparison MAY be added for selected critical releases. |

## Attack graph and risk

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-090 | 6 | AT-012 | Build a tenant-scoped graph of repositories, workflows, executions, jobs, runners, identities, credentials/permissions, MCP tools, dependencies, artifacts, cloud resources and environments. |
| FR-091 | 6 | AT-012 | Each graph edge MUST retain provenance, source, timestamp, confidence and expiry/freshness metadata. |
| FR-092 | 6 | AT-012 | Attack-path analysis MUST distinguish potential, observed, validated and mitigated relationships. |
| FR-093 | 6 | AT-012 | Validation checks MUST be administrator-authorized, bounded, non-destructive and rate-limited. |
| FR-094 | 6 | AT-012 | Risk prioritization MUST be explainable through deterministic factors such as severity, exposure, privilege, exploitability evidence, asset criticality and mitigating controls. |
| FR-095 | 6 | AT-012 | AI may summarize attack paths but MUST NOT fabricate missing graph edges or present inferred paths as verified. |
| FR-096 | 6 | AT-012 | PostgreSQL relational tables/recursive queries are the initial graph implementation; a graph database requires measured scale justification and ADR. |

## Release authorization and response

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-100 | 1 | AT-004 | A production deployment request MUST be evaluated independently of the pipeline job's own success status. |
| FR-101 | 1 | AT-009 | A deployment grant MUST bind tenant, repository, run, artifact digest, environment, operation, gateway, gateway epoch, policy version, expiry, nonce and unique grant ID. |
| FR-102 | 1 | AT-009, AT-019 | The deployment gateway MUST verify grant signature, issuer, scope, gateway, epoch, expiry, policy version, artifact digest and single-use status. |
| FR-103 | 1 | AT-018 | Grant consumption MUST be atomic and replay-resistant. |
| FR-104 | 1 | AT-010 | The gateway MUST retrieve deployment credentials from organisation-controlled Vault/cloud secret manager only after successful grant verification. |
| FR-105 | 1 | AT-010 | CI jobs MUST NOT receive unrestricted production credentials from UCG. |
| FR-106 | 6 | AT-027 | Response actions MUST be policy-controlled, auditable and scoped to the affected tenant/resource. |
| FR-107 | 6 | AT-027 | Supported actions SHOULD include cancel job, revoke scoped authorization, request credential revocation, quarantine runner, block artifact, disable integration and create incident. |
| FR-108 | 6 | AT-027 | High-impact or disruptive responses MUST support human approval and safe rollback where technically possible. |
| FR-109 | 1 | AT-009 | The platform MUST preserve a complete timeline of the detection, policy decision, approval, action request and action result. |
| FR-141 | 1 | AT-018 | The gateway MUST reserve the grant in its own durable ledger before it obtains any credential. A grant MUST work at most once. |
| FR-142 | 1 | AT-018 | A gateway whose ledger was restored or replaced MUST start a new epoch and reject every grant from an earlier one. |
| FR-143 | 1 | AT-025 | The gateway MUST run only deployment commands registered by an administrator. Pipelines supply validated parameters, never code. |
| FR-144 | 8 | AT-036 | Native Kubernetes and GitOps executors MUST be provided, with a tested recipe for Linux virtual machines. |
| FR-145 | 2 | AT-022 | Environments MUST be able to require one or two human approvals. Requesters MUST NOT approve their own release. |
| FR-146 | 8 | AT-032 | UCG MUST compare what runs in production with recorded releases and report anything that did not pass the gate, for supported targets. |
| FR-147 | 8 | AT-033 | A built-in emergency release MUST require two people, a short time limit and a later review. |

## AI security copilot

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-110 | 7 | AT-013 | Provide evidence-grounded explanations of findings, release decisions and incidents. |
| FR-111 | 7 | AT-013 | Each AI-generated assertion MUST reference tenant-scoped evidence IDs or be labeled as a hypothesis/recommendation. |
| FR-112 | 7 | AT-013 | Retrieval MUST enforce tenant and user authorization before content reaches the model. |
| FR-113 | 7 | AT-013 | The AI layer MUST have no direct production credential access and no direct deployment authorization capability. |
| FR-114 | 7 | AT-013 | Policy edits, response actions and other consequential operations MUST require deterministic checks and configured human approval. |
| FR-115 | 7 | AT-013 | AI model choice, token limits, data residency, retention and external-provider sharing MUST be configurable per deployment/tenant. |
| FR-116 | 7 | AT-014 | The system MUST meter model requests, tokens, latency, outcome and estimated cost by tenant and feature. |

## Cost and usage

| ID | Step | Test | Requirement |
|---|---|---|---|
| FR-120 | 7 | AT-014 | UCG MUST meter its own tenant-attributable resource consumption: API/worker compute, event volume, storage, retention, egress and AI inference. |
| FR-121 | 7 | AT-014 | UCG MUST provide internal cost-to-serve reports by tenant, service and feature. |
| FR-122 | 7 | AT-014 | The platform SHOULD ingest Kubernetes allocation data through OpenCost. |
| FR-123 | 7 | AT-014 | The platform SHOULD normalize provider cost/usage records to a versioned FOCUS-compatible internal model, starting with FOCUS 1.5 mappings where applicable. |
| FR-124 | 7 | AT-014 | AI spend views SHOULD attribute model, token direction, requester/principal and credential where source billing data provides those fields. |
| FR-125 | 7 | AT-014 | User-facing pipeline/runner/AI cost analytics MUST label source, estimation method, currency, time window and accuracy. |
| FR-126 | 7 | AT-014 | Budgets, quota alerts, retention controls and AI token budgets MUST be configurable. |
| FR-127 | 7 | AT-014 | The platform MUST NOT present a usage estimate as an invoiced/billed amount unless the source data is a billing record. |
