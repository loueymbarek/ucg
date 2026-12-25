# Security, quality and operations rules

| ID | Rule |
|---|---|
| SEC-001 | Every tenant-owned request, database access, event, object-store access and AI retrieval MUST be tenant-scoped and authorization-checked server-side. |
| SEC-002 | Raw credentials, secrets, private keys and secret values MUST NOT be collected, logged, returned or sent to an AI model. |
| SEC-003 | Provider webhook authenticity and replay protections MUST be verified before event acceptance. |
| SEC-004 | Runner agent and deployment gateway MUST authenticate with separate machine identities; agent and gateway communication MUST use TLS/mTLS. |
| SEC-005 | Policy bundles, execution contracts, agent updates and deployment grants MUST be signed and verified before use. |
| SEC-006 | A deployment grant MUST be bound to all the fields in section 7.4. |
| SEC-007 | Deployment gateway MUST consume grants atomically and reject expired, replayed, altered or out-of-scope grants. |
| SEC-008 | General telemetry agent MUST NOT hold production deployment credentials or share the gateway's privileged identity. |
| SEC-009 | Security policy, grant, identity, response and administrative changes MUST be audited with actor, time, scope and correlation metadata. |
| SEC-010 | Agent/gateway binaries and container releases MUST be authenticated, versioned and rollback-capable. |
| SEC-011 | AI output MUST be treated as untrusted; AI MUST NOT be the final authorization or policy-activation authority. |
| SEC-012 | Evidence status MUST represent authenticity and coverage limits; missing or untrusted evidence MUST NOT become VERIFIED. |
| SEC-013 | Sensitive data MUST be encrypted in transit and at rest using supported platform controls. |
| SEC-014 | Signing/encryption keys MUST be separated by purpose, access-controlled and rotated/revocable; signing private keys MUST NOT be present in CI jobs or general API containers. |
| SEC-015 | Administrative authentication MUST support MFA through the configured OIDC provider, with short-lived sessions and auditable privilege changes. |
| SEC-016 | Tenant data deletion, retention, export and legal-hold operations MUST be authorized, auditable and documented before launch. |
| SEC-017 | Security telemetry MUST be minimized, redacted and size-bounded; collection mode and limitations MUST be attached to evidence. |
| SEC-018 | No provider event, runtime event, scanner result or model output is trusted solely because it arrived over an authenticated channel; source trust and evidence binding must be evaluated. |
| SEC-019 | Before enforce mode, the administrator MUST confirm that production credentials were removed from CI and rotated. The product MUST guide this check. |
| SEC-020 | The pipeline MUST NOT be able to read a grant. |
| SEC-021 | Deployment commands MUST run without shell interpretation of pipeline input. |
| SEC-022 | The gateway MUST apply its own local list of allowed projects, environments and artifact signers. |
| SEC-023 | OIDC checks MUST cover signature, issuer, audience, expiry and the mapped project, branch and pipeline file. A token for one project MUST NOT release another. |
| SEC-024 | A verified pipeline identity MUST NOT be enough for production. The recommended production policy is level L3, required evidence and at least one human approval. A weaker setting MUST show a warning. |
| NFR-001 | Availability - Reference installation target: 99.5% monthly API availability, excluding planned maintenance and outages of outside systems. |
| NFR-002 | Webhook latency - Acknowledge valid webhooks after durable acceptance; target p95 under 2 seconds at the reference load. Heavy analysis runs asynchronously. |
| NFR-003 | Policy latency - Local policy evaluation target p95 under 100 ms for the defined standard input size; benchmark and publish test conditions. |
| NFR-004 | API latency - Read endpoints target p95 under 500 ms under the reference load, excluding large reports/exports. |
| NFR-005 | Event delivery - Durable at-least-once processing with idempotent effects; no exactly-once guarantee is claimed. |
| NFR-006 | Agent overhead - Target less than 5% average CPU overhead and less than 3% median build-duration overhead in representative benchmark jobs; publish workload/kernel/runner test conditions. |
| NFR-007 | Agent resource use - Initial sensor target below 200 MB steady-state memory on supported Linux runner profiles; confirm by benchmark before launch. |
| NFR-008 | Scalability - Capacity target: support at least 100 concurrent monitored jobs across a defined reference deployment; scale tests define event rate and payload profile. |
| NFR-009 | Tenant isolation - No cross-tenant data access through API, DB, cache, object store, NATS, AI retrieval, export or background workers. Negative tests required. |
| NFR-010 | Security - Secure defaults, least privilege, authenticated service identity, signed policies/grants/releases, secret redaction and auditable administration. |
| NFR-011 | Resilience - Local agent buffers during server outage within configured disk quota; backpressure/drop conditions are visible and alertable. |
| NFR-012 | Offline behavior - Privileged new deployments fail closed when required authorization is unavailable; normal jobs follow tenant-configured local policy. |
| NFR-013 | Maintainability - Domain logic isolated from frameworks/providers; typed interfaces; documented ADRs; meaningful test coverage for security-sensitive code. |
| NFR-014 | Extensibility - New CI provider can be added through adapter + contract fixtures without changing core domain model. |
| NFR-015 | Interoperability - Support versioned JSON APIs/events and standard SBOM/provenance formats. |
| NFR-016 | Data minimization - No raw secret values; no full prompt/source capture by default; configurable evidence retention. |
| NFR-017 | Accessibility - Dashboard SHOULD meet WCAG 2.2 AA for core workflows before launch. |
| NFR-018 | Localization - Interface, reports and installation guide in French and English at launch. Text stays outside the code so that Arabic can be added. |
| NFR-019 | Portability - Runner agent and gateway support container and Linux service deployment on documented supported distributions/architectures. |
| NFR-020 | Upgradeability - Versioned database migrations, backward-compatible agent/server protocol and documented upgrade/rollback procedure. |
| NFR-021 | Installation - Under 15 minutes from download to the first gated test deployment on the reference installation. |
| NFR-022 | Footprint - Gate alone: 2 CPU cores and 4 GB of memory. All modules: 8 cores and 16 GB. GitLab and the vault are not counted. |
| NFR-023 | Load - 20 release requests at the same time without a wrong or duplicate decision. |
| NFR-024 | Modularity - Each module can be switched off without breaking the release gate. |
| OPS-001 | All production components MUST expose health/readiness and version endpoints or equivalent operational signals. |
| OPS-002 | PostgreSQL and evidence object storage MUST have documented backups and retention controls. |
| OPS-003 | Restore procedures MUST be exercised before launch and at a documented interval afterwards. |
| OPS-004 | Critical operational/security runbooks MUST exist before launch. |
| OPS-005 | Database migrations and agent/server protocol upgrades MUST be versioned, tested and rollback/recovery documented. |
| OPS-006 | Release process MUST include signed artifacts, provenance, dependency/SBOM checks and staged rollout. |
| OPS-007 | Event backlog, dead-letter growth, agent buffer pressure, expired policies and signing-key failures MUST trigger alerts. |
| OPS-008 | Service-level targets MUST be measured before they are published. |
| OPS-009 | The gateway ledger MUST NOT be restored without starting a new epoch. |
| FIN-001 | UCG MUST meter compute, storage, network, event volume, retention and AI usage by tenant, service and feature where attribution is available. |
| FIN-002 | Cost records MUST retain source, period, currency, unit, attribution dimension and data quality label. |
| FIN-003 | Estimated usage MUST be distinguishable from billed/invoiced cost. |
| FIN-004 | AI spend MUST support per-tenant token/request budgets and alert thresholds. |
| FIN-005 | Telemetry retention, sampling and verbosity MUST have configurable cost controls without silently weakening mandatory security evidence. |
| FIN-006 | Internal cost-to-serve MUST be reviewed before scaling a shared installation; no tenant can consume unbounded platform resources. |
