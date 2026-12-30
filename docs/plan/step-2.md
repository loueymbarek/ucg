# Step 2: identity and connectors

Approved by the owner on 28 December 2026. One task is one branch. Rules as in [step 1](step-1.md).

| Task | What is built | Requirements | Proof |
|---|---|---|---|
| 2.1 | Pipelines prove who they are with a signed token of their CI system (L2). A new system needs only settings | FR-134, SEC-023 | AT-024, AT-017 |
| 2.2 | The level everywhere. Modes observe, warn, canary and enforce. Policy history and going back | FR-137, 038 | AT-020 |
| 2.3 | One or two people approve. Nobody approves their own release | FR-145 | AT-022 |
| 2.4 | Connections: encrypted tokens, disconnecting, a list of what each one can do | FR-020, 025, 027, 028 | AT-010, AT-029 |
| 2.5 | GitLab connection: projects, runs, protected branches | FR-022, 026 | AT-003, AT-029 |
| 2.6 | Events from CI systems: fakes refused, doubles counted once | FR-007 | AT-002 |
| 2.7 | GitHub connection | FR-021 | AT-003, AT-029 |
| 2.8 | UCG checks the run, commit and branch itself (L3). GitLab only; GitHub after its real test | FR-137, part of FR-020 to 022 | AT-003, AT-020 |
| 2.9 | First web pages: sign in, releases, approvals, connections, audit record | section 9.8 | in a real browser |
| 2.10 | Close the step: remove each protection, run everything, documents, film | all 12 | `./scripts/check.sh all` |

No NATS in step 2 (ADR-0036). For 2.7 the owner chose a GitHub App and one small test repository. The owner decides before 2.9 about React and TypeScript.
Azure DevOps stays at L1 until it was tested.
