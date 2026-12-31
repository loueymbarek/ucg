# Step 3: proof and supply chain

Approved by the owner on 31 December 2026. One task is one branch. Rules as in [step 1](step-1.md).

| Task | What is built | Requirements | Proof |
|---|---|---|---|
| 3.1 | Signed evidence: a scanner sends a signed result, and UCG checks the signature, the file and the commit. Evidence of only the build job is "self-attested" | FR-138, 061, 066, 068 | AT-005 |
| 3.2 | Required checks for each environment in the policy, with the states VERIFIED, FAILED, MISSING, INCOMPLETE, UNTRUSTED, NOT_APPLICABLE. Missing, old, failed or fake: no release. The newest result counts by its signed time. The policy also names the tool of each check (AT-005) | FR-060, 062, 063, 064 | AT-004, 005 |
| 3.3 | Cosign signatures with the company's own key, without the public Sigstore | FR-084 | AT-005 |
| 3.4 | Read SARIF, CycloneDX and SPDX: scan results and lists of parts (SBOM) | FR-067, 080 | |
| 3.5 | Dependencies of Node.js, Python, Java, Go, Rust, C and C++; declared and used | FR-081 (a part waits for the sensor), 082 | |
| 3.6 | Origin (SLSA), and one record from the source to the deployment | FR-085, 086 | |
| 3.7 | Checks of pipeline files of GitLab and GitHub, and changes of protected files | FR-030 to 033 | |
| 3.8 | Release report in English and French: print, download, web page | FR-065 | |
| 3.9 | Close the step: remove each protection, run everything, documents, film | all 20 | `./scripts/check.sh all` |

The owner decided: the gateway checks the evidence again itself (3.2). Evidence is in PostgreSQL with a size limit; S3 only when that is too small.
No Chainloop now. A run that was cancelled in GitLab is refused in every environment (3.2). UCG asks the owner before each new package (probably in 3.3).
