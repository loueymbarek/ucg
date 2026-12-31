# Step 1: what the book asks, and what proves it

This is the state at the end of step 1. What came later is in [step-2-proof.md](step-2-proof.md).

The 25 requirements of step 1. `go run scripts/protections.go` takes the protections in the
code away, one by one, and shows which test notices it ([how it works](#removing-each-protection)).
Test names are in the folder of the code, or in `internal/lab`, where the real server and gateway run together.

| Requirement | Code | Tests | What is missing |
|---|---|---|---|
| FR-001 several organisations | `store`, `server` | `TestOrganisationsAreSeparate`, `TestPipelinesOfTwoOrganisations`, `TestGatewaysOfTwoOrganisations`, `TestBothOrganisationsAtOnce` | |
| FR-002 tenant key and row-level security | `store/migrations` | `TestEveryTableIsProtected`, `TestRowLevelSecurity`, `TestTooPowerfulUser`, `TestReferencesStayInTheOrganisation` | |
| FR-003 sign-in with OIDC and PKCE | `signin`, `server/people.go` | `TestSignIn`, `TestWrongTokens`, `TestCallbackRefusals`, `TestStrength`; Keycloak: `scripts/keycloak-e2e.sh` | |
| FR-004 seven roles | `roles` | `TestTable`, `TestRolesAndAddresses` | Three roles have little to do yet: incidents, approvals and billing do not exist |
| FR-005 role, organisation and project together | `roles`, `server/members.go` | `TestRolesAndAddresses`, `TestMembersAPI`, `TestReleaseList` | |
| FR-008 organisation from the verified identity | `server/server.go`, `pki` | `TestIdentityWithoutKnownOrganisation`, `TestAttackMixedIdentities`, `TestGatewayIdentity` | |
| FR-009 audit record | `store/audit.go` | `TestEverySensitiveActionIsRecorded`, `TestNoRecordNoAction`, `TestForgedEvents` | Calls without a valid key are only in the log |
| FR-010 own database for one organisation | `cmd/ucg-server` | `TestOneServerForEachDatabase`, `scripts/e2e.sh` | |
| FR-034 decisions by OPA | `policy`, `policyfile/release.rego` | `TestReasonCodes`, `TestStrangeAnswersAreDenied`, `TestForbiddenFunctionsDoNotLoad` | No obligation exists yet, so every obligation is refused |
| FR-035 signed policies | `policyfile`, `cmd/ucg-server/policy.go` | `TestVerifyRefuses`, `TestBadPolicyStopsOneOrganisation`, `TestOldPolicyDoesNotComeBack` | Runner agents come in step 3 |
| FR-036 CI cannot change policies | no address for it; the key is offline | `TestContractHasEveryAddress`, `TestAttackPolicyKeyStaysOffline` | |
| FR-083 digest, revision, builder, provenance | `server/server.go`, `store` | `TestValidRelease`, `TestRecordsSurviveReopen` | **Partly.** Digest, commit, run and pipeline key are saved. References to a provenance come with it in step 3 |
| FR-100 decision without the job's own status | `server/server.go` | `TestPolicyLevels` | **Partly.** The status is never used; security evidence comes in step 3 |
| FR-101 what a grant binds | `grant` | `TestEveryChangedByteIsRefused`, `TestSignedButWrong` | |
| FR-102 what the gateway checks | `grant`, `gateway` | `TestSignedButWrong`, `TestCompromisedServer`, `TestGatewayChecksThePolicy`, `TestSwappedArtifact` | It believes the server about the level |
| FR-103 a grant is used once | `ledger` | `TestOneWinner`, `TestReusedGrant`, `TestAttackVaultCopiesOfOneGrant` | |
| FR-104 credentials from a vault, after the check | `gateway/vault.go` | `TestDeployWithVault`, `TestVaultRefusals`; real vaults: `scripts/vault-e2e.sh` | Cloud secret managers |
| FR-105 no credential for the pipeline | `gateway`, `server` | `TestValidRelease`, `TestOutputIsRedacted`, `TestAttackPasswordShapes` | |
| FR-109 timeline of a release | `store/audit.go` | `TestTimeline`, `TestAttackTimelineOutput` | Detections and approvals join when they exist |
| FR-130 one organisation first, more later | `store/migrate.go`, `cmd/ucg-server` | `TestUpgradeFromOneOrganisation`, `TestOrganisationInitRefusals`, `TestAttackAddAtOnceWhileServing` | |
| FR-133 any system | `cmd/ucg`, `examples` | `TestExitCodeWithoutAnswer`; real GitLab and Jenkins: `scripts/pipelines-e2e.sh` | |
| FR-135 registered keys | `server/keys.go` | `TestPipelineKeys`, `TestEditedKeyFile`, `TestRevocationOfAnEditedKey` | |
| FR-141 ledger before credential | `ledger`, `gateway` | `TestCrashAfterReservation`, `TestLedgerThatCannotBeWritten`, `TestOneWinner` | |
| FR-142 new epoch | `ledger` | `TestRestoredLedger`, `TestOneProcessAndNewEpoch`, `TestAttackNewEpochInterrupted` | A copy that lacks only the last deployment is not noticed |
| FR-143 registered commands only | `gateway/config.go`, `gateway/gateway.go` | `TestHostileParameters`, `TestCarelessPattern`, `TestMatch` | |

23 are done and 2 are partly done. Both wait for the evidence of step 3.

## Removing each protection

`scripts/protections.go` finds the conditions (`if` and `case`) that end in a refusal or leave the function, and
`scripts/protections.txt` adds the protections that are not conditions, such as row-level security and TLS.
The tool takes one away, runs the tests, and continues with the next one. The files are never changed.
It takes about fifteen minutes, so it is not in `check.sh`: run it at the end of a step.

Result at the end of step 1, for 1,133 protections:

| | |
|---|---|
| Noticed by a test | 877 |
| Accepted with a reason | 63 |
| Only pass on an error, and no test notices it | 193 |

The complete run found six that no test noticed. Each got a test. One protection came later, after the
second review. Only these parts were run again.

- **Noticed:** at least one test failed.
- **Accepted with a reason:** another check refuses the same, or it only chooses a text. Each reason is in
  `protections.txt`.
- **Only pass on an error:** "if the call before failed, stop". For 48 of them a test makes the call fail, but a later step
  refuses too, so the test still passes. For the other 145, no test makes the call fail. Nobody can easily make the disk or the operating
  system fail at each of these lines. They were read by an AI, not proven by a test. For the
  database, `TestEveryStepCanFail` breaks the connection at every message to the database.

The tool does not see every form of a condition, for example an `if` that only changes a value. The important ones of these are
in `protections.txt` by hand. It also does not find a protection that was never written. That needs the attack tests and a person.
