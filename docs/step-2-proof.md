# Step 2: what the book asks, and what proves it

The 12 requirements of step 2, and the security requirement SEC-023. The tests are in the folder of the code, or in `internal/lab`, where the
real server and gateway run together. "Real" means a test with the real program of somebody else, which `check.sh` does not run.

| Requirement | Code | Tests | What is missing |
|---|---|---|---|
| FR-134 a new CI system needs only settings | `citoken`, `policyfile/pipelines.go`, `server/identity.go` | `TestGoodToken`, `TestWrongPipelines`, `TestTokenFillsCommitAndRun`; real GitLab and Jenkins: `scripts/pipelines-e2e.sh`; GitHub: job `identity` | Only for L2. Level L3 and connections need code for each system |
| SEC-023 what is checked in a token | `citoken` | `TestWrongTokens`, `TestExpiredLater`, `TestOldKeysEnd`, `TestTokenOfAnotherOrganisation`, `TestAttackMovedAndReplayedTokens` | A stolen token works for its own project until it ends |
| FR-137 the level everywhere, and a minimum for each environment | `policyfile/release.rego`, `server/cross.go`, `gateway` | `TestStolenKeyIsNotEnough`, `TestRefusalShowsTheLevel`, `TestGatewayChecksWhoProved`, `TestCrossCheck`, `TestGitLabDisagrees`, `TestCrossCheckAgain`; real GitLab: `TestRealCrossCheck` | L3 only with GitLab. L4 does not exist yet. Observe and warn do not stop a level that is too low |
| FR-038 observe, warn, canary, enforce, history | `policyfile`, `store/postgres.go` | `TestModes`, `TestModesDoNotOpenTheDoor`, `TestPolicyHistory`, `TestGoingBackToAPolicy`, `TestOldPolicyDoesNotComeBack` | A report to download |
| FR-145 one or two approvals | `store/approval.go`, `server/approvals.go` | `TestApproval`, `TestTwoApprovals`, `TestApprovalOfAnUnknownRequester`, `TestLostRight`, `TestWaitingEndsWithItsPolicy`, `TestApprovalInTheDatabase` | **Partly.** For a registered key or Jenkins, UCG does not know who asks. Then two people must approve, and one of them can be the requester. The gateway cannot check approvals |
| FR-020 the same interface for all CI systems | `connector/connector.go` | `TestConnections`, `TestCopyFromGitLab`, `TestCopyFromGitHub` | Messages have their own form for each system |
| FR-025 list of what each one can do | `connector/connector.go` | `TestSystems`, `TestCapabilities` | A person must be signed in to read it |
| FR-027 tokens are encrypted and never shown | `connector`, `server/connections.go` | `TestSealedTokenOpensInOnePlace`, `TestTokenIsNeverPrinted`, `TestTokenOfAConnectionIsNeverShown`, `TestTokenThatCanWrite` | **Partly.** Each token that can only read is accepted, also one that can read more than needed |
| FR-028 disconnecting | `server/connections.go`, `store/connection.go` | `TestDisconnectStopsRequests`, `TestDisconnectedWhileUCGAsks`, `TestAnswerOfAConnectionThatIsGone`, `TestDeleteOldConnections` | Without a valid policy, the rest is not deleted later |
| FR-022 GitLab | `connector/gitlab.go` | `TestGitLabRun`, `TestGitLabProtection`, `TestGitLabWorkflow`; real: `TestRealGitLab` | With a token, not with OAuth |
| FR-026 copies without doubles | `server/sync.go`, `store/copy.go` | `TestGitLabPages`, `TestStoppedCopy`, `TestGitLabStops`; real: `TestRealGitLab` | |
| FR-007 messages are checked | `connector/message.go`, `server/messages.go`, `store/message.go` | `TestFalseMessagesAreRefused`, `TestTimeOfAMessage`, `TestKnownMessagesDoNotCount`, `TestSignatureFromOutside`; real: `TestRealGitLab` | GitHub signs no time, so an old message can count again after 7 days. A message is only a hint |
| FR-021 GitHub | `connector/github.go` | `TestGitHubRuns`, `TestGitHubProtection`, `TestRightsOfAnApp`, `TestMessageFromGitHub` | **Partly. Not tested with the real GitHub**: only with a small one of our own. Its test is ready and needs an App |

9 are done and 3 are partly done: FR-145, FR-027 and FR-021.

## Acceptance tests

| Test | State |
|---|---|
| AT-002 messages | Passed with GitLab. GitHub: only with our own small one, and an old message cannot be recognised by its time |
| AT-003 the same meaning, and a run that does not fit is rejected | **Partly.** GitLab: another branch, another commit, a tag or a copy of the repository is refused in every mode. A run that GitLab does not know, or that was cancelled, stays at L2: it is refused only where the policy needs L3. The other systems are not asked |
| AT-010 nobody reads a production secret or a token | **Partly.** True for production secrets, the pipeline and the web pages. The server must open the tokens of connections to use them (ADR-0034) |
| AT-017 every CI system | Passed with GitLab, Jenkins and a plain script: the same decision and the same grant. Without a known requester, two people must approve |
| AT-020 levels and modes | Passed |
| AT-022 people | **Partly**, see FR-145. Two accounts of one person count as one only when they have the same account in the CI system |
| AT-024 wrong tokens | Passed |
| AT-029 life of a connection | Passed with GitLab. GitHub: see FR-021 |

## Removing each protection

How it works: [step-1-proof.md](step-1-proof.md#removing-each-protection). Result at the end of step 2, for 1,961 protections in all Go code. It
took 21 minutes.

| | |
|---|---|
| Noticed by a test | 1,603 |
| Accepted with a reason | 79 |
| Only pass on an error, and no test notices it | 275 |
| Not noticed | 4, and each has a test now |

The four: the program looked at two conditions of "is it known who started the run" that no test tried alone; the search for the end of a release when the
database fails in that moment; and the deletion of old connections in small steps. Later changes and their protections were removed again too: 0 not noticed.
Of the 275, a test makes 72 fail, but a later step refuses too. The others need a broken disk or database at one exact line.

For the web pages, 16 protections were removed one by one in the real browser, and a test noticed each of them.

## The parts together

Each task had its own attack test and review. At the end, the parts were attacked and reviewed together. That found:

- A release that waits, or was approved but not yet collected, could live again when an old policy came back. Now the server ends it when it starts with another policy.
- An answer of GitLab could count for up to 30 seconds after an owner disconnected it. Now UCG looks at the connection again.
- Before a grant, UCG searched all later audit events for an end of the release. Very many requests could make that slow, and all organisations share
  one database connection. Now it has an index.
- New requests could take the places of the questions that UCG asks GitLab before a grant. Now both have their own.
- Somebody with the database user of the server could set a rejected release back to "waiting", without its list of answers. One new approval was then
  enough. Now UCG looks for an end since the request, not since the first approval.
- Records of one organisation that are found damaged while the server starts could stop it for all. Now only this organisation stops.
- Several sentences in the documents promised too much, above all "nobody approves their own release".

## What ran on the final code

On a Linux computer, each with the result "passed": `./scripts/check.sh all` (all tests with the race detector, the attack lab, end to end, real vaults),
`./scripts/keycloak-e2e.sh` (real sign-in), `./scripts/web-check.sh` (the pages in a real browser), and `./scripts/pipelines-e2e.sh` (releases from a real GitLab,
a real Jenkins and a plain script). **Not run:** anything with the real GitHub App.
