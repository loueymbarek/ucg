# ADR-0038: Level L3, UCG asks the CI system itself

Status: accepted by the owner, 30 December 2026. For FR-137, SEC-024 and AT-020. Builds on ADR-0031, 0034 and 0035.

**What L3 means.** The identity token is good (L2), and the CI system itself said the same when UCG asked it with its own read-only connection:
the run exists in this project, for this branch and this commit, not for a tag or a copy of the repository; it was not cancelled; one of its jobs is running now;
and the branch is protected.

**Never from the copies.** The copies (ADR-0035) and messages (ADR-0036) can be 15 minutes old, or changed in the database. UCG asks again each time.

**Three results.**
- Everything fits: L3.
- Something is missing, for example no connection, no answer in 10 seconds, or a branch that is not protected: the release stays at L2, with the reason. An environment that needs L3 then denies it,
  and one that needs L2 goes on.
- The CI system says something else than the token (another branch or commit, a tag, a copy): refused at every level and in every mode, with `CI_SYSTEM_DISAGREES`. One of
  the two is wrong, and nobody should deploy then. The refusal is in the audit record.

**Again before the grant.** People can need hours to approve. So a release with L3 gets a grant only with an answer that is not older than 30 seconds. When nobody
has to approve, the first answer is usually still that new. UCG asks in the background: the gateway and other releases do not wait. When the CI system does not
answer, UCG tries again every 10 seconds until the release ends. When it says something else, or the run was cancelled or is being cancelled, the release ends without a grant, also when somebody starts the run again.
The second time, no job has to run any more, and a run that failed does not stop the release: the job that waits often reaches its own time limit before a person answers. But no job may have been cancelled since the release was asked for: GitLab
calls a cancelled run "failed" when another job failed, and a cancelled run can be started again. So who wants to stop a release cancels the run or its job, or rejects the release.

This is also so where L2 would be enough: the audit record says L3, and a grant never has less than its release. So a GitLab that stops answering while people approve stops such a release, too. Ask again then: the new one gets L2.

**Update the gateways first.** A gateway from before this task refuses every grant with L3. As soon as a connection to a GitLab with `"type"` works, its pipelines get L3.

**Direct pushes give a warning, and still L3.** The owner decided this. GitLab CE does not say how many people must review a change, so a stricter rule would keep all its users from L3. The person who approves sees
the warnings in `cross_check`, and they are in the audit record.

**Only what was tested.** `CISystem.Reaches` in `internal/policyfile` says which types can reach L3: now only `gitlab`. GitHub follows when its test with the real one passed. The gateway uses the same
rule with the signed policy, so a server cannot invent L3 for another system. It cannot see whether the server really asked.

**A connection that is gone does not count.** UCG looks at the connection again when it saves the release and before each grant: an answer counts only while the connection is there, with the same token.

**The project must be an ID in the policy.** Another project can get an old name.

**One slow CI system.** UCG asks at most 10 questions at once about new requests, and 10 before a grant, for each CI system of an organisation, and never while it holds the lock for decisions. With several connections to one
CI system, each gets its part of the 10 seconds.

**Limits:**
- A clear no is kept in memory until the gateway asks again. If the server restarts in these seconds, UCG asks again. A cancelled job is then still seen; a branch that lost its protection for a moment is not.
- A run that was cancelled is refused at every level since task 3.2, at the first question and again before the grant ([ADR-0041](0041-required-checks.md)).
- When neither the token nor the request names a commit, there is nothing to compare at first. UCG notes the commit that the CI system says, and it must stay the same.
- A gateway that asks less often than every 30 seconds (`-every`) gets no grant that needs a second question, and since task 3.2 that is each one from a CI system with a token. The default is 2 seconds.
- A run with more than 2000 jobs gets no such grant, either.
- One pipeline that asks without a pause can keep the 10 places for new requests busy. Others of the same organisation then get L2, after UCG asked before the grant. A pipeline with 20 unfinished releases is refused before
  UCG asks. Questions before a grant have their own places, and so have other organisations. All releases with L3 of one organisation share them.
- UCG looks at the connection a moment before it saves. If an owner disconnects it in exactly this moment, one more release can get L3 or its grant.
- A run or project that the CI system does not know is no contradiction: the release stays at L2. So "a run that does not fit is refused" is true only where the policy needs L3.

**Not solved:**
- Somebody who may push to the protected branch can still release what they like, with L3. Reviews in the CI system, approvals and evidence (step 3) are for that.
- UCG does not know which job of the run asks. It checks only that one is running.
- The server is believed that it asked. An attacker who controls the whole server can invent L3 for a GitLab pipeline.
- A CI system that an attacker controls can say what it likes. L3 protects against a stolen token and a wrong setting, not against that.
