# ADR-0031: pipelines prove who they are

Status: accepted, 28 December 2026. For FR-134 and SEC-023. Builds on ADR-0014.

**The settings are in the signed policy.** They say which CI systems are believed, and which pipeline may release which
project. A pipeline or somebody with access to the server's files cannot change them without the policy key. The gateway sees them too: it
refuses a level above L1 for a project that has no pipeline in the policy.

**Everything special about a CI system is a setting:** issuer, keys, audience, names of the claims, and claims that must
have a certain value. There is no code for GitLab, GitHub or Jenkins. Project, branch and pipeline file must always be
named. Some systems have one claim for all three, such as the address of a Jenkins job; then the policy says so.

**Exact values, no patterns.** A pattern such as `release/*` is a common mistake that opens too much. It can come later.

**The audience ends with the name of the organisation.** So a token belongs to one organisation, and nobody can take over the tokens of
another one by writing the same settings. The book's example has no name at the end of the audience.

**Keys come from the issuer over https, or from the policy.** UCG keeps them for one hour, and asks at most every ten
seconds, whatever strangers send. Without keys nothing is authorized: 503, not "wrong token".

**A ticket to read the result.** Many tokens end before the deployment does, and most systems give no second one.
Accepting an old token would make a stolen one useful for longer. So the answer to a request has `read_token`. It
only reads the state of that one release, for 2 hours and 20 minutes. It is no grant, and it is not stored.

**The token wins.** Commit and run come from the token. A request that says something else is refused.

**Strangers do not write into the audit record.** On a public CI system everybody can get a token for any audience. A token of an unknown project
is only in the server's log. A wrong branch or file of a known project is in the audit record.

**Not solved:**
- A token that is stolen while it is valid works like the pipeline itself, also for another file. The commit and the run are
  then in the record. Approvals (2.3) and evidence (step 3) are for that.
- The gateway still believes the server that a token was checked.
- The audit record keeps at most 60 refusals an hour for each pipeline. Somebody who may start jobs in the same CI project can use
  them up, and later refusals are then only in the server's log. Releases are always recorded.
- The policy names a branch, but UCG does not know who may push to it. Level L3 warns about that (ADR-0038).
