# ADR-0033: people approve releases

Status: accepted, 29 December 2026. For FR-145 and AT-022. Builds on ADR-0027, 0031 and 0032.

**The rules ask for approvals as an obligation.** The decision stays "allowed", with `HUMAN_APPROVAL` as something that must happen first.
The server refuses every obligation that it does not know. The release is saved as `waiting_approval`, and no gateway gets it.

**An unknown requester needs two people.** A key and a Jenkins token do not say who started the run. Two different people approve, so one of them is not the
requester. The owner chose this instead of refusing these releases.

**Who started the run is a claim that the policy names.** Like the other claims, there is no code for one CI system. An owner saves the account of
each approver as issuer, claim and value. When the policy later uses another claim, the old accounts do not fit and their
approvals are refused. Without the name of the claim, an old login would silently look like "another person" next to a number.

**Upper and lower case are the same**, because the logins of some systems do not care.

**Nobody changes their own approval rights or accounts.** Otherwise one owner could enter a wrong account and approve their own release.

**The right is checked twice:** when a person approves, and when the grant is made. A grant that was made but whose answer was lost is also not sent again. The checks happen in the store, in one step with the audit event, so a role
cannot change in between. Before the grant, the store also finds each approval in the audit record again. Somebody
who can only change the tables cannot approve.

**Members who share a CI account count as one person,** also when nobody knows who started the run. Two accounts of the same person do not, because UCG cannot see that.

**People of different identity providers do not count together.** After a change of the provider, one person can be there twice.

**An approval belongs to one policy version.** After a change, the release ends and must be asked for again. The server ends it when it
starts with the new policy (added in 2.10: before, it could live again when the old policy came back).

**The time limit is part of the decision.** So it is in the audit record, and a later policy does not make it longer.

**The pipeline does not learn who approved.** Job logs are often open to many people.

**Not solved:** the gateway cannot check approvals. For that, people would have to sign them with keys of their own. A session cookie proves nothing to
a gateway.
