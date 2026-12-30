# ADR-0035: UCG copies from GitLab

Status: accepted, 29 December 2026. For FR-022, FR-026, AT-003 and AT-029. Builds on ADR-0024 and 0034.

**The signed policy says the type of a CI system** (`"type": "gitlab"`). Before, the person who added the connection said it. Now nobody can send a
token to a program of another kind. Old policies stay valid; only a connection needs the line. The API field `kind` is gone from the request.

**Only tokens that can read.** UCG asks GitLab for the scopes of the token, before it saves it and before each copy. Only when GitLab does not
answer, the token is saved without that. `read_api` must be there, and nothing that does not begin
with `read_`. A token that UCG does not have cannot be stolen from it.

**A copy, not evidence.** It is outside the audit record, because every run of every project would make that record huge, and GitLab can change its data.
So no decision may use the copies. Task 2.8 asks GitLab at the moment of the decision.

**Names of all projects, details only of those in the policy.** The names help an owner to write the policy. More would be data that UCG does not need.

**One step for each project.** Its data is replaced in one transaction, after everything was read. A stop leaves the old data of that project, and
the time of the last complete copy does not change. Only new and changed rows are written, so the same data twice makes no doubles and no work.

**Late answers are thrown away.** Each write checks, in the same transaction, that the connection still exists and has the same
token. Disconnecting also stops the running request.

**Releases never wait.** No lock is held while UCG asks. At most two connections of each organisation are asked at once, with limits for
time, size, number and pages. One project can have 8 MB of copied data, because a release waits while it is saved. The end of the policy is checked before each request.
A mistake in this code is caught and does not stop the server.

**No redirects, only HTTPS, only the address in the policy.** A redirect could take the token to another place.

**No library for GitLab.** UCG needs eight simple questions. A library would be one more dependency to trust.

**Small lists only.** An answer with more things in a list than a page has is refused while it is read. Otherwise 8 MB of text could need
hundreds of MB of memory, and a server without memory stops the releases of everybody.

**Much data is deleted in small steps**, so that releases can go on between them.

**Copied data goes with the rest of the connection** (FR-028), after the time in the policy, not at once: an owner may need to see what was connected.
