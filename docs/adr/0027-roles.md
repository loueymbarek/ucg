# ADR-0027: roles

Status: accepted, 25 December 2026. Carries out FR-004 and FR-005.

**One table in the code** (`internal/roles`) says what each role may do. What is not in it is refused, and a test
repeats the whole table.

**A role is never enough alone.** It counts for one organisation, one identity provider and named projects. All
projects must be chosen on purpose.

**Roles are in UCG, not in the token of the provider.** Every change is then in the audit record, and works at once.

**Rights are read at every request** and compared with the audit events. A row that somebody wrote into the database
gives no right.

**The right to change members is checked again at the moment of saving**, so an owner who was removed a moment ago changes nothing
and two owners cannot remove each other.

**The first owner is made on the server**, by somebody who controls it already. A first visitor never becomes
an owner by being first.

**Later:** approvals (step 2), release requests by people, and pages.
