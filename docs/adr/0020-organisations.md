# ADR-0020: Organisations are separated by row-level security

Status: accepted, 25 December 2026. Carries out ADR-0003 and section 6.3 of the book.

**Rows:** `tenant_id` is the name of the organisation, on every table with its data and first in every
key. Policies compare it with `ucg.tenant`, which the store sets for one transaction only.

**Users:** the owner runs `ucg-server migrate`. The server's user owns nothing, and the server refuses to
start with a user that could get around the policies. The server therefore no longer runs migrations.

**Audit:** one hash chain for each organisation, with an event that names it. One client's record can be
checked or handed over alone, and damage in one does not stop the others.

**For later migrations:** row-level security is forced, so the owner sees no rows either. A migration that
changes data must set `ucg.tenant` for each organisation in turn. A new table needs `tenant_id`, one
policy and forced protection; otherwise a test fails and the server does not start.

**Not chosen:** one schema or database for each organisation. Every migration would run many times, and one
server would need many connections. It remains possible to install a separate server for one client.
