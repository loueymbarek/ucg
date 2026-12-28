# ADR-0030: releases that wait for their gateway

Status: accepted, 28 December 2026. Changes the API: `429 TOO_MANY_RELEASES`.

**The problem.** An attack test of the whole step found three mistakes about releases between the decision and the
grant. One key could ask for so much that the answer to the gateway became too large to read, and then nobody could deploy.
A release of a key that was revoked meanwhile was still deployed. And "expired" was only shown, not saved: with a clock
that went back, such a release was deployed later.

**At most 20 unfinished releases for each key:** releases that wait, or whose grant is still valid. The next request gets `429`. Finished releases make room. The server also
stops filling an answer to a gateway at 8 MiB, or after 100
waiting releases, and sends the rest with a later call.

**A revoked key stops its waiting releases.** The server reads the key file again each time a gateway asks for grants. A key that is not in the
file any more counts as revoked. The normal end of a key does not stop a release that was asked for in time.
A grant that the gateway already has cannot be taken back. It is valid for at most 10 minutes, plus one minute for clocks
that differ, and a deployment that began runs to its end.

**"Expired" is saved before anybody is told, and when the gateway asks for grants.** After that the release never gets a grant.

**`ucg` says "not known" when it loses access while it waits** (code 13, before it was 10, "denied"). The release was
accepted, so losing the access says nothing about it.
