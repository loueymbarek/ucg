# ADR-0036: Messages from CI systems, without NATS for now

Status: accepted by the owner, 30 December 2026. For FR-007, SEC-003 and AT-002. Changes ADR-0004 of the book for this step. Builds on ADR-0034 and 0035.

**No NATS yet.** The book wants NATS JetStream for events. PostgreSQL already does what this step needs: save a message before the answer, know a repeated one, try
again later, and keep what failed. NATS would be one more server to install, protect, back up and separate by organisation, for one user inside the same
program. The owner decides again when the sensor (step 4) sends many messages. The code that handles messages reads them only through `store.Store`,
so another source can take its place.

**A message is only a hint.** UCG takes the number of the project and of the run from it, and asks GitLab about them with its own token. The state in a message is
not even read. So nobody can make a run look successful with a message, also not somebody who knows the secret.

**Only signed messages.** GitLab signs the ID, the time and the body with HMAC-SHA256, in the form of the "Standard Webhooks". Its older way sends the secret itself,
without a time or a signature: then an old message could be sent again and nobody would notice. A GitLab that cannot sign still has
the copy every 15 minutes.

**UCG makes the secret**, so it is never a weak one. It is shown once, and saved encrypted like a token, but for another place: neither opens as the other. The audit record
has who made or removed it, and its hash, so a changed row is noticed.

**Once.** The key of the table is organisation, connection and ID of the message. A message more than 5 minutes away from the time of UCG is refused. IDs stay for 7 days, or the
newest 5000 of a connection. A connection can send 300 in a minute, so an ID always stays longer than the 10 minutes in which its message could come again. A repeated one does not count for the limit, so nobody can use it up with one that they caught.

**Checked before it is read.** First the form and the time, then whether the connection exists (from memory), then the body with a limit of 1 MB and 5 seconds, then the signature, and only then the JSON. Only signed messages count for the limit of a
connection. A false message normally gets the same answer whether the connection exists or not. But a slow or very large one, or the time of an answer, can tell it: the ID is not a secret.

**A false message costs no question to the database.** All organisations share one database connection, and a release must not wait for strangers. So the server keeps the
secrets in memory, and also remembers that there is none or that it does not open. A change forgets them at once, and the step that saves a message checks again that its secret is in use.

**Slow senders lose their place.** 8 messages of a connection, and 64 of all, are read at once. When all places are taken, the oldest reader that needs more than 0.1 seconds is
cut off. Otherwise a few slow requests without the secret could hold every place. Somebody who knows the ID and opens 80 requests in each second can still keep most messages
of that connection out. The next copy has their runs.

**A message brings no more than a copy.** No run that did not change for 30 days, 200 jobs, and about 10 MB for each project. During a copy, UCG handles only 20 messages between two projects, so
that messages do not use up its time.

**Not in the audit record.** Like the copies (ADR-0035), messages are no evidence, and there can be very many.

**One at a time for each connection.** A copy and the messages of the same connection never ask GitLab at the same time. Otherwise an old answer
could replace a newer one. A long copy handles the messages between two projects.

**Failures end.** The try is counted before the work begins, so a message that stops UCG does not come back for ever. After 5 tries in about 15 minutes it is `failed`
and an owner can see it. When UCG cannot even begin, for example because the token does not open, it waits a minute. One run without an answer does not stop the others; three do. The next copy brings its run anyway.
