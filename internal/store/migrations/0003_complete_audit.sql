-- The program now saves more kinds of audit events. The tables are the same.
-- This step makes an older program refuse the database with a clear message,
-- instead of calling the new events damage.
comment on table audit_events is 'Hash chain for each organisation. Also has pipeline keys, policies and refusals.';
