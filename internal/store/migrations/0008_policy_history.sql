-- The record of a policy now has the signed file itself, and decisions have the mode and the needed level.
-- The tables are the same. This step makes an older program refuse the database with a clear message.
comment on table audit_events is 'Hash chain for each organisation. Also has pipeline keys, signed policies and refusals.';
