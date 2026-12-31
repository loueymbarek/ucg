-- Which release a "rejected" or "expired" event ends, so that UCG finds it without reading everything after an
-- approval. The database computes it. The program writes the type and then the ID first. Not data->>'id': that
-- fails when a text has a zero character.
alter table audit_events add column ended text generated always as (substring(data::text from '^\{"type":"(?:rejected|expired)","id":"([^"\\]+)"')) stored;
create index audit_events_ended on audit_events (tenant_id, ended, seq) where ended is not null;
