-- A release that no gateway collected in time, or whose pipeline key was revoked before that, is saved as
-- "expired". Then it stays so, also when the clock of the server is set back. It never had a grant.
alter table releases
    drop constraint releases_status_check,
    add constraint releases_status_check check (status in ('denied', 'pending', 'expired', 'deploying', 'succeeded', 'failed', 'unknown')),
    drop constraint releases_check,
    add constraint releases_check check (num_nulls(grant_id, grant_epoch, grant_expires, grant_envelope) = case when status in ('denied', 'pending', 'expired') then 4 else 0 end);
