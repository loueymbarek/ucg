-- People approve releases (task 2.3). A release waits as "waiting_approval", and ends as "rejected" or
-- "expired", or goes on as "pending". Each approval names its audit event.
alter table releases
    add column approvals json,
    drop constraint releases_status_check,
    add constraint releases_status_check check (status in ('denied', 'waiting_approval', 'rejected', 'pending', 'expired', 'deploying', 'succeeded', 'failed', 'unknown')),
    drop constraint releases_check,
    add constraint releases_check check (num_nulls(grant_id, grant_epoch, grant_expires, grant_envelope) = case when status in ('denied', 'waiting_approval', 'rejected', 'pending', 'expired') then 4 else 0 end);

-- The environments whose releases a member may approve, and who the member is in each CI system.
alter table members
    add column approves text[] not null default '{}' check (array_position(approves, null) is null),
    add column accounts json not null default '{}';

create index releases_waiting on releases (tenant_id, gateway, requested_seq) where status = 'waiting_approval';
