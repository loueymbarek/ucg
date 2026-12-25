-- Every change of a release or gateway is saved together with its audit event.
-- JSON columns use json, not jsonb: json keeps the exact text that was hashed.

create table audit_events (
    seq  bigint      primary key check (seq > 0),
    time timestamptz not null,
    prev text        not null,
    data json        not null,
    hash text        not null
);

create function audit_events_are_final() returns trigger language plpgsql as $$
begin
    raise exception 'audit events cannot be changed or deleted';
end $$;

create trigger audit_events_are_final before update or delete or truncate on audit_events
    for each statement execute function audit_events_are_final();

create table releases (
    id              text        primary key,
    requested_seq   bigint      not null unique references audit_events (seq),
    pipeline_key_id text        not null,
    idempotency_key text,
    body_sha256     text        not null,
    assurance_level integer     not null,
    request         json        not null,
    decision        json        not null,
    gateway         text        not null,
    created         timestamptz not null,
    status          text        not null check (status in ('denied', 'pending', 'deploying', 'succeeded', 'failed', 'unknown')),
    reason          text        not null,
    grant_id        text        unique,
    grant_epoch     text,
    grant_expires   timestamptz,
    grant_envelope  json,
    unique (pipeline_key_id, idempotency_key),
    -- A release has a complete grant exactly when it went past "pending".
    check (num_nulls(grant_id, grant_epoch, grant_expires, grant_envelope) = case when status in ('denied', 'pending') then 4 else 0 end)
);

create index releases_open on releases (gateway, requested_seq) where status in ('pending', 'deploying');

create table gateways (
    id    text   primary key,
    epoch text   not null,
    seq   bigint not null check (seq >= 0),
    head  text   not null
);
