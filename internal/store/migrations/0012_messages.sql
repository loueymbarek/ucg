-- Messages from the CI systems (task 2.6). The audit events have the hash of each secret.
create table webhook_secrets (
    tenant_id  text        not null references organisations (id),
    connection text        not null,
    since      timestamptz not null,
    secret     bytea       not null check (length(secret) > 0),
    primary key (tenant_id, connection)
);
alter table webhook_secrets enable row level security, force row level security;
create policy organisation on webhook_secrets using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));

-- A message is only a hint: UCG asks the CI system about its run. The key counts a repeated one once.
create table messages (
    tenant_id  text        not null references organisations (id),
    connection text        not null,
    id         text        not null check (id <> ''),
    received   timestamptz not null,
    sent       timestamptz not null,
    kind       text        not null,
    repository text        not null,
    run        text        not null,
    status     text        not null check (status in ('waiting', 'done', 'ignored', 'failed', 'not_understood')),
    tries      integer     not null,
    next       timestamptz not null,
    detail     text        not null,
    primary key (tenant_id, connection, id)
);
create index messages_received on messages (tenant_id, connection, received desc, id desc);
create index messages_waiting on messages (tenant_id, connection, next) where status = 'waiting';
alter table messages enable row level security, force row level security;
create policy organisation on messages using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));

-- So that the data of a project can be added up without reading it.
alter table copies add column size integer not null generated always as (octet_length(data::text)) stored;
