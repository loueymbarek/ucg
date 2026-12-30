-- What UCG read from the CI systems (task 2.5). It is only a copy: the audit events do not say it, and no
-- release depends on it. The server adds and deletes rows, and never changes one.
create table connection_checks (
    tenant_id  text        not null references organisations (id),
    connection text        not null,
    status     text        not null check (status <> ''),
    detail     text        not null,
    checked    timestamptz not null,
    copied     timestamptz,
    primary key (tenant_id, connection)
);
alter table connection_checks enable row level security, force row level security;
create policy organisation on connection_checks using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));

-- repository is empty for the repositories themselves.
create table copies (
    tenant_id  text  not null references organisations (id),
    connection text  not null,
    kind       text  not null check (kind <> ''),
    repository text  not null,
    id         text  not null check (id <> ''),
    data       jsonb not null,
    primary key (tenant_id, connection, repository, kind, id)
);
alter table copies enable row level security, force row level security;
create policy organisation on copies using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
