-- Connections to CI systems (task 2.4). The token is encrypted by the server, with a key that is not in
-- the database, and goes away when somebody removes the connection. The server adds and
-- deletes rows, and never changes one. Every row must be what the audit events say.
create table connections (
    tenant_id   text        not null references organisations (id),
    id          text        not null check (id <> ''),
    name        text        not null check (name <> ''),
    kind        text        not null check (kind <> ''),
    ci_system   text        not null check (ci_system <> ''),
    address     text        not null check (address <> ''),
    created     timestamptz not null,
    token_since timestamptz not null,
    token       bytea check (length(token) > 0),
    removed     timestamptz,
    primary key (tenant_id, id),
    check ((token is null) = (removed is not null))
);
create unique index connections_name on connections (tenant_id, name) where removed is null;
alter table connections enable row level security, force row level security;
create policy organisation on connections using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
