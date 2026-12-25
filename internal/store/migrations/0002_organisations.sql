-- Several organisations in one database. Each row belongs to one, and row-level
-- security shows a transaction only the rows of the organisation it named with
-- set_config('ucg.tenant', ..., true). Existing rows go to the first organisation.

create table organisations (
    id      text        primary key check (id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    created timestamptz not null default now()
);
insert into organisations (id) values (current_setting('ucg.first_organisation'));

-- A new column with a default fills the old rows without an update, which the
-- trigger on audit_events would refuse.
alter table audit_events add tenant_id text not null default current_setting('ucg.first_organisation') references organisations (id);
alter table releases     add tenant_id text not null default current_setting('ucg.first_organisation') references organisations (id);
alter table gateways     add tenant_id text not null default current_setting('ucg.first_organisation') references organisations (id);
alter table audit_events alter tenant_id drop default;
alter table releases     alter tenant_id drop default;
alter table gateways     alter tenant_id drop default;

-- Keys include the organisation. Otherwise a refused duplicate would show one
-- organisation what another one has.
alter table releases
    drop constraint releases_requested_seq_fkey,
    drop constraint releases_requested_seq_key,
    drop constraint releases_grant_id_key,
    drop constraint releases_pipeline_key_id_idempotency_key_key,
    drop constraint releases_pkey;
alter table audit_events drop constraint audit_events_pkey, add primary key (tenant_id, seq);
alter table gateways     drop constraint gateways_pkey,     add primary key (tenant_id, id);
alter table releases
    add primary key (tenant_id, id),
    add unique (tenant_id, requested_seq),
    add unique (tenant_id, grant_id),
    add unique (tenant_id, pipeline_key_id, idempotency_key),
    add foreign key (tenant_id, requested_seq) references audit_events (tenant_id, seq);
drop index releases_open;
create index releases_open on releases (tenant_id, gateway, requested_seq) where status in ('pending', 'deploying');

alter table audit_events enable row level security, force row level security;
alter table releases     enable row level security, force row level security;
alter table gateways     enable row level security, force row level security;
-- Not forced here: the owner must be able to list the organisations.
alter table organisations enable row level security;

create policy organisation on audit_events  using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
create policy organisation on releases      using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
create policy organisation on gateways      using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
create policy organisation on organisations using (id = current_setting('ucg.tenant', true)) with check (false);
