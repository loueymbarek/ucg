-- The role of each person. The server adds and deletes rows, and never changes one.
-- Every row must be what the audit events say, otherwise it gives no right.
create table members (
    tenant_id    text    not null references organisations (id),
    issuer       text    not null,
    subject      text    not null check (subject <> ''),
    role         text    not null check (role <> ''),
    projects     text[]  not null,
    all_projects boolean not null,
    primary key (tenant_id, issuer, subject),
    check (all_projects = (cardinality(projects) = 0)),
    check (array_position(projects, null) is null)
);
alter table members enable row level security, force row level security;
create policy organisation on members using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));

-- The project of a release, for the lists of people. The database computes it, so nobody can
-- set it. The server writes the project first in the request. Not request->>'project': that fails
-- when a parameter has a zero character. A column, because row-level security keeps
-- PostgreSQL from using an index on such an expression.
alter table releases add column project text generated always as (substring(request::text from '^\{"project":"([a-z0-9-]+)"')) stored;
create index releases_project on releases (tenant_id, project, requested_seq);
