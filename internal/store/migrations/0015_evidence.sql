-- Signed evidence about files (task 3.1). The audit event has the facts and a hash of the envelope, and the
-- envelope itself is only here. The server adds rows, and never changes or deletes one.
create table evidence (
    tenant_id     text    not null references organisations (id),
    id            text    not null,
    seq           bigint  not null,
    project       text    not null,
    self_attested boolean not null,
    content       text    not null,
    facts         json    not null,
    envelope      json    not null,
    primary key (tenant_id, id),
    unique (tenant_id, project, id),
    unique (tenant_id, project, content),
    foreign key (tenant_id, seq) references audit_events (tenant_id, seq)
);
-- The files that evidence is about. This is a table, not a list in a column: with row-level security
-- PostgreSQL does not use an index on a list.
create table evidence_files (
    tenant_id   text    not null references organisations (id),
    evidence_id text    not null,
    place       integer not null,
    project     text    not null,
    digest      text    not null,
    primary key (tenant_id, evidence_id, place),
    foreign key (tenant_id, project, evidence_id) references evidence (tenant_id, project, id)
);
create index evidence_files_digest on evidence_files (tenant_id, project, digest);
alter table evidence enable row level security, force row level security;
alter table evidence_files enable row level security, force row level security;
create policy organisation on evidence using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
create policy organisation on evidence_files using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
