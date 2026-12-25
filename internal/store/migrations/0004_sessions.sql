-- People who are signed in. The cookie of a person is not here, only its hash.
-- Each row belongs to the audit event of its sign-in. The server may delete rows
-- of this table only: that is how a session ends.
create table sessions (
    tenant_id     text        not null references organisations (id),
    cookie_sha256 text        not null check (cookie_sha256 ~ '^[0-9a-f]{64}$'),
    signed_in_seq bigint      not null,
    issuer        text        not null,
    subject       text        not null check (subject <> ''),
    name          text        not null,
    created       timestamptz not null,
    used          timestamptz not null,
    primary key (tenant_id, cookie_sha256),
    unique (tenant_id, signed_in_seq),
    foreign key (tenant_id, signed_in_seq) references audit_events (tenant_id, seq)
);
alter table sessions enable row level security, force row level security;
create policy organisation on sessions using (tenant_id = current_setting('ucg.tenant', true)) with check (tenant_id = current_setting('ucg.tenant', true));
