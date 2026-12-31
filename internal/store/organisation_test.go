package store

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/store/storetest"
)

// two opens org-a and org-b on one connection. Both use the same identifiers.
func two(t *testing.T) (storetest.Database, *Organisation, *Organisation) {
	t.Helper()
	db := database(t)
	must(t, AddOrganisation(ctx, db.Owner, "org-b"))
	a := open(t, db)
	b, err := a.Postgres.Organisation(ctx, "org-b")
	must(t, err)
	return db, a, b
}

// AT-001, through the store.
func TestOrganisationsAreSeparate(t *testing.T) {
	db, a, b := two(t)
	fill(t, a)
	for name, get := range map[string]func() (*Release, error){
		"release":  func() (*Release, error) { return b.Release(ctx, "r1") },
		"repeated": func() (*Release, error) { return b.Repeated(ctx, "k1", "job-r1") },
	} {
		if _, err := get(); !errors.Is(err, ErrNotFound) {
			t.Error(name, err)
		}
	}
	if l, err := b.Open(ctx, "gw-a", now); err != nil || len(l) != 0 {
		t.Error("open releases of the other organisation:", l, err)
	}
	if pos, err := b.Position(ctx, "gw-a"); err != nil || pos != (Position{}) {
		t.Error("position of the other organisation:", pos, err)
	}
	if err := b.AddGrant(ctx, sample("r3"), sampleGrant("g3")); err == nil {
		t.Error("granted a release of the other organisation")
	}
	if err := b.AddResult(ctx, "gw-a", Result{RequestID: "r2", GrantID: "g2", State: "FAILED"}); err == nil {
		t.Error("changed a release of the other organisation")
	}

	// The same identifiers in both do not touch, and do not show that they are taken.
	fill(t, b)
	must(t, b.AddResult(ctx, "gw-a", Result{RequestID: "r2", GrantID: "g2", State: "SUCCEEDED"}))
	must(t, b.SetPosition(ctx, "gw-a", Position{"other", 9, "head"}))
	if r, err := a.Release(ctx, "r2"); err != nil || r.Status != StatusDeploying {
		t.Error("org-b changed org-a:", r, err)
	}
	if pos, err := a.Position(ctx, "gw-a"); err != nil || pos.Epoch != "ep" {
		t.Error("org-b changed org-a:", pos, err)
	}
	must(t, a.Close())
	a = open(t, db) // both chains are complete
	_, err := a.Postgres.Organisation(ctx, "org-b")
	must(t, err)
}

// AT-001, with raw SQL as the server's database user.
func TestRowLevelSecurity(t *testing.T) {
	db, a, b := two(t)
	fill(t, a)
	fill(t, b)
	must(t, a.Close())
	c := connectAs(t, db.Server)
	count := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, table string) (n int) {
		t.Helper()
		must(t, q.QueryRow(ctx, "select count(*) from "+table).Scan(&n))
		return n
	}
	tables := map[string]int{"releases": 3, "gateways": 1, "audit_events": 8, "organisations": 1}
	in := func(org string, do func(pgx.Tx)) {
		t.Helper()
		tx, err := c.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, setTenant, org)
		must(t, err)
		do(tx)
		must(t, tx.Rollback(ctx))
	}
	for table, n := range tables {
		if got := count(c, table); got != 0 {
			t.Errorf("%s: %d rows without an organisation", table, got)
		}
		for org, want := range map[string]int{"org-a": n, "org-b": n, "org-c": 0, "": 0, "org-a' or 'a'='a": 0} {
			in(org, func(tx pgx.Tx) {
				if got := count(tx, table); got != want {
					t.Errorf("%s: %q sees %d rows, want %d", table, org, got, want)
				}
			})
		}
		if got := count(c, table); got != 0 {
			t.Errorf("%s: the organisation stayed after the transaction", table)
		}
	}
	for _, q := range []string{
		"insert into gateways (tenant_id, id, epoch, seq, head) values ('org-b', 'x', 'e', 1, 'h')",
		"insert into audit_events (tenant_id, seq, time, prev, data, hash) values ('org-b', 99, now(), '', '{}', '')",
		"update gateways set tenant_id = 'org-b'",
		"update gateways set tenant_id = tenant_id", "update gateways set id = id",
		"update releases set request = '{}'",
		"update audit_events set hash = ''",
		"delete from releases", "delete from audit_events", "truncate gateways",
		"insert into organisations (id) values ('org-c')", "update schema_migrations set sha256 = ''",
		"alter table releases disable row level security", "alter table audit_events disable trigger all",
		"create table ucg.x ()", "drop table gateways",
	} {
		in("org-a", func(tx pgx.Tx) {
			if _, err := tx.Exec(ctx, q); err == nil {
				t.Error("accepted:", q)
			}
		})
	}
	in("org-a", func(tx pgx.Tx) {
		tag, err := tx.Exec(ctx, "update gateways set epoch = 'x' where id = 'gw-a'")
		if err != nil || tag.RowsAffected() != 1 {
			t.Error(tag, err)
		}
	})
}

// The store must not leave an organisation behind on the shared connection.
func TestOrganisationEndsWithTheTransaction(t *testing.T) {
	o := open(t, database(t))
	fill(t, o)
	if _, err := o.Release(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := o.conn.QueryRow(ctx, "select count(*) from releases").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestMigrateTakesExtraRightsAway(t *testing.T) {
	db := database(t)
	must(t, storetest.Exec(db.Owner, "grant delete on ucg.releases to "+storetest.ServerUser))
	if _, err := start(db); !errors.Is(err, ErrPowerful) {
		t.Fatal(err)
	}
	err := Migrate(ctx, db.Owner, storetest.ServerUser, "org-a")
	for n := 0; errors.Is(err, ErrLocked) && n < 100; n++ { // PostgreSQL frees the lock a moment after the connection ended
		time.Sleep(50 * time.Millisecond)
		err = Migrate(ctx, db.Owner, storetest.ServerUser, "org-a")
	}
	must(t, err)
	open(t, db)
}

func TestOrganisationWithoutChain(t *testing.T) {
	db, a, _ := two(t)
	must(t, storetest.Exec(db.Admin, "insert into ucg.organisations (id) values ('org-c')"))
	if _, err := a.Postgres.Organisation(ctx, "org-c"); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
}

// A new table with a forgotten protection fails here, and stops the server.
func TestEveryTableIsProtected(t *testing.T) {
	db := database(t)
	rows, err := connectAs(t, db.Admin).Query(ctx, `select c.relname || ' ' || c.relrowsecurity || ' ' || c.relforcerowsecurity || ' ' ||
		exists (select from pg_attribute where attrelid = c.oid and attname = 'tenant_id' and attnotnull)
		from pg_class c where relnamespace = 'ucg'::regnamespace and relkind in ('r', 'p', 'v', 'm') order by 1`)
	must(t, err)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	want := []string{"audit_events true true true", "connection_checks true true true", "connections true true true", "copies true true true", "evidence true true true", "evidence_files true true true", "gateways true true true",
		"members true true true", "messages true true true",
		"organisations true false false", // the owner lists it; the server user sees one row
		"releases true true true",
		"schema_migrations false false false", // no data of an organisation
		"sessions true true true", "webhook_secrets true true true"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	for name, q := range map[string]string{
		"switched off":     "alter table ucg.gateways disable row level security",
		"not forced":       "alter table ucg.gateways no force row level security",
		"organisations":    "alter table ucg.organisations disable row level security",
		"new table":        "create table ucg.forgotten (tenant_id text)",
		"second policy":    "create policy more on ucg.releases using (true)",
		"policy removed":   "drop policy organisation on ucg.releases",
		"view":             "create view ucg.all_releases as select * from ucg.releases",
		"definer function": "create function ucg.f() returns int security definer language sql as 'select 1'",
		"trigger disabled": "alter table ucg.audit_events disable trigger audit_events_are_final",
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			must(t, storetest.Exec(db.Admin, q))
			if _, err := start(db); !errors.Is(err, ErrUnprotected) {
				t.Fatal(err)
			}
		})
	}
}

func TestTooPowerfulUser(t *testing.T) {
	db := database(t)
	for name, address := range map[string]string{"superuser": db.Admin, "owner": db.Owner} {
		if _, err := Open(ctx, address); !errors.Is(err, ErrPowerful) {
			t.Error(name, err)
		}
	}
	// Each case has its own user, because users are shared by all test databases.
	for name, q := range map[string]string{
		"bypass":               "alter role USER bypassrls",
		"can create users":     "alter role USER createrole",
		"member of owner":      "grant ucg_test_owner to USER",
		"member, not inherit":  "alter role USER noinherit; grant ucg_test_owner to USER",
		"can delete":           "grant delete on ucg.releases to USER",
		"can delete anything":  "grant pg_write_all_data to USER",
		"can edit members":     "grant update (role) on ucg.members to USER",
		"can edit evidence":    "grant update (facts) on ucg.evidence to USER",
		"can delete evidence":  "grant delete on ucg.evidence to USER",
		"can edit sessions":    "grant update (subject) on ucg.sessions to USER",
		"can change events":    "grant update (hash) on ucg.audit_events to USER",
		"can add organisation": "grant insert on ucg.organisations to USER",
		"can create tables":    "grant create on schema ucg to USER",
		"can run programs":     "grant pg_execute_server_program to USER",
		"another identity":     "grant usage on schema ucg to pg_monitor; grant select on ucg.schema_migrations to pg_monitor; grant pg_monitor to USER; alter role USER set role = pg_monitor",
		"rights of everyone":   "grant truncate on ucg.gateways to public",
	} {
		t.Run(name, func(t *testing.T) {
			db := empty(t)
			user := "u" + db.Admin[strings.Index(db.Admin, "ucg_tmp_")+4:strings.Index(db.Admin, "?")]
			must(t, storetest.Exec(db.Admin, "create role "+user+" login"))
			t.Cleanup(func() { storetest.Exec(db.Admin, "drop owned by "+user+"; drop role "+user) })
			must(t, Migrate(ctx, db.Owner, user, "org-a"))
			address := strings.Replace(db.Server, storetest.ServerUser, user, 1)
			p, err := Open(ctx, address)
			must(t, err)
			must(t, p.Close())
			must(t, storetest.Exec(db.Admin, strings.ReplaceAll(q, "USER", user)))
			if p, err := Open(ctx, address); !errors.Is(err, ErrPowerful) {
				if err == nil {
					p.Close()
				}
				t.Fatal(err)
			}
		})
	}
	if err := Migrate(ctx, db.Owner, "ucg_test_owner", "org-a"); !errors.Is(err, ErrPowerful) {
		t.Error("one user for both:", err)
	}
}

func TestOrganisationList(t *testing.T) {
	db, a, _ := two(t) // org-b was added; a server may run while one is added
	must(t, AddOrganisation(ctx, db.Owner, "org-c"))
	if l, err := Organisations(ctx, db.Owner); err != nil || !reflect.DeepEqual(l, []string{"org-a", "org-b", "org-c"}) {
		t.Fatal(l, err)
	}
	for _, bad := range []string{"org-a", "", "Org", "a b", "x'"} {
		if err := AddOrganisation(ctx, db.Owner, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := a.Postgres.Organisation(ctx, "org-d"); !errors.Is(err, ErrNoOrganisation) {
		t.Error(err)
	}
	must(t, a.Close())
	if err := Migrate(ctx, db.Owner, storetest.ServerUser, "org-d"); !errors.Is(err, ErrNoOrganisation) {
		t.Error("migrate with an unknown organisation:", err)
	}
	if err := AddOrganisation(ctx, db.Server, "org-e"); err == nil {
		t.Error("the server's user added an organisation")
	}
}

// Damage in one organisation does not stop the others, and is not hidden by them.
func TestChainsAreSeparate(t *testing.T) {
	db, a, b := two(t)
	fill(t, a)
	fill(t, b)
	must(t, storetest.Exec(db.Admin, "alter table ucg.audit_events disable trigger all; delete from ucg.audit_events where seq = 8 and tenant_id = 'org-b'; alter table ucg.audit_events enable trigger all"))
	if err := b.AddRelease(ctx, sample("r4")); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	must(t, a.AddRelease(ctx, sample("r4")))
	must(t, a.Close())
	a = open(t, db)
	if _, err := a.Postgres.Organisation(ctx, "org-b"); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	must(t, a.Close())

	// All records of org-a are presented as those of org-b.
	must(t, storetest.Exec(db.Admin, `alter table ucg.audit_events disable trigger all; delete from ucg.releases where tenant_id = 'org-b'; delete from ucg.gateways where tenant_id = 'org-b'; delete from ucg.audit_events where tenant_id = 'org-b';
		insert into ucg.audit_events select seq, time, prev, data, hash, 'org-b' from ucg.audit_events; insert into ucg.gateways select id, epoch, seq, head, 'org-b' from ucg.gateways;
		alter table ucg.releases disable trigger all; update ucg.releases set tenant_id = 'org-b'; alter table ucg.releases enable trigger all; alter table ucg.audit_events enable trigger all`))
	p, err := Open(ctx, db.Server)
	must(t, err)
	defer p.Close()
	if _, err := p.Organisation(ctx, "org-b"); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
}

func TestReconnectForEveryOrganisation(t *testing.T) {
	db, a, b := two(t)
	fill(t, a)
	disconnect(t, db)
	must(t, b.AddRelease(ctx, sample("r1")))
	disconnect(t, db)
	must(t, storetest.Exec(db.Admin, "alter table ucg.audit_events disable trigger all; delete from ucg.audit_events where seq = 8 and tenant_id = 'org-a'; alter table ucg.audit_events enable trigger all"))
	must(t, b.AddRelease(ctx, sample("r2"))) // reconnects
	if _, err := a.Release(ctx, "r1"); !errors.Is(err, ErrCorrupt) {
		t.Fatal("org-a was not checked after another organisation reconnected:", err)
	}
}

// Records that were written by the code of task 1.1 (AT-016).
func TestUpgradeFromOneOrganisation(t *testing.T) {
	db := empty(t)
	first, err := migrations.ReadFile("migrations/0001_releases.sql")
	must(t, err)
	records, err := os.ReadFile("testdata/records-1.1.sql")
	must(t, err)
	must(t, storetest.Exec(db.Owner, `create schema ucg; set search_path = ucg;
		create table schema_migrations (version integer primary key, name text not null, sha256 text not null, applied timestamptz not null default now());`+string(first)+string(records)))
	must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
	o := open(t, db) // checks every record
	for id, status := range map[string]string{"r1": StatusFailed, "r2": StatusDeploying, "r3": StatusPending} {
		if r, err := o.Release(ctx, id); err != nil || r.Status != status || r.IdempotencyKey != "job-"+id {
			t.Error(id, r, err)
		}
	}
	if o.seq != 8 { // the 7 old events and the one that names the organisation
		t.Error(o.seq)
	}
	r3, err := o.Release(ctx, "r3")
	must(t, err)
	must(t, o.AddGrant(ctx, r3, sampleGrant("g3")))
}

// A superuser sees every row, so a new chain must not continue the chain of another organisation.
func TestAddOrganisationAsSuperuser(t *testing.T) {
	db := database(t)
	o := open(t, db)
	fill(t, o)
	must(t, AddOrganisation(ctx, db.Admin, "org-b"))
	b, err := o.Postgres.Organisation(ctx, "org-b")
	must(t, err)
	must(t, b.AddRelease(ctx, sample("r1")))
}

// Even without row-level security, a release cannot point to an event of another organisation.
func TestReferencesStayInTheOrganisation(t *testing.T) {
	db, a, _ := two(t)
	fill(t, a)
	err := storetest.Exec(db.Admin, "update ucg.releases set tenant_id = 'org-b' where id = 'r3'")
	if err == nil || !strings.Contains(err.Error(), "foreign key") {
		t.Fatal(err)
	}
}
