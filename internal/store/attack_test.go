package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/store/storetest"
)

// noOrganisationLeft fails when the shared connection still sees rows.
func noOrganisationLeft(t *testing.T, p *Postgres) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil || p.conn.IsClosed() {
		return
	}
	var n int
	must(t, p.conn.QueryRow(ctx, "select (select count(*) from releases) + (select count(*) from audit_events)").Scan(&n))
	if n != 0 {
		t.Error("the connection still belongs to an organisation:", n)
	}
}

// 20 callers on two organisations, with refused changes, callers that go away
// and lost connections in between.
func TestAttackManyAtOnce(t *testing.T) {
	db, a, b := two(t)
	orgs := map[string]*Organisation{"org-a": a, "org-b": b}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	var wg sync.WaitGroup
	for i := range 20 {
		name := "org-a"
		if i%2 == 1 {
			name = "org-b"
		}
		o := orgs[name]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 4 {
				id := fmt.Sprintf("r%d-%d", i/2, j) // the same identifiers in both
				r := sample(id)
				r.Request.Project = name
				err := o.AddRelease(gone, r)
				if err != nil && !errors.Is(err, ErrUnsure) && !strings.Contains(err.Error(), "conn") && !strings.Contains(err.Error(), "broken pipe") && !strings.Contains(err.Error(), "57P01") {
					t.Error(name, id, err)
				}
				_ = o.AddRelease(ctx, r) // repeated
				got, err := o.Release(ctx, id)
				if err == nil && got.Request.Project != name {
					t.Error(name, "read a release of", got.Request.Project)
				}
				if i == 0 {
					_ = storetest.Exec(db.Admin, "select pg_terminate_backend(pid, 5000) from pg_stat_activity where application_name = 'ucg-server' and datname = current_database()")
				}
			}
		}()
	}
	wg.Wait()
	for name, o := range orgs {
		list, err := o.Open(ctx, "gw-a", now.Add(-time.Hour), now)
		must(t, err)
		for _, r := range list {
			if r.Request.Project != name {
				t.Error(name, "lists a release of", r.Request.Project)
			}
		}
	}
	noOrganisationLeft(t, a.Postgres)
	must(t, a.Close())
	a = open(t, db) // both chains are whole
	_, err := a.Postgres.Organisation(ctx, "org-b")
	must(t, err)
}

// A statement that runs out of time must not hand its organisation to the next.
func TestAttackTimeoutDuringStatement(t *testing.T) {
	db, a, b := two(t)
	fill(t, a)
	blocker := connectAs(t, db.Admin)
	tx, err := blocker.Begin(ctx)
	must(t, err)
	_, err = tx.Exec(ctx, "lock table ucg.releases")
	must(t, err)
	a.timeout = 200 * time.Millisecond // shared by both
	if _, err := a.Release(ctx, "r1"); err == nil {
		t.Fatal("no timeout")
	}
	must(t, tx.Rollback(ctx))
	a.timeout = timeout
	_, err = b.Release(ctx, "r1")
	for range 100 { // refused, rightly, until PostgreSQL has ended the old statement
		if !errors.Is(err, ErrLocked) {
			break
		}
		time.Sleep(50 * time.Millisecond)
		_, err = b.Release(ctx, "r1")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := a.Release(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	noOrganisationLeft(t, a.Postgres)
}

// Both organisations have an unsure commit; each is decided by its own chain.
func TestAttackBothUnsure(t *testing.T) {
	_, a, b := two(t)
	lost := func(saved bool) func(context.Context, pgx.Tx) error {
		return func(ctx context.Context, tx pgx.Tx) error {
			if saved {
				must(t, tx.Commit(ctx))
			}
			return errors.New("connection lost")
		}
	}
	a.commit = lost(true)
	if err := a.AddRelease(ctx, sample("r1")); !errors.Is(err, ErrUnsure) {
		t.Fatal(err)
	}
	a.commit = lost(false)
	if err := b.AddRelease(ctx, sample("r1")); !errors.Is(err, ErrUnsure) {
		t.Fatal(err)
	}
	a.commit = commit
	must(t, b.AddRelease(ctx, sample("r2")))
	must(t, a.AddRelease(ctx, sample("r2")))
	if _, err := a.Release(ctx, "r1"); err != nil {
		t.Error("the saved change is lost:", err)
	}
	if _, err := b.Release(ctx, "r1"); !errors.Is(err, ErrNotFound) {
		t.Error("the change that was not saved:", err)
	}
}

func TestAttackAddAtOnceWhileServing(t *testing.T) {
	db := database(t)
	a := open(t, db)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- AddOrganisation(ctx, db.Owner, "org-b")
			if err := a.AddRelease(ctx, sample(fmt.Sprint("r", i))); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	added := 0
	for range 8 {
		if err := <-errs; err == nil {
			added++
		} else if !strings.Contains(err.Error(), "exists already") {
			t.Error(err)
		}
	}
	b, err := a.Postgres.Organisation(ctx, "org-b")
	must(t, err)
	if added != 1 || b.seq != 1 {
		t.Fatal("added", added, "times,", b.seq, "events")
	}
}

// The upgrade from 1.1 stops at its last step: nothing of it may remain.
func TestAttackUpgradeStopsHalfway(t *testing.T) {
	db := empty(t)
	first, err := migrations.ReadFile("migrations/0001_releases.sql")
	must(t, err)
	records, err := os.ReadFile("testdata/records-1.1.sql")
	must(t, err)
	must(t, storetest.Exec(db.Owner, `create schema ucg; set search_path = ucg;
		create table schema_migrations (version integer primary key, name text not null, sha256 text not null, applied timestamptz not null default now());`+string(first)+string(records)+`
		create function stop() returns trigger language plpgsql as $$ begin raise exception 'stop'; end $$;
		create trigger stop before insert on audit_events for each row execute function stop()`))
	if err := Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"); err == nil {
		t.Fatal("no error")
	}
	must(t, storetest.Exec(db.Admin, `do $$ begin
		if to_regclass('ucg.organisations') is not null or (select count(*) from ucg.schema_migrations) > 1
			or exists (select from pg_attribute where attrelid = 'ucg.releases'::regclass and attname = 'tenant_id')
		then raise exception 'half a migration remains'; end if; end $$; drop trigger stop on ucg.audit_events`))
	must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
	o := open(t, db) // the records of 1.1 are all there
	if o.seq != 8 {
		t.Error(o.seq)
	}
}

// A policy that lets every organisation see everything is no protection.
func TestAttackOpenedPolicy(t *testing.T) {
	for _, table := range []string{"audit_events", "releases", "gateways", "organisations"} {
		t.Run(table, func(t *testing.T) {
			db := database(t)
			must(t, storetest.Exec(db.Admin, "alter policy organisation on ucg."+table+" using (true)"))
			if o, err := start(db); !errors.Is(err, ErrUnprotected) {
				if err == nil {
					o.Close()
				}
				t.Error("the server started:", err)
			}
		})
	}
}

// More rights than migrate gives (docs/database.md), and a user that can copy
// the whole database server.
func TestAttackMorePowerfulUsers(t *testing.T) {
	for name, q := range map[string]string{
		"replication":       "alter role USER replication",
		"change any column": "grant update on ucg.releases to USER",
		"change requests":   "grant update (request, decision) on ucg.releases to USER",
	} {
		t.Run(name, func(t *testing.T) {
			db := empty(t)
			user := "u" + db.Admin[strings.Index(db.Admin, "ucg_tmp_")+8:strings.Index(db.Admin, "?")]
			must(t, storetest.Exec(db.Admin, "create role "+user+" login"))
			t.Cleanup(func() { storetest.Exec(db.Admin, "drop owned by "+user+"; drop role "+user) })
			must(t, Migrate(ctx, db.Owner, user, "org-a"))
			must(t, storetest.Exec(db.Admin, strings.ReplaceAll(q, "USER", user)))
			p, err := Open(ctx, strings.Replace(db.Server, storetest.ServerUser, user, 1))
			if err == nil {
				p.Close()
			}
			if !errors.Is(err, ErrPowerful) {
				t.Error("the server started:", err)
			}
		})
	}
}
