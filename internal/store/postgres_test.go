package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/grant"
	"guardian/internal/policy"
	"guardian/internal/store/storetest"
)

var ctx = context.Background()

// database makes a database with the current structure and organisation org-a.
func database(t *testing.T) storetest.Database {
	t.Helper()
	db := empty(t)
	must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
	return db
}

func empty(t *testing.T) storetest.Database {
	t.Helper()
	db, err := storetest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Remove)
	return db
}

// start opens organisation org-a, as the server does.
func start(db storetest.Database) (*Organisation, error) {
	p, err := Open(ctx, db.Server)
	if err != nil {
		return nil, err
	}
	o, err := p.Organisation(ctx, "org-a")
	if err != nil {
		p.Close()
		return nil, err
	}
	return o, nil
}

func open(t *testing.T, db storetest.Database) *Organisation {
	t.Helper()
	o, err := start(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close() })
	return o
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var now = time.Now().UTC().Truncate(time.Microsecond)

func sample(id string) *Release {
	return &Release{ID: id, KeyID: "k1", Level: 1, Gateway: "gw-a", Created: now, Status: StatusPending, IdempotencyKey: "job-" + id, BodyHash: "h",
		Request:  ReleaseRequest{Project: "payments", Environment: "production", Artifact: "a", Params: map[string]string{"z": "<é\x00>", "a": "2"}},
		Decision: policy.Decision{Allow: true, Reasons: []string{"b", "a"}, Version: "v"}}
}

func sampleGrant(id string) Grant {
	return Grant{ID: id, Epoch: "ep", Expires: now.Add(time.Minute), Envelope: grant.Envelope{PayloadType: "t", Payload: []byte("p"), KeyID: "k", Signature: []byte("s")}}
}

// fill makes three releases: finished, being deployed, and waiting.
func fill(t *testing.T, p *Organisation) {
	t.Helper()
	for _, id := range []string{"r1", "r2", "r3"} {
		must(t, p.AddRelease(ctx, sample(id)))
	}
	must(t, p.SetPosition(ctx, "gw-a", Position{"ep", 3, "head"}))
	must(t, p.AddGrant(ctx, sample("r1"), sampleGrant("g1")))
	must(t, p.AddGrant(ctx, sample("r2"), sampleGrant("g2")))
	must(t, p.AddResult(ctx, "gw-a", Result{RequestID: "r1", GrantID: "g1", State: "FAILED", Reason: "why \x00 not"}))
}

func TestRecordsSurviveReopen(t *testing.T) {
	db := database(t)
	p := open(t, db)
	fill(t, p)
	must(t, p.Close())
	p = open(t, db)

	want := sample("r2")
	want.Status = StatusDeploying
	g := sampleGrant("g2")
	want.Grant = &g
	if got, err := p.Release(ctx, "r2"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
	if r, err := p.Repeated(ctx, "k1", "job-r1"); err != nil || r.ID != "r1" || r.Status != StatusFailed || r.BodyHash != "h" {
		t.Fatal(r, err)
	}
	if _, err := p.Repeated(ctx, "k2", "job-r1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("another key sees the release:", err)
	}
	if pos, err := p.Position(ctx, "gw-a"); err != nil || pos != (Position{"ep", 3, "head"}) {
		t.Fatal(pos, err)
	}
	if pos, err := p.Position(ctx, "gw-b"); err != nil || pos != (Position{}) {
		t.Fatal(pos, err)
	}
	l, err := p.Open(ctx, "gw-a", now)
	if err != nil || len(l) != 2 || l[0].ID != "r2" || l[1].ID != "r3" {
		t.Fatal(l, err)
	}
	if l, err = p.Open(ctx, "gw-a", now.Add(time.Hour)); err != nil || len(l) != 1 || l[0].Status != StatusPending {
		t.Fatal("a grant that expired is still open:", l, err)
	}
	for at, want := range map[time.Time]string{now: "r3 r2", now.Add(time.Hour): "r3"} { // newest first
		list, err := p.Unfinished(ctx, sample("r2").KeyID, at)
		got := ""
		for _, r := range list {
			got += " " + r.ID
		}
		if err != nil || strings.TrimSpace(got) != want {
			t.Error(got, at, err)
		}
	}
	if list, err := p.Unfinished(ctx, "another", now); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
}

func TestEachStepHappensOnce(t *testing.T) {
	p := open(t, database(t))
	fill(t, p)
	denied := sample("r4")
	denied.Status = StatusDenied
	must(t, p.AddRelease(ctx, denied))
	again := sample("r5")
	again.IdempotencyKey = "job-r1"
	before := p.seq
	for name, err := range map[string]error{
		"second grant":              p.AddGrant(ctx, sample("r2"), sampleGrant("g3")),
		"grant id used twice":       p.AddGrant(ctx, sample("r3"), sampleGrant("g1")),
		"grant for denied":          p.AddGrant(ctx, denied, sampleGrant("g4")),
		"grant for nothing":         p.AddGrant(ctx, sample("r9"), sampleGrant("g5")),
		"second result":             p.AddResult(ctx, "gw-a", Result{RequestID: "r1", GrantID: "g1", State: "SUCCEEDED"}),
		"result of other gateway":   p.AddResult(ctx, "gw-b", Result{RequestID: "r2", GrantID: "g2", State: "SUCCEEDED"}),
		"result with other grant":   p.AddResult(ctx, "gw-a", Result{RequestID: "r2", GrantID: "g1", State: "SUCCEEDED"}),
		"result before the grant":   p.AddResult(ctx, "gw-a", Result{RequestID: "r3", State: "SUCCEEDED"}),
		"idempotency key repeated":  p.AddRelease(ctx, again),
		"identifier used once more": p.AddRelease(ctx, sample("r1")),
	} {
		if err == nil {
			t.Error("accepted:", name)
		}
	}
	if p.seq != before {
		t.Error("a refused change left an audit event")
	}
	must(t, p.AddRelease(ctx, sample("r6"))) // the store still works
}

func TestOneServerForEachDatabase(t *testing.T) {
	db := database(t)
	p := open(t, db)
	if _, err := start(db); !errors.Is(err, ErrLocked) {
		t.Fatal(err)
	}
	must(t, p.Close())
	open(t, db)
}

// slowEnd is a connection whose end PostgreSQL does not notice yet.
type slowEnd struct{ net.Conn }

func (slowEnd) Close() error { return nil }
func (c slowEnd) Write(b []byte) (int, error) {
	if len(b) == 5 && b[0] == 'X' { // the message that ends a connection
		return 5, nil
	}
	return c.Conn.Write(b)
}

// A stopped server gives the lock back itself, so that the next one can start at once.
func TestRestartAtOnce(t *testing.T) {
	db := database(t)
	p, err := Open(ctx, db.Server)
	must(t, err)
	must(t, p.Close())
	p.cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, address)
		if err == nil {
			t.Cleanup(func() { c.Close() })
		}
		return slowEnd{c}, err
	}
	p.conn, err = p.connect(ctx)
	must(t, err)
	if _, err := Open(ctx, db.Server); !errors.Is(err, ErrLocked) {
		t.Fatal("control:", err)
	}
	must(t, p.Close())
	next, err := Open(ctx, db.Server)
	must(t, err)
	must(t, next.Close())
}

func disconnect(t *testing.T, db storetest.Database) {
	t.Helper()
	must(t, storetest.Exec(db.Admin, "select pg_terminate_backend(pid, 5000) from pg_stat_activity where application_name = 'ucg-server' and datname = current_database()"))
}

func TestReconnect(t *testing.T) {
	db := database(t)
	p := open(t, db)
	fill(t, p)
	disconnect(t, db)
	must(t, p.AddRelease(ctx, sample("r4")))
	if _, err := start(db); !errors.Is(err, ErrLocked) {
		t.Fatal("the lock was lost:", err)
	}

	// Another server worked in between: this one must not continue.
	disconnect(t, db)
	other := open(t, db)
	if err := p.AddRelease(ctx, sample("r5")); !errors.Is(err, ErrLocked) {
		t.Fatal(err)
	}
	must(t, other.AddRelease(ctx, sample("r6")))
	must(t, other.Close())
	for range 2 {
		if err := p.AddRelease(ctx, sample("r7")); !errors.Is(err, ErrCorrupt) {
			t.Fatal(err)
		}
	}
}

// When the connection is lost during commit, the change may or may not be saved.
func TestUnsureCommit(t *testing.T) {
	for name, saved := range map[string]bool{"saved": true, "not saved": false} {
		t.Run(name, func(t *testing.T) {
			p := open(t, database(t))
			fill(t, p)
			p.commit = func(ctx context.Context, tx pgx.Tx) error {
				if saved {
					must(t, tx.Commit(ctx))
				}
				return errors.New("connection lost")
			}
			if err := p.AddRelease(ctx, sample("r4")); !errors.Is(err, ErrUnsure) {
				t.Fatal(err)
			}
			p.commit = commit
			if _, err := p.Release(ctx, "r4"); saved != (err == nil) || !saved && !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
			must(t, p.AddRelease(ctx, sample("r5")))
		})
	}
}

func TestAuditEventsAreFinal(t *testing.T) {
	db := database(t)
	fill(t, open(t, db))
	for _, q := range []string{"update ucg.audit_events set hash = ''", "delete from ucg.audit_events", "truncate ucg.audit_events cascade"} {
		if err := storetest.Exec(db.Admin, q); err == nil || !strings.Contains(err.Error(), "cannot be changed") {
			t.Error(q, err)
		}
	}
}

func TestEditedDatabaseIsNoticed(t *testing.T) {
	free := "alter table ucg.audit_events disable trigger all; "
	for name, q := range map[string]string{
		"event data":      free + `update ucg.audit_events set data = replace(data::text, 'payments', 'paymentz')::json where seq = 2`,
		"event time":      free + `update ucg.audit_events set time = time + interval '1 microsecond' where seq = 2`,
		"event removed":   free + `delete from ucg.audit_events where seq = 5`,
		"last removed":    free + `delete from ucg.audit_events where seq = 8`,
		"release status":  `update ucg.releases set status = 'succeeded' where id = 'r2'`,
		"release request": `update ucg.releases set request = replace(request::text, 'production', 'trial')::json where id = 'r3'`,
		"release removed": `delete from ucg.releases where id = 'r1'`,
		"release added":   `insert into ucg.releases select 'r9', 5, pipeline_key_id, 'x', body_sha256, assurance_level, request, decision, gateway, created, status, reason, null, null, null, null, tenant_id from ucg.releases where id = 'r3'`,
		"position":        `update ucg.gateways set seq = 1`,
		"position lost":   `delete from ucg.gateways`,
		"position added":  `insert into ucg.gateways (tenant_id, id, epoch, seq, head) values ('org-a', 'gw-z', '', 0, '')`,
		"release key":     `update ucg.releases set idempotency_key = 'other' where id = 'r3'`,
		"release body":    `update ucg.releases set body_sha256 = 'other' where id = 'r3'`,
		"grant epoch":     `update ucg.releases set grant_epoch = 'other' where id = 'r2'`,
		"grant life":      `update ucg.releases set grant_expires = grant_expires + interval '1 year' where id = 'r2'`,
		"grant text":      `update ucg.releases set grant_envelope = replace(grant_envelope::text, '"k"', '"x"')::json where id = 'r2'`,
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			p := open(t, db)
			fill(t, p)
			must(t, p.Close())
			must(t, storetest.Exec(db.Admin, q+"; alter table ucg.audit_events enable trigger all"))
			if p, err := start(db); !errors.Is(err, ErrCorrupt) {
				if err == nil {
					p.Close()
				}
				t.Fatal(err)
			}
		})
	}
}

// Someone with access to the database turns a refusal into a permission while
// the server runs.
func TestNoGrantForEditedRelease(t *testing.T) {
	db := database(t)
	p := open(t, db)
	r := sample("r1")
	r.Status, r.Decision.Allow = StatusDenied, false
	must(t, p.AddRelease(ctx, r))
	must(t, p.AddRelease(ctx, sample("r2")))
	must(t, storetest.Exec(db.Admin, `update ucg.releases set status = 'pending' where id = 'r1';
		update ucg.releases set request = replace(request::text, 'production', 'trial')::json where id = 'r2'`))
	l, err := p.Open(ctx, "gw-a", now)
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	for _, r := range l {
		if err := p.AddGrant(ctx, r, sampleGrant("g-"+r.ID)); !errors.Is(err, ErrCorrupt) {
			t.Error(r.ID, err)
		}
	}
}

func TestMigrations(t *testing.T) {
	for name, q := range map[string]string{
		"edited": "update ucg.schema_migrations set sha256 = 'x' where version = 1",
		"newer":  "insert into ucg.schema_migrations values (99, '0099_future.sql', 'x')",
		"older":  "delete from ucg.schema_migrations where version = 2",
		"gap":    "delete from ucg.schema_migrations where version = 1",
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a")) // again changes nothing
			must(t, open(t, db).Close())
			must(t, storetest.Exec(db.Admin, q))
			if _, err := start(db); !errors.Is(err, ErrMigration) {
				t.Fatal("server:", err)
			}
			if err := Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"); err == nil || name == "newer" && !strings.Contains(err.Error(), "newer version") {
				t.Fatal("migrate accepted it")
			}
		})
	}
	t.Run("never run", func(t *testing.T) {
		if _, err := start(empty(t)); !errors.Is(err, ErrMigration) {
			t.Fatal(err)
		}
	})
	t.Run("not while a server runs", func(t *testing.T) {
		db := database(t)
		open(t, db)
		if err := Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"); !errors.Is(err, ErrLocked) {
			t.Fatal(err)
		}
	})
	t.Run("a failed migration leaves nothing", func(t *testing.T) {
		db := database(t)
		o := open(t, db)
		fill(t, o)
		must(t, o.Close())
		c := connectAs(t, db.Owner)
		files := fstest.MapFS{"migrations/0016_bad.sql": {Data: []byte("create table half (); select 1/0")}}
		for _, f := range []string{"migrations/0001_releases.sql", "migrations/0002_organisations.sql", "migrations/0003_complete_audit.sql", "migrations/0004_sessions.sql", "migrations/0005_members.sql", "migrations/0006_expired.sql", "migrations/0007_identity.sql", "migrations/0008_policy_history.sql", "migrations/0009_approvals.sql", "migrations/0010_connections.sql", "migrations/0011_copies.sql", "migrations/0012_messages.sql", "migrations/0013_cross_check.sql", "migrations/0014_ended.sql", "migrations/0015_evidence.sql"} {
			b, err := migrations.ReadFile(f)
			must(t, err)
			files[f] = &fstest.MapFile{Data: b}
		}
		if err := migrate(ctx, c, files, "org-a"); err == nil {
			t.Fatal("no error")
		}
		files["migrations/0016_bad.sql"].Data = []byte("create table half ()") // it would exist already
		must(t, migrate(ctx, c, files, "org-a"))
	})
}

func connectAs(t *testing.T, address string) *pgx.Conn {
	t.Helper()
	cfg, err := parse(address)
	must(t, err)
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(func() { c.Close(ctx) })
	return c
}

func TestAddress(t *testing.T) {
	for address, ok := range map[string]bool{
		"postgres:///ucg?host=/run/postgresql":                      true,
		"postgres://ucg@localhost/ucg":                              true,
		"postgres://ucg@127.0.0.1/ucg?sslmode=disable":              true,
		"postgres://ucg@db.example.tn/ucg?sslmode=verify-full":      true,
		"postgres://ucg@db.example.tn/ucg":                          false,
		"postgres://ucg@db.example.tn/ucg?sslmode=disable":          false,
		"postgres://ucg@db.example.tn/ucg?sslmode=require":          false,
		"postgres://ucg@localhost,db.example.tn/ucg?sslmode=prefer": false,
	} {
		if _, err := parse(address); (err == nil) != ok {
			t.Error(address, err)
		}
	}
	for _, bad := range []string{"postgres://ucg:pa55word@localhost:port/ucg", "postgres://ucg:pa55word@db.example.tn/ucg", "postgres://ucg:pa55word@127.0.0.1:1/ucg", "host=localhost password=pa55word port=x"} {
		if _, err := Open(ctx, bad); err == nil || strings.Contains(err.Error(), "pa55word") {
			t.Error("password in the error, or no error:", err)
		}
	}
}

func TestUnusualText(t *testing.T) {
	p := open(t, database(t))
	fill(t, p)
	for _, s := range []string{"\x00", "\xff", "r1\x00"} {
		if _, err := p.Release(ctx, s); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", s, err)
		}
	}
	if r, err := p.Release(ctx, "r1"); err != nil || r.Reason != "why \uFFFD not" {
		t.Fatal(r, err)
	}
}

// A caller that goes away must not break the connection for everyone else.
func TestCallerGoesAway(t *testing.T) {
	p := open(t, database(t))
	conn := p.conn
	gone, cancel := context.WithCancel(ctx)
	cancel()
	must(t, p.AddRelease(gone, sample("r1")))
	if p.conn != conn {
		t.Fatal("the connection was replaced")
	}
}

func TestWritesAreDurable(t *testing.T) {
	db := database(t)
	name := db.Admin[strings.Index(db.Admin, "ucg_tmp_"):strings.Index(db.Admin, "?")]
	must(t, storetest.Exec(db.Admin, "alter database "+name+" set synchronous_commit = off"))
	p := open(t, db) // the server's own setting wins
	must(t, p.Close())
	delete(p.cfg.RuntimeParams, "synchronous_commit")
	if c, err := p.connect(ctx); !errors.Is(err, errDurable) {
		if c != nil {
			closeConn(c)
		}
		t.Fatal("accepted a database that can lose confirmed records:", err)
	}
}

func TestEventsChangedWhileRunning(t *testing.T) {
	db := database(t)
	p := open(t, db)
	fill(t, p)
	must(t, storetest.Exec(db.Admin, "alter table ucg.audit_events disable trigger all; delete from ucg.audit_events where seq = 8"))
	for range 2 {
		if err := p.AddRelease(ctx, sample("r4")); !errors.Is(err, ErrCorrupt) {
			t.Fatal(err)
		}
	}
}

func TestHalfGrantIsImpossible(t *testing.T) {
	db := database(t)
	fill(t, open(t, db))
	for _, q := range []string{"update ucg.releases set status = 'pending' where id = 'r2'", "update ucg.releases set grant_id = null where id = 'r2'", "update ucg.releases set status = 'deploying' where id = 'r3'"} {
		if err := storetest.Exec(db.Admin, q); err == nil {
			t.Error("accepted:", q)
		}
	}
}

// PostgreSQL ends the connection while it works on the commit.
func TestCutDuringCommit(t *testing.T) {
	db := database(t)
	p := open(t, db)
	fill(t, p)
	must(t, storetest.Exec(db.Admin, `create function ucg.cut() returns trigger language plpgsql as $$ begin perform pg_terminate_backend(pg_backend_pid()); return null; end $$;
		create constraint trigger cut after insert on ucg.releases deferrable initially deferred for each row execute function ucg.cut()`))
	if err := p.AddRelease(ctx, sample("r4")); !errors.Is(err, ErrUnsure) {
		t.Fatal(err)
	}
	must(t, storetest.Exec(db.Admin, "drop trigger cut on ucg.releases"))
	if _, err := p.Release(ctx, "r4"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	must(t, p.AddRelease(ctx, sample("r4")))
}

func TestWaitingTooLongKeepsTheConnection(t *testing.T) {
	p := open(t, database(t))
	conn := p.conn
	p.timeout = 20 * time.Millisecond
	p.mu.Lock()
	done := make(chan error)
	go func() { done <- p.AddRelease(ctx, sample("r1")) }()
	time.Sleep(200 * time.Millisecond)
	p.mu.Unlock()
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrUnsure) {
		t.Fatal(err)
	}
	if p.conn != conn || conn.IsClosed() {
		t.Fatal("a healthy connection was closed")
	}
}

// A long list of old releases comes in parts, the oldest first, and gets shorter.
func TestOpenIsLimited(t *testing.T) {
	const most = 1000
	o := open(t, database(t))
	for i := range most + 2 {
		must(t, o.AddRelease(ctx, sample(fmt.Sprint("r", i))))
	}
	l, err := o.Open(ctx, "gw-a", now)
	if err != nil || len(l) != most || l[0].ID != "r0" {
		t.Fatal(len(l), err)
	}
	for _, r := range l[:2] {
		must(t, o.Expire(ctx, r.ID, "late"))
	}
	if l, err = o.Open(ctx, "gw-a", now); err != nil || len(l) != most || l[most-1].ID != fmt.Sprint("r", most+1) {
		t.Fatal(len(l), err)
	}
}

// The database keeps a level above L1 only together with who proved it.
func TestIdentityIsKept(t *testing.T) {
	o := open(t, database(t))
	r := sample("r1")
	r.KeyID, r.Level, r.Identity = "ci:payments-main", 2, &Identity{Pipeline: "payments-main", CISystem: "gitlab", Issuer: "https://gitlab.example", Project: "42", Branch: "main", PipelineFile: "ci.yml", Run: "7", TokenID: "t"}
	must(t, o.AddRelease(ctx, r))
	if got, err := o.Release(ctx, "r1"); err != nil || got.Identity == nil || *got.Identity != *r.Identity {
		t.Fatal(got, err)
	}
	for name, change := range map[string]func(*Release){
		"L2 with a key":              func(r *Release) { r.Level = 2 },
		"a pipeline without a proof": func(r *Release) { r.KeyID = "ci:payments-main" },
		"a key with a proof":         func(r *Release) { r.Identity = &Identity{Pipeline: "a"} },
	} {
		bad := sample("bad")
		change(bad)
		if o.AddRelease(ctx, bad) == nil {
			t.Error("saved:", name)
		}
	}
}
