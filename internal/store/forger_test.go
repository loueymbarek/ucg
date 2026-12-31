package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"guardian/internal/journal"
	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

// forge adds an event with a correct hash, as someone who can write to the
// database could. The server's own checks must see that it is impossible.
func forge(t *testing.T, db storetest.Database, ev any) journal.Entry {
	t.Helper()
	c := connectAs(t, db.Admin)
	var seq uint64
	var head string
	must(t, c.QueryRow(ctx, "select seq, hash from ucg.audit_events where tenant_id = 'org-a' order by seq desc limit 1").Scan(&seq, &head))
	data, err := json.Marshal(ev)
	must(t, err)
	e := journal.Next(seq, head, stamp(), data)
	_, err = c.Exec(ctx, "insert into ucg.audit_events (tenant_id, seq, time, prev, data, hash) values ('org-a', $1, $2, $3, $4, $5)", e.Seq, e.Time, e.Prev, []byte(e.Data), e.Hash)
	must(t, err)
	return e
}

// rewrite replaces one event, and gives it a correct hash of its own.
func rewrite(t *testing.T, db storetest.Database, seq uint64, change func(*journal.Entry)) {
	t.Helper()
	c := connectAs(t, db.Admin)
	e, err := entry(c.QueryRow(ctx, "select seq, time, prev, data, hash from ucg.audit_events where tenant_id = 'org-a' and seq = $1", int64(seq)))
	must(t, err)
	change(&e)
	_, err = c.Exec(ctx, "alter table ucg.audit_events disable trigger all")
	must(t, err)
	_, err = c.Exec(ctx, "update ucg.audit_events set time = $2, data = $3, hash = $4 where tenant_id = 'org-a' and seq = $1", int64(seq), e.Time, []byte(e.Data), e.Hash)
	must(t, err)
	_, err = c.Exec(ctx, "alter table ucg.audit_events enable trigger all")
	must(t, err)
}

func TestForgedEvents(t *testing.T) {
	r, g := sample("r3"), sampleGrant("g9")
	for name, ev := range map[string]any{
		"release twice":        event{Type: "requested", Release: r},
		"result, no grant":     event{Type: "result", Result: &Result{RequestID: "r3", GrantID: "g3", State: "SUCCEEDED"}},
		"revoked, no key":      event{Type: "key_revoked", Revocation: &revocation{KeyID: "k9"}},
		"grant twice":          event{Type: "granted", ID: "r2", GrantID: "g9", Expires: &g.Expires, Envelope: &g.Envelope},
		"something unknown":    event{Type: "odd"},
		"no event":             "text",
		"another organisation": event{Type: "organisation_added", Tenant: "org-b"},
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			p := open(t, db)
			fill(t, p)
			// While the server runs, and as the answer to a commit that it was not sure about.
			e := forge(t, db, ev)
			if _, impossible := ev.(event); impossible && strings.HasPrefix(name, "revoked") {
				p.unsure = &e
				p.drop()
				if _, err := p.Release(ctx, "r1"); !errors.Is(err, ErrCorrupt) {
					t.Error("after an unsure commit:", err)
				}
			} else if err := p.AddRelease(ctx, sample("r4")); !errors.Is(err, ErrCorrupt) {
				t.Error("while it runs:", err)
			}
			// From now on nothing works, also when the event is gone again.
			must(t, storetest.Exec(db.Admin, fmt.Sprintf("alter table ucg.audit_events disable trigger all; delete from ucg.audit_events where seq = %d; alter table ucg.audit_events enable trigger all", e.Seq)))
			if _, err := p.Release(ctx, "r1"); !errors.Is(err, ErrCorrupt) {
				t.Error("it went on:", err)
			}
			must(t, p.Close())
			forge(t, db, ev)
			if o, err := start(db); !errors.Is(err, ErrCorrupt) {
				if err == nil {
					o.Close()
				}
				t.Error("at the start:", err)
			}
		})
	}
}

// apply must refuse each impossible step by itself.
func TestApply(t *testing.T) {
	g := sampleGrant("g1")
	requested := func(id string) event { return event{Type: "requested", Release: sample(id)} }
	granted := func(change func(*event)) event {
		ev := event{Type: "granted", ID: "r1", GrantID: "g1", Epoch: "ep", Expires: &g.Expires, Envelope: &g.Envelope}
		change(&ev)
		return ev
	}
	same := func(*event) {}
	result := func(release, grant string) event {
		return event{Type: "result", Result: &Result{RequestID: release, GrantID: grant, State: "FAILED"}}
	}
	for name, c := range map[string]struct {
		events []event
		ok     bool
	}{
		"good":               {[]event{requested("r1"), granted(same), result("r1", "g1")}, true},
		"request of nothing": {[]event{{Type: "requested"}}, false},
		"request without ID": {[]event{requested("")}, false},
		"request twice":      {[]event{requested("r1"), requested("r1")}, false},
		"grant of nothing":   {[]event{granted(same)}, false},
		"grant twice":        {[]event{requested("r1"), granted(same), granted(same)}, false},
		"grant without text": {[]event{requested("r1"), granted(func(ev *event) { ev.Envelope = nil })}, false},
		"grant without end":  {[]event{requested("r1"), granted(func(ev *event) { ev.Expires = nil })}, false},
		"grant with L3":      {[]event{{Type: "requested", Release: confirmed("r1")}, granted(func(ev *event) { ev.Confirmed = &now })}, true},
		"L3, not confirmed":  {[]event{{Type: "requested", Release: confirmed("r1")}, granted(same)}, false},
		"confirmed, no L3":   {[]event{requested("r1"), granted(func(ev *event) { ev.Confirmed = &now })}, false},
		"no result":          {[]event{{Type: "result"}}, false},
		"result of nothing":  {[]event{result("r1", "g1")}, false},
		"result too early":   {[]event{requested("r1"), result("r1", "g1")}, false},
		"result twice":       {[]event{requested("r1"), granted(same), result("r1", "g1"), result("r1", "g1")}, false},
		"result, other":      {[]event{requested("r1"), granted(same), result("r1", "g2")}, false},
		"expired":            {[]event{requested("r1"), {Type: "expired", ID: "r1", Reason: "late"}}, true},
		"expired, then not":  {[]event{requested("r1"), {Type: "expired", ID: "r1"}, granted(same)}, false},
		"expired, no such":   {[]event{{Type: "expired", ID: "r1"}}, false},
		"expired too late":   {[]event{requested("r1"), granted(same), {Type: "expired", ID: "r1"}}, false},
		"unknown":            {[]event{{Type: "odd"}}, false},
		"approved":           {[]event{waiting("r1"), answered("approved", true), granted(same)}, true},
		"one of two":         {[]event{waiting("r1"), answered("approved", false), granted(same)}, false},
		"approved later":     {[]event{waiting("r1"), answered("approved", false), answered("approved", true), granted(same)}, true},
		"not approved":       {[]event{waiting("r1"), granted(same)}, false},
		"rejected":           {[]event{waiting("r1"), answered("rejected", false), answered("approved", true)}, false},
		"approved, no such":  {[]event{answered("approved", true)}, false},
		"nobody waited":      {[]event{requested("r1"), answered("approved", true)}, false},
		"approved by nobody": {[]event{waiting("r1"), {Type: "approved", ID: "r1"}}, false},
		"waited too long":    {[]event{waiting("r1"), {Type: "expired", ID: "r1"}, answered("approved", true)}, false},
	} {
		releases, positions := map[string]*Release{}, map[string]Position{}
		for i, ev := range c.events {
			want := c.ok || i < len(c.events)-1
			if got := apply(uint64(i+1), ev, releases, positions); got != want {
				t.Errorf("%s: event %d: %v", name, i, got)
				break
			}
		}
	}
}

// The request in the audit record decides, not the row that the server reads.
func TestNoGrantWithoutTheRealRequest(t *testing.T) {
	for name, change := range map[string]func(*journal.Entry){
		"edited": func(e *journal.Entry) { e.Time = e.Time.Add(time.Second) },
		"another kind of event": func(e *journal.Entry) {
			e.Data = []byte(strings.Replace(string(e.Data), `"requested"`, `"refused"`, 1))
			*e = journal.Next(e.Seq-1, e.Prev, e.Time, e.Data)
		},
		"not JSON for an event": func(e *journal.Entry) { *e = journal.Next(e.Seq-1, e.Prev, e.Time, []byte(`"x"`)) },
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			p := open(t, db)
			must(t, p.AddRelease(ctx, sample("r1")))
			at := p.seq
			must(t, p.AddRelease(ctx, sample("r2"))) // the end of the chain stays right
			rewrite(t, db, at, change)
			if err := p.AddGrant(ctx, sample("r1"), sampleGrant("g1")); !errors.Is(err, ErrCorrupt) {
				t.Error(err)
			}
			if r, err := p.Release(ctx, "r1"); err != nil || r.Grant != nil {
				t.Error("there is a grant", err)
			}
		})
	}
}

func TestEventsOfAnEditedRecord(t *testing.T) {
	db := database(t)
	p := open(t, db)
	fill(t, p)
	if list, _, err := p.Events(ctx, 0, 100); err != nil || len(list) == 0 {
		t.Fatal(len(list), err)
	}
	free := "alter table ucg.audit_events disable trigger all; "
	must(t, storetest.Exec(db.Admin, free+"delete from ucg.audit_events where seq = 1"))
	if _, _, err := p.Events(ctx, 0, 100); !errors.Is(err, ErrCorrupt) {
		t.Error("the first event is missing:", err)
	}
	must(t, storetest.Exec(db.Admin, "update ucg.audit_events set time = time + interval '1 second' where seq = 5"))
	if _, _, err := p.Events(ctx, 5, 1); !errors.Is(err, ErrCorrupt) {
		t.Error("the event before which to look was edited:", err)
	}
	must(t, storetest.Exec(db.Admin, "delete from ucg.audit_events where seq = 6"))
	if _, _, err := p.Events(ctx, 6, 1); err == nil {
		t.Error("the event before which to look is missing")
	}
}

// A row that points to a sign-out must not bring the session back.
func TestSessionNeedsItsSignIn(t *testing.T) {
	db := database(t)
	p := open(t, db)
	s := sampleSession(1)
	must(t, p.AddSession(ctx, s, now.Add(-time.Hour), now.Add(-time.Hour)))
	must(t, p.EndSession(ctx, s))
	c := connectAs(t, db.Admin)
	_, err := c.Exec(ctx, "insert into ucg.sessions (tenant_id, cookie_sha256, signed_in_seq, issuer, subject, name, created, used) values ('org-a', $1, $2, $3, $4, $5, $6, $6)", s.Hash, int64(p.seq), s.Issuer, s.Subject, s.Name, s.Created)
	must(t, err)
	p.sessions.Store(s.Hash, personID{s.Issuer, s.Subject})
	if _, err := look(p, s, s.Created); !errors.Is(err, ErrCorrupt) {
		t.Error(err)
	}
}

func TestStoreRefusesWhatIsNotComplete(t *testing.T) {
	db := database(t)
	p := open(t, db)
	for name, change := range map[string]func(*Policy){
		"version": func(p *Policy) { p.Version = "" }, "content": func(p *Policy) { p.Content = "" }, "signer": func(p *Policy) { p.Signer = "" },
		"time": func(p *Policy) { p.SignedAt = time.Time{} }, "end": func(p *Policy) { p.Expires = p.SignedAt },
	} {
		x := samplePolicy("v", 1)
		if change(&x); p.SetPolicy(ctx, x) == nil || p.admin.policy.Version != "" {
			t.Error("a policy without", name)
		}
	}
	if err := p.RecordKey(ctx, Key{}); !errors.Is(err, ErrKey) {
		t.Error("a key without an ID:", err)
	}
	computer := By{Computer: "root"}
	for name, m := range map[string]Member{"provider": {Subject: "x", Grant: member("x", roles.Developer, "a").Grant}, "ID": {Issuer: idp, Grant: member("x", roles.Developer, "a").Grant}, "role": {Issuer: idp, Subject: "x"}} {
		if p.SetMember(ctx, computer, m) == nil {
			t.Error("a member without", name)
		}
	}
	// Someone who cannot change members is never the last owner.
	must(t, p.SetMember(ctx, computer, member("ana", roles.Developer, "a")))
	must(t, p.RemoveMember(ctx, computer, idp, "ana"))
	if same(func() {}, func() {}) || same(1, func() {}) {
		t.Error("two things that cannot be compared are the same")
	}
	must(t, p.Close())
	if _, err := p.Release(ctx, "r1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Error("a closed store works again:", err)
	}
	must(t, open(t, db).Close()) // the closed one did not take the lock
}

func TestOwnerCommandsRefuse(t *testing.T) {
	db := empty(t)
	if err := Migrate(ctx, db.Owner, "", "org-a"); !errors.Is(err, ErrPowerful) {
		t.Error("no user for the server:", err)
	}
	if err := Migrate(ctx, db.Owner, storetest.ServerUser, "Org A"); err == nil || storetest.Exec(db.Admin, "select from ucg.organisations") == nil {
		t.Error("a bad name for the first organisation:", err)
	}
	if err := AddOrganisation(ctx, db.Owner, "org-b"); !errors.Is(err, ErrMigration) {
		t.Error("before the first migration:", err)
	}
	must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
	if err := AddOrganisation(ctx, db.Owner, "Org B"); err == nil || !strings.Contains(err.Error(), "not a valid name") {
		t.Error("a bad name:", err)
	}
	must(t, storetest.Exec(db.Admin, "update ucg.schema_migrations set sha256 = 'x' where version = 1"))
	if err := AddOrganisation(ctx, db.Owner, "org-b"); !errors.Is(err, ErrMigration) {
		t.Error("an edited migration:", err)
	}
	if _, err := Organisations(ctx, db.Owner); !errors.Is(err, ErrMigration) {
		t.Error("an edited migration:", err)
	}
	for _, bad := range []string{"postgres://u@db.example.tn/x", "://"} {
		if _, _, err := Audit(ctx, bad, "org-a", ""); err == nil {
			t.Error("Audit:", bad)
		}
		if _, err := User(bad); err == nil {
			t.Error("User:", bad)
		}
		if Migrate(ctx, bad, storetest.ServerUser, "org-a") == nil || AddOrganisation(ctx, bad, "org-b") == nil {
			t.Error("owner:", bad)
		}
	}
	if _, err := known(fstest.MapFS{"migrations/0001_a.sql": {}, "migrations/0003_c.sql": {}}); !errors.Is(err, ErrMigration) {
		t.Error("a missing migration:", err)
	}
}

// weak is a connection that breaks at the n-th message to the database.
type weak struct {
	net.Conn
	left *int
}

func (w weak) Write(b []byte) (int, error) {
	if *w.left--; *w.left < 0 {
		w.Close()
		return 0, errors.New("the connection broke")
	}
	return w.Conn.Write(b)
}

// Rule 4, for every step of every call: the connection breaks there. The call
// must say so, and the database must be complete: everything of it or nothing.
func TestEveryStepCanFail(t *testing.T) {
	db := database(t)
	o := open(t, db)
	fill(t, o)
	left, step := 1<<30, 0
	dialer := &net.Dialer{}
	o.cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, network, address)
		return weak{c, &left}, err
	}
	computer := By{Computer: "root"}
	must(t, o.SetMember(ctx, computer, member("boss", roles.TenantOwner)))
	must(t, o.SetPosition(ctx, "gw-a", Position{"ep", 4, "h"}))
	must(t, o.AddRelease(ctx, sample("late")))
	must(t, o.Answer(ctx, waits(t, o, "w1", 1), yes(idp, "ana"), true))
	approved := read(t, o, "w1")
	must(t, o.AddSession(ctx, sampleSession(900), now.Add(-time.Hour), now.Add(-time.Hour)))
	calls := map[string]func(id string) error{
		"AddRelease":                 func(id string) error { return o.AddRelease(ctx, sample(id)) },
		"AddGrant":                   func(id string) error { return o.AddGrant(ctx, sample("r3"), sampleGrant("g"+id)) },
		"AddGrant after an approval": func(id string) error { return o.AddGrant(ctx, approved, sampleGrant("w"+id)) },
		"AddResult": func(string) error {
			return o.AddResult(ctx, "gw-a", Result{RequestID: "r2", GrantID: "g2", State: "FAILED"})
		},
		"Expire":      func(string) error { return o.Expire(ctx, "late", "too late") },
		"Unfinished":  func(string) error { _, err := o.Unfinished(ctx, "k1", now); return err },
		"AddRollback": func(string) error { return o.AddRollback(ctx, "gw-a", Position{"ep", 1, "h"}, "n") },
		"SetPosition": func(string) error { return o.SetPosition(ctx, "gw-a", Position{"ep", uint64(100 + step), "h"}) },
		"RecordKey":   func(id string) error { return o.RecordKey(ctx, sampleKey(id)) },
		"SetPolicy":   func(id string) error { return o.SetPolicy(ctx, samplePolicy(id, step+1)) },
		"AddRefusal":  func(id string) error { return o.AddRefusal(ctx, Refusal{Gateway: "gw-a", GrantID: id, Detail: "x"}) },
		"SetMember":   func(id string) error { return o.SetMember(ctx, computer, member(id, roles.Developer, "a")) },
		"RemoveMember": func(string) error {
			if err := o.RemoveMember(ctx, computer, idp, "boss"); !errors.Is(err, ErrLastOwner) {
				return err
			}
			return nil
		},
		"AddSession": func(string) error {
			return o.AddSession(ctx, sampleSession(step), now.Add(-time.Hour), now.Add(-time.Hour))
		},
		"Release": func(string) error { _, err := o.Release(ctx, "r1"); return err },
		"Repeated": func(string) error {
			if _, err := o.Repeated(ctx, "k1", "none"); !errors.Is(err, ErrNotFound) {
				return err
			}
			return nil
		},
		"Session": func(string) error {
			if _, err := o.Session(ctx, "none", now, now, now); !errors.Is(err, ErrNotFound) {
				return err
			}
			return nil
		},
		"EndSession":   func(string) error { return o.EndSession(ctx, sampleSession(900)) },
		"Releases":     func(string) error { _, err := o.Releases(ctx, roles.Grant{AllProjects: true}, "", 9); return err },
		"Open":         func(string) error { _, err := o.Open(ctx, "gw-a", now); return err },
		"Position":     func(string) error { _, err := o.Position(ctx, "gw-a"); return err },
		"Member":       func(string) error { _, err := o.Member(ctx, idp, "boss"); return err },
		"Members":      func(string) error { _, err := o.Members(ctx, idp); return err },
		"Events":       func(string) error { _, _, err := o.Events(ctx, 0, 100); return err },
		"Organisation": func(string) error { _, err := o.Postgres.Organisation(ctx, "org-a"); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			for n := range 60 {
				step++
				// With n = 0, 1 … the old connection breaks; with more, also the new one.
				left = n
				err := call(fmt.Sprintf("s%d", step))
				broke := left < 0
				left = 1 << 30
				if err == nil && !broke {
					return // it needs only n messages, and each of them has failed once
				}
				// begin tries once more on a new connection; that one is broken too.
				if err == nil {
					t.Errorf("message %d was lost and nobody noticed", n)
				}
				if o.fail != nil {
					t.Fatalf("message %d: %v", n, o.fail)
				}
				if _, _, err := Audit(ctx, db.Server, "org-a", ""); err != nil {
					t.Fatalf("message %d: %v", n, err)
				}
			}
			t.Error("it never finished")
		})
	}
}

func waiting(id string) event {
	r := sample(id)
	r.Status = StatusWaiting
	return event{Type: "requested", Release: r}
}

func answered(what string, enough bool) event {
	return event{Type: what, ID: "r1", Approval: &Approval{Issuer: idp, Person: "p"}, Enough: enough}
}
