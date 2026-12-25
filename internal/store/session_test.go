package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/store/storetest"
)

func sampleSession(n int) Session {
	return Session{Hash: fmt.Sprintf("%064x", n), Issuer: "https://login.example", Subject: fmt.Sprint("p", n), Name: "Name", Created: now, Used: now}
}

// look finds a session at a time, with the limits of the server.
func look(o *Organisation, s Session, at time.Time) (Session, error) {
	return o.Session(ctx, s.Hash, at.Add(-8*time.Hour), at.Add(-30*time.Minute), at)
}

func TestSessions(t *testing.T) {
	db, a, b := two(t)
	s := sampleSession(1)
	must(t, a.AddSession(ctx, s, now, now))
	if got, err := look(a, s, now); err != nil || got != s {
		t.Fatal(got, err)
	}
	if _, err := look(b, s, now); !errors.Is(err, ErrNotFound) {
		t.Error("another organisation:", err)
	}
	b.sessions.Store(s.Hash, true) // also when the memory of the server is wrong
	if _, err := look(b, s, now); !errors.Is(err, ErrNotFound) {
		t.Error("another organisation, in the database:", err)
	}
	// Reading is not a use of less than a minute, but later it is saved.
	used := func() string {
		text, err := storetest.Text(db.Admin, "select to_char(used at time zone 'utc', 'HH24:MI:SS') from ucg.sessions where subject = 'p1'")
		must(t, err)
		return text
	}
	first := used()
	look(a, s, now.Add(59*time.Second))
	if used() != first {
		t.Error("saved at every request")
	}
	if got, err := look(a, s, now.Add(20*time.Minute)); err != nil || !got.Used.Equal(now.Add(20*time.Minute)) || used() == first {
		t.Error(got, err)
	}
	if _, err := look(a, s, now.Add(45*time.Minute)); err != nil {
		t.Error("used 25 minutes ago:", err)
	}
	if _, err := look(a, s, now.Add(75*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Error("30 minutes without use:", err)
	}
	// A new sign-in removes old rows, with the names in them.
	later := now.Add(75 * time.Minute)
	n := sampleSession(2)
	n.Created = later
	must(t, a.AddSession(ctx, n, later.Add(-8*time.Hour), later.Add(-30*time.Minute)))
	if text, err := storetest.Text(db.Admin, "select string_agg(subject, ' ') from ucg.sessions"); err != nil || text != "p2" {
		t.Error(text, err)
	}
	if _, there := a.sessions.Load(s.Hash); there {
		t.Error("the server remembers an old cookie")
	}
	must(t, a.EndSession(ctx, n))
	if err := a.EndSession(ctx, n); !errors.Is(err, ErrNotFound) {
		t.Error("signed out twice:", err)
	}
	if _, err := look(a, n, later); !errors.Is(err, ErrNotFound) {
		t.Error("after sign out:", err)
	}
	if err := a.AddSession(ctx, sampleSession(0), now, now); err != nil {
		t.Error(err)
	}
	if err := a.AddSession(ctx, sampleSession(0), now.Add(-time.Hour), now.Add(-time.Hour)); err == nil {
		t.Error("the same cookie twice")
	}
	list := audit(t, db, "org-a", "")
	if n := count(list, "signed in"); n != 3 {
		t.Error(n, "sign-ins")
	}
	if n := count(list, "signed out"); n != 1 {
		t.Error(n, "sign-outs")
	}
}

// A row that differs from the audit event signs nobody in.
func TestEditedSession(t *testing.T) {
	for name, q := range map[string]string{
		"subject":     "update ucg.sessions set subject = 'boss' where subject = 'p1'",
		"issuer":      "update ucg.sessions set issuer = 'https://other.example' where subject = 'p1'",
		"created":     "update ucg.sessions set created = created + interval '1 minute' where subject = 'p1'",
		"cookie":      "delete from ucg.sessions where subject = 'p2'; update ucg.sessions set cookie_sha256 = repeat('0', 63) || '2' where subject = 'p1'",
		"event":       "alter table ucg.audit_events disable trigger all; update ucg.audit_events set data = replace(data::text, 'p1', 'p9')::json where data->>'type' = 'signed_in'; update ucg.sessions set subject = 'p9' where subject = 'p1'",
		"other event": "insert into ucg.sessions select tenant_id, repeat('f', 64), 1, issuer, subject, name, created, used from ucg.sessions where subject = 'p1'",
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			o := open(t, db)
			must(t, o.AddSession(ctx, sampleSession(1), now.Add(-time.Hour), now.Add(-time.Hour)))
			must(t, o.AddSession(ctx, sampleSession(2), now.Add(-time.Hour), now.Add(-time.Hour)))
			must(t, storetest.Exec(db.Admin, q))
			s := sampleSession(1)
			switch name {
			case "cookie":
				s = sampleSession(2)
			case "other event":
				s.Hash = strings.Repeat("f", 64)
				o.sessions.Store(s.Hash, true)
			}
			if got, err := look(o, s, now); !errors.Is(err, ErrCorrupt) {
				t.Fatal(got, err)
			}
		})
	}
}

// A cookie that nobody has costs no work of the database.
func TestUnknownCookieNeedsNoDatabase(t *testing.T) {
	o := open(t, database(t))
	o.mu.Lock() // as if another request is using the database
	defer o.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := look(o, sampleSession(1), now); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("it waited for the database")
	}
}

// When a sign-in was not confirmed, its cookie does not work, and the server continues.
func TestUnsureSignIn(t *testing.T) {
	db := database(t)
	o := open(t, db)
	for _, saved := range []bool{true, false} {
		o.commit = func(ctx context.Context, tx pgx.Tx) error {
			if saved {
				must(t, tx.Commit(ctx))
			}
			return errors.New("connection lost")
		}
		if err := o.AddSession(ctx, sampleSession(1), now, now); !errors.Is(err, ErrUnsure) {
			t.Fatal(err)
		}
		o.commit = commit
		if _, err := look(o, sampleSession(1), now); !errors.Is(err, ErrNotFound) {
			t.Error(saved, err)
		}
		must(t, o.AddSession(ctx, sampleSession(2), now, now))
		must(t, o.EndSession(ctx, sampleSession(2)))
	}
}

// Setting the clock back makes no session longer.
func TestSessionAndClock(t *testing.T) {
	o := open(t, database(t))
	s := sampleSession(1)
	must(t, o.AddSession(ctx, s, now.Add(-time.Hour), now.Add(-time.Hour)))
	if _, err := look(o, s, now.Add(-4*time.Minute)); err != nil {
		t.Error("a small difference:", err)
	}
	for n, at := range []time.Duration{-6 * time.Minute, 31 * time.Minute} {
		s := sampleSession(n + 2)
		must(t, o.AddSession(ctx, s, now.Add(-time.Hour), now.Add(-time.Hour)))
		if _, err := look(o, s, now.Add(at)); !errors.Is(err, ErrNotFound) {
			t.Error(at, err)
		}
		if _, err := look(o, s, now); !errors.Is(err, ErrNotFound) {
			t.Error(at, "it came back:", err)
		}
	}
}

// Anybody can cause refused sign-ins. They must not keep the database busy.
func TestRefusedSignInsHaveALimit(t *testing.T) {
	db := database(t)
	o := open(t, db)
	r := Refusal{Issuer: "https://login.example", Detail: "x"}
	for range maxRefusals + 5 {
		must(t, o.AddRefusal(ctx, r))
	}
	o.commit = func(context.Context, pgx.Tx) error { t.Error("work for the database"); return nil }
	for range 5 {
		must(t, o.AddRefusal(ctx, r))
	}
	o.commit = commit
	r.Person = "p1" // a known person is not hidden by strangers
	must(t, o.AddRefusal(ctx, r))
	list := audit(t, db, "org-a", "")
	if a, b := count(list, "sign-in refused"), count(list, "more refusals, not saved"); a != maxRefusals+1 || b != 1 {
		t.Error(a, b)
	}
}
