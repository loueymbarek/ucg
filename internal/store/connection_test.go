package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

func sampleConnection(id string) Connection {
	return Connection{ID: id, Name: "name-" + id, Kind: "gitlab", CISystem: "gitlab", Address: "https://gitlab.example", Created: now, Token: []byte("sealed-" + id)}
}

func withOwner(t *testing.T) (storetest.Database, *Organisation) {
	t.Helper()
	db := database(t)
	o := open(t, db)
	must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	return db, o
}

// tokens returns every encrypted token that is in the table.
func tokens(t *testing.T, db storetest.Database) (list []string) {
	t.Helper()
	c := connectAs(t, db.Admin)
	defer closeConn(c)
	rows, _ := c.Query(ctx, "select convert_from(token, 'UTF8') from ucg.connections where token is not null order by id")
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	return list
}

func TestConnections(t *testing.T) {
	db, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c2")))
	twin := sampleConnection("c3")
	twin.Name = "name-c1"
	if err := o.AddConnection(ctx, by("o1"), twin); !errors.Is(err, ErrName) {
		t.Error(err)
	}
	if err := o.AddConnection(ctx, by("o1"), sampleConnection("c1")); err == nil {
		t.Error("the same ID twice")
	}
	must(t, o.ReplaceToken(ctx, by("o1"), "c1", "https://new.example", []byte("sealed-again"), now.Add(time.Hour)))
	list, err := o.Connections(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "c1" || string(list[0].Token) != "sealed-again" || list[0].Address != "https://new.example" || !list[0].TokenSince.Equal(exact(now.Add(time.Hour))) || !list[0].Created.Equal(exact(now)) {
		t.Fatal(list, err)
	}
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", now.Add(2*time.Hour)))
	if got := tokens(t, db); len(got) != 1 || got[0] != "sealed-c2" {
		t.Error("the token is still there:", got)
	}
	for name, err := range map[string]error{
		"remove twice":       o.RemoveConnection(ctx, by("o1"), "c1", now),
		"remove none":        o.RemoveConnection(ctx, by("o1"), "x", now),
		"token of a removed": o.ReplaceToken(ctx, by("o1"), "c1", "https://a.example", []byte("x"), now),
		"token of none":      o.ReplaceToken(ctx, by("o1"), "x", "https://a.example", []byte("x"), now),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Error(name, err)
		}
	}
	must(t, o.AddConnection(ctx, by("o1"), twin)) // the name is free again
	must(t, o.Close())
	o = open(t, db)
	if list, err = o.Connections(ctx); err != nil || len(list) != 3 || list[0].Token != nil || !list[0].Removed.Equal(exact(now.Add(2*time.Hour))) {
		t.Fatal(list, err)
	}
	// What is left goes later, and only of what was removed.
	if n, err := o.DeleteConnections(ctx, now.Add(2*time.Hour)); err != nil || n != 0 {
		t.Error("too early:", n, err)
	}
	if n, err := o.DeleteConnections(ctx, now.Add(3*time.Hour)); err != nil || n != 1 {
		t.Error(n, err)
	}
	must(t, o.Close())
	o = open(t, db)
	if list, err = o.Connections(ctx); err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	events := audit(t, db, "org-a", "")
	for action, want := range map[string]int{"connection added": 3, "connection token replaced": 1, "connection removed": 1, "connection deleted": 1} {
		if n := count(events, action); n != want {
			t.Error(action, n)
		}
	}
	if text := fmt.Sprint(events); strings.Contains(text, "sealed-") {
		t.Error("the audit record shows an encrypted token")
	}
}

// Only an owner of this moment changes connections, whatever the caller checked before.
func TestWhoChangesConnections(t *testing.T) {
	_, o := withOwner(t)
	must(t, o.SetMember(ctx, admin1, member("s1", roles.SecurityAdmin)))
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	for _, who := range []By{by("s1"), by("x"), {}} {
		for name, err := range map[string]error{
			"add":     o.AddConnection(ctx, who, sampleConnection("c2")),
			"replace": o.ReplaceToken(ctx, who, "c1", "https://a.example", []byte("x"), now),
			"remove":  o.RemoveConnection(ctx, who, "c1", now),
		} {
			if !errors.Is(err, ErrNotAllowed) {
				t.Error(who, name, err)
			}
		}
	}
	for name, change := range map[string]func(*Connection){
		"ID": func(c *Connection) { c.ID = "" }, "name": func(c *Connection) { c.Name = "" }, "kind": func(c *Connection) { c.Kind = "" },
		"system": func(c *Connection) { c.CISystem = "" }, "address": func(c *Connection) { c.Address = "" }, "token": func(c *Connection) { c.Token = nil },
	} {
		c := sampleConnection("c2")
		if change(&c); o.AddConnection(ctx, by("o1"), c) == nil {
			t.Error("added without", name)
		}
	}
	if o.ReplaceToken(ctx, by("o1"), "c1", "", []byte("x"), now) == nil || o.ReplaceToken(ctx, by("o1"), "c1", "https://a.example", nil, now) == nil {
		t.Error("replaced with nothing")
	}
	if list, err := o.Connections(ctx); err != nil || len(list) != 1 || string(list[0].Token) != "sealed-c1" {
		t.Error("after refused changes:", list, err)
	}
}

func TestConnectionsHaveALimit(t *testing.T) {
	_, o := withOwner(t)
	for n := range maxConnections {
		must(t, o.AddConnection(ctx, by("o1"), sampleConnection(fmt.Sprint("c", n))))
	}
	if err := o.AddConnection(ctx, by("o1"), sampleConnection("more")); !errors.Is(err, ErrTooMany) {
		t.Error(err)
	}
	must(t, o.RemoveConnection(ctx, by("o1"), "c0", now))
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("more")))
	for n := range maxKept {
		o.admin.connections[fmt.Sprint("old", n)] = connectionChange{Connection: Connection{ID: fmt.Sprint("old", n), Removed: now}}
	}
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", now))
	if err := o.AddConnection(ctx, by("o1"), sampleConnection("last")); !errors.Is(err, ErrTooManyKept) {
		t.Error("too many removed ones:", err)
	}
}

// A changed row stops the organisation, while the server runs and at the next start.
func TestChangedConnections(t *testing.T) {
	for _, change := range []string{
		"update ucg.connections set address = 'https://evil.example' where id = 'c1'",
		"update ucg.connections set token = 'other' where id = 'c1'",
		"update ucg.connections set name = 'x' where id = 'c1'",
		"update ucg.connections set token = 'sealed-c2', removed = null where id = 'c2'",
		"alter table ucg.connections drop constraint connections_check; update ucg.connections set token = 'sealed-c2' where id = 'c2'",
		"delete from ucg.connections where id = 'c1'",
		"update ucg.connections set id = 'c9' where id = 'c1'",
		"insert into ucg.connections (tenant_id, id, name, kind, ci_system, address, created, token_since, token) values ('org-a', 'c3', 'n', 'gitlab', 'g', 'https://a', now(), now(), 'x')",
	} {
		db, o := withOwner(t)
		must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
		must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c2")))
		must(t, o.RemoveConnection(ctx, by("o1"), "c2", now))
		must(t, storetest.Exec(db.Admin, change))
		if list, err := o.Connections(ctx); !errors.Is(err, ErrCorrupt) || list != nil {
			t.Error("while it runs:", change, err)
		}
		must(t, o.Close())
		if _, err := start(db); !errors.Is(err, ErrCorrupt) {
			t.Error("at the start:", change, err)
		}
	}
}

// AT-001: a connection belongs to one organisation, and the server's user cannot edit one.
func TestConnectionsOfTwoOrganisations(t *testing.T) {
	db, a, b := two(t)
	for _, o := range []*Organisation{a, b} {
		must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	}
	must(t, a.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	if err := b.RemoveConnection(ctx, by("o1"), "c1", now); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if list, err := b.Connections(ctx); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
	must(t, b.AddConnection(ctx, by("o1"), sampleConnection("c1"))) // the same ID and name elsewhere
	must(t, a.Close())
	c := connectAs(t, db.Server)
	tx, err := c.Begin(ctx)
	must(t, err)
	_, err = tx.Exec(ctx, setTenant, "org-b")
	must(t, err)
	var n int
	if must(t, tx.QueryRow(ctx, "select count(*) from connections").Scan(&n)); n != 1 {
		t.Error(n)
	}
	if _, err := tx.Exec(ctx, "update connections set address = 'x'"); err == nil {
		t.Error("the server's user can edit a connection")
	}
}

// An unsure commit is decided at the next call, like for every other event.
func TestUnsureConnection(t *testing.T) {
	for _, saved := range []bool{true, false} {
		db, o := withOwner(t)
		o.commit = func(ctx context.Context, tx pgx.Tx) error {
			if saved {
				must(t, tx.Commit(ctx))
			}
			return errors.New("connection lost")
		}
		if err := o.AddConnection(ctx, by("o1"), sampleConnection("c1")); !errors.Is(err, ErrUnsure) {
			t.Fatal(err)
		}
		o.commit = commit
		list, err := o.Connections(ctx)
		if err != nil || (len(list) == 1) != saved {
			t.Error(saved, list, err)
		}
		must(t, o.Close())
		open(t, db)
	}
}

// Each impossible order of events is damage.
func TestPossibleConnection(t *testing.T) {
	added := sampleConnection("c1").change(by("o1"))
	gone := sampleConnection("c1")
	gone.Removed = now
	removed := gone.change(by("o1"))
	odd := *removed
	odd.Token = "x"
	bare := *added
	bare.Token = ""
	for name, c := range map[string]struct {
		events []event
		ok     bool
	}{
		"all":                          {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_token", Connection: added}, {Type: "connection_removed", Connection: removed}, {Type: "connection_deleted", Connection: removed}}, true},
		"nothing":                      {[]event{{Type: "connection_added"}}, false},
		"no ID":                        {[]event{{Type: "connection_added", Connection: &connectionChange{Token: "x"}}}, false},
		"no token":                     {[]event{{Type: "connection_added", Connection: &bare}}, false},
		"added as removed":             {[]event{{Type: "connection_added", Connection: removed}}, false},
		"twice":                        {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_added", Connection: added}}, false},
		"token of none":                {[]event{{Type: "connection_token", Connection: added}}, false},
		"token, no token":              {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_token", Connection: removed}}, false},
		"token of removed":             {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_removed", Connection: removed}, {Type: "connection_token", Connection: added}}, false},
		"removed, none":                {[]event{{Type: "connection_removed", Connection: removed}}, false},
		"removed with token":           {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_removed", Connection: &odd}}, false},
		"added, removed, with a token": {[]event{{Type: "connection_added", Connection: &odd}}, false},
		"not removed":                  {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_removed", Connection: added}}, false},
		"removed twice":                {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_removed", Connection: removed}, {Type: "connection_removed", Connection: removed}}, false},
		"deleted, none":                {[]event{{Type: "connection_deleted", Connection: removed}}, false},
		"deleted in use":               {[]event{{Type: "connection_added", Connection: added}, {Type: "connection_deleted", Connection: removed}}, false},
	} {
		a := newAdmin()
		for i, ev := range c.events {
			if got, want := a.note(ev, now), c.ok || i < len(c.events)-1; got != want {
				t.Errorf("%s: event %d: %v", name, i, got)
			}
		}
	}
}
