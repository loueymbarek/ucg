package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

// Every one of the four events, with a commit that was or was not saved, decided
// while the server runs or at the next start.
func TestAttackUnsureForEachConnectionEvent(t *testing.T) {
	steps := []struct {
		name string
		do   func(o *Organisation) error
		done func(list []Connection) bool
	}{
		{"add", func(o *Organisation) error { return o.AddConnection(ctx, by("o1"), sampleConnection("c2")) },
			func(l []Connection) bool { return len(l) == 2 }},
		{"replace", func(o *Organisation) error {
			return o.ReplaceToken(ctx, by("o1"), "c1", "https://b.example", []byte("sealed-new"), now)
		}, func(l []Connection) bool { return string(l[0].Token) == "sealed-new" }},
		{"remove", func(o *Organisation) error { return o.RemoveConnection(ctx, by("o1"), "c1", now) },
			func(l []Connection) bool { return !l[0].Removed.IsZero() && l[0].Token == nil }},
		{"delete", func(o *Organisation) error {
			_, err := o.DeleteConnections(ctx, now.Add(time.Hour))
			return err
		}, func(l []Connection) bool { return len(l) == 0 }},
	}
	for _, step := range steps {
		for _, saved := range []bool{true, false} {
			for _, restart := range []bool{true, false} {
				label := fmt.Sprintf("%s saved=%v restart=%v", step.name, saved, restart)
				db, o := withOwner(t)
				must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
				if step.name == "delete" {
					must(t, o.RemoveConnection(ctx, by("o1"), "c1", now))
				}
				first := step.name == "delete" // the copies go first, in a step of their own that has no event
				o.commit = func(ctx context.Context, tx pgx.Tx) error {
					if first {
						first = false
						return tx.Commit(ctx)
					}
					if saved {
						must(t, tx.Commit(ctx))
					}
					return errors.New("connection lost")
				}
				if err := step.do(o); !errors.Is(err, ErrUnsure) {
					t.Fatal(label, "not told as unsure:", err)
				}
				o.commit = commit
				if restart {
					must(t, o.Close())
					o = open(t, db)
				}
				list, err := o.Connections(ctx)
				if err != nil || step.done(list) != saved {
					t.Error(label, list, err)
					continue
				}
				// The next change works, and the next start accepts everything.
				must(t, o.AddConnection(ctx, by("o1"), sampleConnection("after")))
				must(t, o.Close())
				o = open(t, db)
				if _, err := o.Connections(ctx); err != nil {
					t.Error(label, "after a restart:", err)
				}
				must(t, o.Close())
			}
		}
	}
}

// Old, copied and swapped rows are refused.
func TestAttackMovedAndReplayedTokens(t *testing.T) {
	for name, change := range map[string]string{
		"replay an older token":  "update ucg.connections set token = 'sealed-c1' where tenant_id = 'org-a' and id = 'c1'",
		"replay with old times":  "update ucg.connections set token = 'sealed-c1', token_since = created where tenant_id = 'org-a' and id = 'c1'",
		"swap two tokens":        "update ucg.connections a set token = b.token from ucg.connections b where a.tenant_id = 'org-a' and b.tenant_id = 'org-a' and ((a.id = 'c1' and b.id = 'c2') or (a.id = 'c2' and b.id = 'c1'))",
		"token of another org":   "update ucg.connections set token = (select token from ucg.connections where tenant_id = 'org-b') where tenant_id = 'org-a' and id = 'c2'",
		"removed earlier":        "update ucg.connections set removed = removed - interval '400 days' where tenant_id = 'org-a' and id = 'c3'",
		"created":                "update ucg.connections set created = created + interval '1 microsecond' where tenant_id = 'org-a' and id = 'c1'",
		"token_since":            "update ucg.connections set token_since = token_since - interval '1 second' where tenant_id = 'org-a' and id = 'c1'",
		"kind":                   "update ucg.connections set kind = 'github' where tenant_id = 'org-a' and id = 'c1'",
		"ci_system":              "update ucg.connections set ci_system = 'other' where tenant_id = 'org-a' and id = 'c1'",
		"moved to another org":   "update ucg.connections set tenant_id = 'org-b' where tenant_id = 'org-a' and id = 'c2'",
		"a removed one is back":  "update ucg.connections set removed = null, token = 'sealed-c3' where tenant_id = 'org-a' and id = 'c3'",
		"removed row is deleted": "delete from ucg.connections where tenant_id = 'org-a' and id = 'c3'",
	} {
		db, a, b := two(t)
		for _, o := range []*Organisation{a, b} {
			must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
		}
		for _, id := range []string{"c1", "c2", "c3"} {
			must(t, a.AddConnection(ctx, by("o1"), sampleConnection(id)))
		}
		must(t, b.AddConnection(ctx, by("o1"), sampleConnection("cb")))
		must(t, a.ReplaceToken(ctx, by("o1"), "c1", "https://gitlab.example", []byte("sealed-newer"), now.Add(time.Hour)))
		must(t, a.RemoveConnection(ctx, by("o1"), "c3", now))
		must(t, storetest.Exec(db.Admin, change))
		if list, err := a.Connections(ctx); !errors.Is(err, ErrCorrupt) || list != nil {
			t.Error(name, "was accepted:", list, err)
		}
		// The releases of the running server do not depend on it.
		if err := a.SetMember(ctx, admin1, member("x", roles.Developer)); err != nil {
			t.Error(name, "stopped other work:", err)
		}
	}
}

// The server's database user stays inside its organisation and cannot edit.
func TestAttackServerDatabaseUser(t *testing.T) {
	db, a, b := two(t)
	for _, o := range []*Organisation{a, b} {
		must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	}
	must(t, a.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	c := connectAs(t, db.Server)
	defer closeConn(c)
	var n int
	if err := c.QueryRow(ctx, "select count(*) from connections").Scan(&n); err != nil || n != 0 {
		t.Error("without a tenant:", n, err)
	}
	for _, q := range []string{
		"insert into connections (tenant_id, id, name, kind, ci_system, address, created, token_since, token) values ('org-a', 'x', 'n', 'k', 's', 'a', now(), now(), 'x')",
		"update connections set token = 'x'", "truncate connections", "alter table connections disable row level security",
		"drop index connections_name",
	} {
		tx, err := c.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, setTenant, "org-b")
		must(t, err)
		if _, err := tx.Exec(ctx, q); err == nil {
			t.Error("allowed:", q)
		}
		must(t, tx.Rollback(ctx))
	}
	tx, err := c.Begin(ctx)
	must(t, err)
	_, err = tx.Exec(ctx, setTenant, "org-b")
	must(t, err)
	if tag, err := tx.Exec(ctx, "delete from connections"); err != nil || tag.RowsAffected() != 0 {
		t.Error("deleted rows of another organisation:", tag, err)
	}
	must(t, tx.Rollback(ctx))
}

// Requests at the same time: one name, one removal, one deletion, and no token is left.
func TestAttackConnectionRaces(t *testing.T) {
	db, o := withOwner(t)
	must(t, o.SetMember(ctx, admin1, member("o2", roles.TenantOwner)))
	all := func(n int, do func(i int) error) (good int) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := range n {
			wg.Go(func() {
				if err := do(i); err == nil {
					mu.Lock()
					good++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		return good
	}
	if n := all(20, func(i int) error {
		c := sampleConnection(fmt.Sprint("c", i))
		c.Name = "same"
		return o.AddConnection(ctx, by("o1"), c)
	}); n != 1 {
		t.Error("the same name was added", n, "times")
	}
	list, err := o.Connections(ctx)
	must(t, err)
	id := list[0].ID
	removed := all(20, func(i int) error {
		if i%2 == 0 {
			return o.RemoveConnection(ctx, by("o1"), id, now)
		}
		_ = o.ReplaceToken(ctx, by("o1"), id, "https://a.example", []byte("sealed-race"), now)
		return errors.New("not counted")
	})
	if removed != 1 || len(tokens(t, db)) != 0 {
		t.Error("removed", removed, "times; tokens left:", tokens(t, db))
	}
	deleted := 0
	var mu sync.Mutex
	all(5, func(int) error {
		n, err := o.DeleteConnections(ctx, now.Add(time.Second))
		mu.Lock()
		deleted += n
		mu.Unlock()
		return err
	})
	if deleted != 1 || count(audit(t, db, "org-a", ""), "connection deleted") != 1 {
		t.Error("deleted", deleted, "times")
	}
	// The owner loses the role while adding: after that nothing more is added.
	var wg sync.WaitGroup
	wg.Go(func() { must(t, o.SetMember(ctx, admin1, member("o1", roles.Auditor))) })
	all(20, func(i int) error { return o.AddConnection(ctx, by("o1"), sampleConnection(fmt.Sprint("r", i))) })
	wg.Wait()
	if err := o.AddConnection(ctx, by("o1"), sampleConnection("late")); !errors.Is(err, ErrNotAllowed) {
		t.Error("after the role was lost:", err)
	}
	must(t, o.Close())
	o = open(t, db)
	if _, err := o.Connections(ctx); err != nil {
		t.Error(err)
	}
}

// The limit of the retention time, and a removal time that is in the future of a clock.
func TestAttackRetentionEdges(t *testing.T) {
	_, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	at := now.Truncate(time.Microsecond).Add(1000 * time.Hour)
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", at))
	for name, before := range map[string]time.Time{"exactly": at, "clock went back": at.Add(-10000 * time.Hour), "zero": {}} {
		if n, err := o.DeleteConnections(ctx, before); n != 0 || err != nil {
			t.Error(name, n, err)
		}
	}
	if n, err := o.DeleteConnections(ctx, at.Add(time.Microsecond)); n != 1 || err != nil {
		t.Error(n, err)
	}
}
