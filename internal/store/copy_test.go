package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"guardian/internal/store/storetest"
)

func copies(kind string, ids ...int) (list []Copy) {
	for _, id := range ids {
		list = append(list, Copy{kind, fmt.Sprint(id), json.RawMessage(fmt.Sprintf(`{"id": %d}`, id))})
	}
	return list
}

func names(list []Copy) string {
	var all []string
	for _, c := range list {
		all = append(all, c.Kind+c.ID)
	}
	return strings.Join(all, " ")
}

func TestCopies(t *testing.T) {
	db, o := withOwner(t)
	since := exact(now)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c2")))
	read := func(c, repository, kind, before string, limit int, want string) {
		t.Helper()
		list, err := o.Copies(ctx, c, repository, kind, before, limit)
		if got := names(list); err != nil || got != want {
			t.Errorf("%s, want %s; %v", got, want, err)
		}
	}
	must(t, o.SetCopies(ctx, "c1", since, "", copies("repo", 1, 2, 10)))
	must(t, o.SetCopies(ctx, "c2", since, "", copies("repo", 5)))
	first := append(copies("run", 9, 10, 100), copies("job", 9)...)
	for range 2 { // the same again changes nothing
		must(t, o.SetCopies(ctx, "c1", since, "1", append(first, first...)))
		read("c1", "", "", "", 0, "repo10 repo2 repo1")
		read("c1", "1", "run", "", 0, "run100 run10 run9")
		read("c1", "1", "run", "100", 1, "run10")
		read("c1", "1", "run", "10", 5, "run9")
		read("c1", "1", "", "", 0, "run100 run10 job9 run9")
	}
	if list, err := o.Copies(ctx, "c1", "1", "job", "", 0); err != nil || !reflect.DeepEqual(list, copies("job", 9)) {
		t.Error(list, err)
	}
	// Only what changed is written.
	rows := "select string_agg(id || xmin::text, ' ' order by id, kind) from ucg.copies where repository = '1' and kind = 'run' and id <> '10'"
	old, err := storetest.Text(db.Admin, rows)
	must(t, err)
	changed := copies("run", 9, 10, 100)
	changed[1].Data = json.RawMessage(`{"id": 10, "state": "x"}`)
	must(t, o.SetCopies(ctx, "c1", since, "1", changed))
	read("c1", "1", "", "", 0, "run100 run10 run9")
	if list, _ := o.Copies(ctx, "c1", "1", "run", "100", 1); len(list) != 1 || !strings.Contains(string(list[0].Data), "state") {
		t.Error(list)
	}
	if again, err := storetest.Text(db.Admin, rows); err != nil || again != old {
		t.Error("wrote what was the same:", old, again, err)
	}
	// All or nothing.
	if err := o.SetCopies(ctx, "c1", since, "1", append(copies("run", 1), Copy{"run", "", json.RawMessage("{}")})); err == nil {
		t.Error("a copy without an ID")
	}
	read("c1", "1", "", "", 0, "run100 run10 run9")
	must(t, o.SetCopies(ctx, "c1", since, "2", copies("run", 7)))
	must(t, o.KeepCopies(ctx, "c1", since, []string{"2"}))
	read("c1", "1", "", "", 0, "")
	read("c1", "2", "", "", 0, "run7")
	read("c1", "", "", "", 0, "repo10 repo2 repo1")
	must(t, o.KeepCopies(ctx, "c1", since, nil))
	read("c1", "2", "", "", 0, "")
	read("c2", "", "", "", 0, "repo5")
	must(t, o.Close())
	o = open(t, db)
	read("c1", "", "", "", 0, "repo10 repo2 repo1")
}

func TestChecks(t *testing.T) {
	_, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	since := exact(now)
	want := Check{Connection: "c1", Status: "working", Detail: "x", Checked: since, Copied: since}
	for _, copied := range []time.Time{{}, since, {}} {
		want.Copied = copied
		must(t, o.SetCheck(ctx, since, want))
		if all, err := o.Checks(ctx); err != nil || len(all) != 1 || all["c1"] != want {
			t.Error(all, err)
		}
	}
}

// A slow answer does not replace a newer one.
func TestNewerCheckStays(t *testing.T) {
	_, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	since := exact(now)
	must(t, o.SetCheck(ctx, since, Check{Connection: "c1", Status: "new", Checked: since.Add(time.Second)}))
	must(t, o.SetCheck(ctx, since, Check{Connection: "c1", Status: "old", Checked: since}))
	if all, err := o.Checks(ctx); err != nil || all["c1"].Status != "new" {
		t.Error(all, err)
	}
}

// What comes after a new token or after the end of the connection is too late.
func TestLateAnswers(t *testing.T) {
	db, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	old, later := exact(now), exact(now.Add(time.Hour))
	late := func(id string, token time.Time) {
		t.Helper()
		for name, err := range map[string]error{"check": o.SetCheck(ctx, token, Check{Connection: id, Status: "working", Checked: now}), "copies": o.SetCopies(ctx, id, token, "", copies("repo", 9)), "keep": o.KeepCopies(ctx, id, token, nil)} {
			if !errors.Is(err, ErrNotFound) {
				t.Error(name, err)
			}
		}
	}
	must(t, o.SetCopies(ctx, "c1", old, "", copies("repo", 1)))
	must(t, o.SetCheck(ctx, old, Check{Connection: "c1", Status: "working", Checked: now}))
	must(t, o.ReplaceToken(ctx, by("o1"), "c1", "https://a.example", []byte("new"), later))
	late("c1", old)
	late("none", old)
	late("none", time.Time{})
	must(t, o.SetCopies(ctx, "c1", later, "", copies("repo", 1, 2)))
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", later))
	late("c1", later)
	if list, err := o.Copies(ctx, "c1", "", "", "", 0); err != nil || len(list) != 2 {
		t.Error("the rest goes later:", list, err)
	}
	if n, err := o.DeleteConnections(ctx, later.Add(time.Hour)); err != nil || n != 1 {
		t.Error(n, err)
	}
	left, err := storetest.Text(db.Admin, "select (select count(*) from ucg.copies) || ' ' || (select count(*) from ucg.connection_checks)")
	if err != nil || left != "0 0" {
		t.Error("left:", left, err)
	}
}

// AT-001: each organisation sees and deletes only its own copies.
func TestCopiesOfTwoOrganisations(t *testing.T) {
	db, a, b := two(t)
	for _, o := range []*Organisation{a, b} {
		must(t, o.SetMember(ctx, admin1, member("o1", "tenant-owner")))
		must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
		must(t, o.SetCheck(ctx, exact(now), Check{Connection: "c1", Status: "s-" + o.id, Checked: now}))
	}
	must(t, a.SetCopies(ctx, "c1", exact(now), "", copies("repo", 1)))
	must(t, b.SetCopies(ctx, "c1", exact(now), "", copies("repo", 2)))
	must(t, b.KeepCopies(ctx, "c1", exact(now), nil))
	if list, err := a.Copies(ctx, "c1", "", "", "", 0); err != nil || names(list) != "repo1" {
		t.Error(list, err)
	}
	if all, err := a.Checks(ctx); err != nil || all["c1"].Status != "s-org-a" {
		t.Error(all, err)
	}
	must(t, a.Close())
	c := connectAs(t, db.Server)
	for _, q := range []string{"update copies set data = '{}'", "update connection_checks set status = 'x'", "truncate copies",
		"insert into copies (tenant_id, connection, kind, repository, id, data) values ('org-b', 'c', 'k', '', '1', '{}')", "insert into connection_checks (tenant_id, connection, status, detail, checked) values ('org-b', 'c', 's', '', now())"} {
		tx, err := c.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, setTenant, "org-a")
		must(t, err)
		if _, err := tx.Exec(ctx, q); err == nil {
			t.Error("accepted:", q)
		}
		must(t, tx.Rollback(ctx))
	}
}

// Much data is deleted in small steps, and all of it.
func TestDeleteManyCopies(t *testing.T) {
	db, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	ids := make([]int, 3*deletedAtOnce+5) // more than messages, which are deleted together with them
	for i := range ids {
		ids[i] = i + 1
	}
	left := func(repository string) int {
		list, err := o.Copies(ctx, "c1", repository, "", "", 0)
		must(t, err)
		return len(list)
	}
	for _, repository := range []string{"1", "2"} {
		must(t, o.SetCopies(ctx, "c1", exact(now), repository, copies("run", ids...)))
	}
	must(t, o.KeepCopies(ctx, "c1", exact(now), []string{"2"}))
	if left("1") != 0 || left("2") != len(ids) {
		t.Error(left("1"), left("2"))
	}
	must(t, storetest.Exec(db.Admin, fmt.Sprintf(`insert into ucg.messages (tenant_id, connection, id, received, sent, kind, repository, run, status, tries, next, detail)
		select 'org-a', 'c1', n, now(), now(), 'pipeline', '1', '1', 'done', 0, now(), '' from generate_series(1, %d) n;
		create function ucg.few() returns trigger language plpgsql as $$ begin if (select count(*) from gone) > %d then raise 'too many at once'; end if; return null; end $$;
		create trigger few after delete on ucg.copies referencing old table as gone for each statement execute function ucg.few();
		create trigger few after delete on ucg.messages referencing old table as gone for each statement execute function ucg.few()`, deletedAtOnce+5, deletedAtOnce)))
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", now))
	if n, err := o.DeleteConnections(ctx, now.Add(time.Hour)); err != nil || n != 1 || left("2") != 0 {
		t.Error(n, err, left("2"))
	}
	if n, err := storetest.Text(db.Admin, "select count(*) from ucg.messages"); err != nil || n != "0" {
		t.Error("messages:", n, err)
	}
}
