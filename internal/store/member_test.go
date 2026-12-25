package store

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/journal"
	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

const idp = "https://login.example"

func member(subject string, role roles.Role, projects ...string) Member {
	return Member{Issuer: idp, Subject: subject, Grant: roles.Grant{Role: role, Projects: projects, AllProjects: projects == nil}}
}

var admin1 = By{Computer: "root"} // the command on the server

func by(subject string) By { return By{Issuer: idp, Subject: subject} }

func TestMembers(t *testing.T) {
	db, a, b := two(t)
	must(t, a.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	dev := member("d1", roles.Developer, "payments", "website")
	must(t, a.SetMember(ctx, by("o1"), dev))
	must(t, a.SetMember(ctx, by("o1"), dev)) // again changes nothing
	if got, err := a.Member(ctx, idp, "d1"); err != nil || !reflect.DeepEqual(got, dev) {
		t.Fatal(got, err)
	}
	for name, err := range map[string]error{
		"another organisation": func() error { _, err := b.Member(ctx, idp, "d1"); return err }(),
		"another provider":     func() error { _, err := a.Member(ctx, "https://other.example", "d1"); return err }(),
		"nobody":               func() error { _, err := a.Member(ctx, idp, "x"); return err }(),
		"remove nobody":        a.RemoveMember(ctx, by("o1"), idp, "x"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Error(name, err)
		}
	}
	// Only an owner changes members, whatever the caller checked before.
	for _, who := range []By{by("d1"), by("x"), {}, {Issuer: "https://other.example", Subject: "o1"}} {
		if err := a.SetMember(ctx, who, member("d1", roles.TenantOwner)); !errors.Is(err, ErrNotAllowed) {
			t.Error(who, err)
		}
		if err := a.RemoveMember(ctx, who, idp, "d1"); !errors.Is(err, ErrNotAllowed) {
			t.Error(who, err)
		}
	}
	if err := a.SetMember(ctx, by("o1"), Member{Issuer: idp, Subject: "d2"}); err == nil {
		t.Error("a member without a role")
	}
	// One owner stays.
	if err := a.RemoveMember(ctx, by("o1"), idp, "o1"); !errors.Is(err, ErrLastOwner) {
		t.Error(err)
	}
	if err := a.SetMember(ctx, by("o1"), member("o1", roles.Auditor)); !errors.Is(err, ErrLastOwner) {
		t.Error(err)
	}
	other := member("o9", roles.TenantOwner)
	other.Issuer = "https://old.example" // an owner at a provider that is not used does not count
	must(t, a.SetMember(ctx, admin1, other))
	if err := a.RemoveMember(ctx, by("o1"), idp, "o1"); !errors.Is(err, ErrLastOwner) {
		t.Error(err)
	}
	must(t, a.SetMember(ctx, by("o1"), member("o2", roles.TenantOwner)))
	must(t, a.RemoveMember(ctx, by("o1"), idp, "o1"))

	list, err := a.Members(ctx, idp)
	if err != nil || len(list) != 2 || list[0].Subject != "d1" || list[1].Subject != "o2" {
		t.Error(list, err)
	}
	must(t, a.Close())
	a = open(t, db) // the rows are what the events say
	if got, err := a.Member(ctx, idp, "d1"); err != nil || !reflect.DeepEqual(got, dev) {
		t.Fatal(got, err)
	}
	events := audit(t, db, "org-a", "")
	if n := count(events, "member changed"); n != 4 {
		t.Error(n)
	}
	if n := count(events, "member removed"); n != 1 {
		t.Error(n)
	}
}

// Who is removed is signed out everywhere, also when a row is put back.
func TestRemovedMemberIsSignedOut(t *testing.T) {
	db := database(t)
	o := open(t, db)
	must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	for n := range 3 {
		s := sampleSession(n)
		s.Issuer, s.Subject = idp, []string{"p", "p", "q"}[n]
		must(t, o.AddSession(ctx, s, now.Add(-time.Hour), now.Add(-time.Hour)))
	}
	must(t, o.SetMember(ctx, by("o1"), member("p", roles.Developer, "a")))
	must(t, storetest.Exec(db.Admin, "create table public.kept as select * from ucg.sessions"))
	must(t, o.RemoveMember(ctx, by("o1"), idp, "p"))
	check := func() {
		t.Helper()
		for n := range 3 {
			if _, err := look(o, sampleSession(n), now); errors.Is(err, ErrNotFound) != (n < 2) {
				t.Error(n, err)
			}
		}
	}
	check()
	must(t, storetest.Exec(db.Admin, "insert into ucg.sessions select * from public.kept where subject = 'p'"))
	check()
	must(t, o.Close())
	o = open(t, db)
	check()
}

// A row that differs from the audit record gives nobody a right.
func TestEditedMember(t *testing.T) {
	for name, q := range map[string]string{
		"role":     "update ucg.members set role = 'tenant-owner', projects = '{}', all_projects = true where subject = 'd1'",
		"projects": "update ucg.members set projects = '{payments,website}' where subject = 'd1'",
		"added":    "insert into ucg.members select tenant_id, issuer, 'x', role, projects, all_projects from ucg.members where subject = 'o1'",
		"put back": "insert into ucg.members select tenant_id, issuer, 'gone', role, projects, all_projects from ucg.members where subject = 'd1'",
		"null":     "alter table ucg.members drop constraint members_projects_check; update ucg.members set projects = array[null]::text[] where subject = 'd1'",
		"removed":  "delete from ucg.members where subject = 'd1'",
	} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			o := open(t, db)
			must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
			must(t, o.SetMember(ctx, by("o1"), member("d1", roles.Developer, "payments")))
			must(t, o.SetMember(ctx, by("o1"), member("gone", roles.Developer, "payments")))
			must(t, o.RemoveMember(ctx, by("o1"), idp, "gone"))
			must(t, storetest.Exec(db.Admin, q))
			subject := map[string]string{"added": "x", "put back": "gone"}[name]
			if subject == "" {
				subject = "d1"
			}
			if m, err := o.Member(ctx, idp, subject); !errors.Is(err, ErrCorrupt) {
				t.Error("used:", m, err)
			}
			if _, err := o.Members(ctx, idp); !errors.Is(err, ErrCorrupt) {
				t.Error("listed:", err)
			}
			must(t, o.Close())
			if _, err := start(db); !errors.Is(err, ErrCorrupt) {
				t.Error("start:", err)
			}
		})
	}
}

// Two owners who remove each other at the same moment do not leave the organisation without one.
func TestOwnersRemoveEachOther(t *testing.T) {
	o := open(t, database(t))
	must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	must(t, o.SetMember(ctx, admin1, member("o2", roles.TenantOwner)))
	var wait sync.WaitGroup
	for range 5 {
		wait.Go(func() { _ = o.RemoveMember(ctx, by("o1"), idp, "o2") })
		wait.Go(func() { _ = o.RemoveMember(ctx, by("o2"), idp, "o1") })
	}
	wait.Wait()
	if list, err := o.Members(ctx, idp); err != nil || len(list) != 1 {
		t.Error(list, err)
	}
}

func TestUnsureMember(t *testing.T) {
	for _, saved := range []bool{true, false} {
		o := open(t, database(t))
		must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
		must(t, o.SetMember(ctx, by("o1"), member("d1", roles.Developer, "a")))
		s := sampleSession(1)
		s.Issuer, s.Subject = idp, "d1"
		must(t, o.AddSession(ctx, s, now.Add(-time.Hour), now.Add(-time.Hour)))
		o.commit = func(ctx context.Context, tx pgx.Tx) error {
			if saved {
				must(t, tx.Commit(ctx))
			}
			return errors.New("connection lost")
		}
		if err := o.RemoveMember(ctx, by("o1"), idp, "d1"); !errors.Is(err, ErrUnsure) {
			t.Fatal(err)
		}
		o.commit = commit
		if _, err := o.Member(ctx, idp, "d1"); errors.Is(err, ErrNotFound) != saved || err != nil && !saved {
			t.Error(saved, err)
		}
		if _, still := o.sessions.Load(s.Hash); still == saved {
			t.Error("session in memory:", still, "removal saved:", saved)
		}
	}
}

func TestReleaseList(t *testing.T) {
	_, a, b := two(t)
	fill(t, a) // r1, r2, r3
	project := sample("r1").Request.Project
	ids := func(o *Organisation, g roles.Grant, before string, limit int) (s string) {
		list, err := o.Releases(ctx, g, before, limit)
		must(t, err)
		for _, r := range list {
			s += r.ID
		}
		return s
	}
	all, own, other := roles.Grant{AllProjects: true}, roles.Grant{Projects: []string{"x", project}}, roles.Grant{Projects: []string{"x"}}
	for _, c := range []struct {
		g      roles.Grant
		before string
		limit  int
		want   string
	}{{all, "", 9, "r3r2r1"}, {own, "", 9, "r3r2r1"}, {own, "", 2, "r3r2"}, {own, "r2", 2, "r1"}, {own, "none", 9, ""}, {own, "\x00", 9, ""}, {other, "", 9, ""}, {other, "r3", 9, ""}, {roles.Grant{}, "", 9, ""}} {
		if got := ids(a, c.g, c.before, c.limit); got != c.want {
			t.Error(c, got)
		}
	}
	hidden := sample("r4")
	hidden.Request.Project = "hidden"
	must(t, a.AddRelease(ctx, hidden))
	if got := ids(a, own, "r4", 9); got != "" {
		t.Error("before shows that a release of another project exists:", got)
	}
	if got := ids(b, all, "", 9); got != "" {
		t.Error("another organisation:", got)
	}
}

func TestEvents(t *testing.T) {
	db, a, _ := two(t)
	fill(t, a)
	want := audit(t, db, "org-a", "")
	var got []AuditEvent
	var before uint64
	for {
		page, next, err := a.Events(ctx, before, 3)
		must(t, err)
		got = append(page, got...)
		if next == 0 {
			break
		}
		before = next
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %v\nwant %v", got, want)
	}
	// An event that was replaced, with a correct hash of its own, does not fit the next one.
	c := connectAs(t, db.Admin)
	e, err := entry(c.QueryRow(ctx, "select seq, time, prev, data, hash from ucg.audit_events where tenant_id = 'org-a' and seq = 3"))
	must(t, err)
	fake := journal.Next(2, e.Prev, e.Time, []byte(strings.Replace(string(e.Data), "r2", "rX", 1)))
	_, err = c.Exec(ctx, "alter table ucg.audit_events disable trigger all")
	must(t, err)
	_, err = c.Exec(ctx, "update ucg.audit_events set data = $1, hash = $2 where tenant_id = 'org-a' and seq = 3", []byte(fake.Data), fake.Hash)
	must(t, err)
	if fake.Hash == e.Hash || !fake.Intact() {
		t.Fatal("control")
	}
	if _, _, err := a.Events(ctx, 0, 100); !errors.Is(err, ErrCorrupt) {
		t.Error("a replaced event was shown:", err)
	}
	_, err = c.Exec(ctx, "update ucg.audit_events set data = $1, hash = $2 where tenant_id = 'org-a' and seq = 3", []byte(e.Data), e.Hash)
	must(t, err)
	_, _, err = a.Events(ctx, 0, 100)
	must(t, err)
	must(t, storetest.Exec(db.Admin, "update ucg.audit_events set data = replace(data::text, 'r2', 'rX')::json where tenant_id = 'org-a' and data::text like '%r2%'"))
	if _, _, err := a.Events(ctx, 0, 100); !errors.Is(err, ErrCorrupt) {
		t.Error("an edited event was shown:", err)
	}
}

// The list of a person must not read all releases of the organisation: they
// share the connection with the releases of everybody.
func TestReleaseListUsesIndex(t *testing.T) {
	db, a, _ := two(t)
	fill(t, a)
	must(t, storetest.Exec(db.Admin, `alter table ucg.releases disable trigger all;
		insert into ucg.releases (tenant_id, id, requested_seq, pipeline_key_id, body_sha256, assurance_level, request, decision, gateway, created, status, reason)
			select tenant_id, 'g' || g, 1000 + g, pipeline_key_id, body_sha256, assurance_level, request, decision, gateway, created, 'denied', reason
			from ucg.releases, generate_series(1, 20000) g where id = 'r1';
		analyze ucg.releases`))
	c := connectAs(t, db.Server)
	_, err := c.Exec(ctx, "select set_config('ucg.tenant', 'org-a', false)")
	must(t, err)
	where, args := releasesOf(roles.Grant{Projects: []string{"x"}}, "", 5)
	rows, _ := c.Query(ctx, "explain (analyze, buffers) "+columns+where, args...)
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	text := strings.Join(plan, "\n")
	pages := 0
	if found := regexp.MustCompile(`Buffers: shared (?:hit=(\d+))? ?(?:read=(\d+))?`).FindStringSubmatch(text); found != nil { // the first line counts all
		hit, _ := strconv.Atoi(found[1])
		read, _ := strconv.Atoi(found[2])
		pages = hit + read
	}
	if pages == 0 || pages > 20 {
		t.Errorf("%d pages read for an empty list:\n%s", pages, text)
	}
}
