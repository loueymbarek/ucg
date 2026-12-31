package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

func sampleKey(id string) Key {
	return Key{ID: id, Name: "ci", Project: "payments", Hash: "h", Expires: now.Add(time.Hour), Created: now, By: "anna"}
}

func samplePolicy(version string, second int) Policy {
	return Policy{Version: version, Content: "content of " + version, Signer: "k", SignedAt: now.Add(time.Duration(second) * time.Second), Expires: now.Add(time.Hour), File: []byte("file of " + version)}
}

func audit(t *testing.T, db storetest.Database, org, release string) []AuditEvent {
	t.Helper()
	_, list, err := Audit(ctx, db.Server, org, release)
	must(t, err)
	return list
}

func count(list []AuditEvent, action string) (n int) {
	for _, e := range list {
		if e.Action == action {
			n++
		}
	}
	return n
}

func TestKeysAreRecordedOnce(t *testing.T) {
	db := database(t)
	p := open(t, db)
	k := sampleKey("k1")
	for range 2 {
		must(t, p.RecordKey(ctx, k))
	}
	for name, change := range map[string]func(*Key){
		"project": func(k *Key) { k.Project = "other" }, "hash": func(k *Key) { k.Hash = "x" }, "expiry": func(k *Key) { k.Expires = k.Expires.Add(time.Hour) }, "name": func(k *Key) { k.Name = "x" },
	} {
		other := k
		change(&other)
		if err := p.RecordKey(ctx, other); !errors.Is(err, ErrKey) {
			t.Error("edited", name, err)
		}
	}
	revoked := k
	revoked.Revoked, revoked.RevokedBy = true, "bob"
	for range 2 {
		must(t, p.RecordKey(ctx, revoked))
	}
	if err := p.RecordKey(ctx, k); !errors.Is(err, ErrKey) {
		t.Error("a revoked key came back:", err)
	}
	must(t, p.Close())
	p = open(t, db)
	if err := p.RecordKey(ctx, k); !errors.Is(err, ErrKey) {
		t.Error("a revoked key came back after a restart:", err)
	}
	k2 := sampleKey("k2") // made and revoked before the server saw it
	k2.Revoked = true
	must(t, p.RecordKey(ctx, k2))
	list := audit(t, db, "org-a", "")
	if count(list, "key created") != 2 || count(list, "key revoked") != 2 {
		t.Fatal(list)
	}
	for _, e := range list {
		if e.Action == "key created" && (e.Actor != "anna (not verified)" || !strings.Contains(e.Target, "k") || time.Since(e.Time) > time.Minute) {
			t.Error(e)
		}
	}
}

func TestPolicyIsRecordedWhenItChanges(t *testing.T) {
	db := database(t)
	p := open(t, db)
	must(t, p.SetPolicy(ctx, samplePolicy("v1", 1)))
	must(t, p.SetPolicy(ctx, samplePolicy("v1", 1)))
	must(t, p.Close())
	p = open(t, db)
	must(t, p.SetPolicy(ctx, samplePolicy("v1", 1)))
	must(t, p.SetPolicy(ctx, samplePolicy("v2", 2)))
	for _, old := range []Policy{samplePolicy("v1", 1), samplePolicy("v1", 2)} {
		if err := p.SetPolicy(ctx, old); !errors.Is(err, ErrPolicyOld) {
			t.Error(old, err)
		}
	}
	must(t, p.SetPolicy(ctx, samplePolicy("v1", 3)))
	if n := count(audit(t, db, "org-a", ""), "policy in use"); n != 3 {
		t.Fatal(n)
	}
	for _, bad := range []Policy{{}, {Version: "v"}, {Version: "v", Content: "c", Signer: "k", Expires: now}, {Version: "v", Signer: "k", SignedAt: now, Expires: now.Add(time.Hour)}, {Signer: "k", SignedAt: now.Add(time.Hour), Expires: now}} {
		if err := p.SetPolicy(ctx, bad); err == nil {
			t.Error("accepted", bad)
		}
	}
	// An upgrade changes the built-in rules and so the version, but the signed file is the same.
	upgraded := samplePolicy("v1", 3)
	upgraded.Version = "v1 with new rules"
	for range 2 {
		must(t, p.SetPolicy(ctx, upgraded))
	}
	// Going back to task 1.5 leaves an event without a signature. It does not open the way for an old policy.
	must(t, p.tx(ctx, &event{Type: "policy", Policy: "v0"}, nothing))
	must(t, p.Close())
	p = open(t, db)
	if err := p.SetPolicy(ctx, samplePolicy("v2", 2)); !errors.Is(err, ErrPolicyOld) {
		t.Error(err)
	}
	must(t, p.SetPolicy(ctx, samplePolicy("v1", 3)))
	if n := count(audit(t, db, "org-a", ""), "policy in use"); n != 6 {
		t.Error(n)
	}
}

// A lost answer must not lead to the same event twice: the next start would call that damage.
func TestUnsureAuditEvents(t *testing.T) {
	for _, saved := range []bool{true, false} {
		db := database(t)
		p := open(t, db)
		for name, do := range map[string]func() error{
			"key":     func() error { return p.RecordKey(ctx, sampleKey("k1")) },
			"policy":  func() error { return p.SetPolicy(ctx, samplePolicy("v1", 1)) },
			"refusal": func() error { return p.AddRefusal(ctx, Refusal{Gateway: "gw-a", GrantID: "g", Detail: "used"}) },
		} {
			p.commit = func(ctx context.Context, tx pgx.Tx) error {
				if saved {
					must(t, tx.Commit(ctx))
				}
				return errors.New("lost")
			}
			if err := do(); !errors.Is(err, ErrUnsure) {
				t.Fatal(name, err)
			}
			p.commit = commit
			must(t, do())
			must(t, do())
		}
		must(t, p.Close())
		open(t, db)
		list := audit(t, db, "org-a", "")
		if count(list, "key created") != 1 || count(list, "policy in use") != 1 || count(list, "refused") != 1 {
			t.Error("saved:", saved, list)
		}
	}
}

func TestRefusalsHaveALimit(t *testing.T) {
	db := database(t)
	p := open(t, db)
	add := func(from, to int, r Refusal) {
		for i := from; i < to; i++ {
			r.Detail = fmt.Sprint(i)
			must(t, p.AddRefusal(ctx, r))
		}
	}
	add(0, maxRefusals-1, Refusal{KeyID: "k1", Code: "WRONG_PROJECT"})
	must(t, p.Close())
	p = open(t, db) // a restart does not start the count again
	add(maxRefusals, maxRefusals+10, Refusal{KeyID: "k1", Code: "WRONG_PROJECT"})
	add(0, 2, Refusal{KeyID: "k2", Code: "WRONG_PROJECT"})
	add(0, 2, Refusal{Gateway: "k1"}) // a gateway with the name of a key
	list := audit(t, db, "org-a", "")
	if time.Now().Truncate(time.Hour) != list[0].Time.Local().Truncate(time.Hour) {
		t.Skip("a new hour began")
	}
	if count(list, "refused") != maxRefusals+4 || count(list, "more refusals, not saved") != 1 {
		t.Fatal(count(list, "refused"), count(list, "more refusals, not saved"))
	}
	// In the next hour they are saved again.
	w := p.admin.windows["key k1"]
	w.hour--
	p.admin.windows["key k1"] = w
	add(100, 101, Refusal{KeyID: "k1"})
	if n := count(audit(t, db, "org-a", ""), "refused"); n != maxRefusals+5 {
		t.Fatal(n)
	}
}

func TestTimeline(t *testing.T) {
	db, a, b := two(t)
	must(t, a.RecordKey(ctx, sampleKey("k1")))
	fill(t, a)
	must(t, a.AddRefusal(ctx, Refusal{Gateway: "gw-a", Release: "r1", GrantID: "g1", Detail: "grant was already used"}))
	must(t, b.AddRelease(ctx, sample("b1")))
	// The server is still running and holds its lock.
	var got []string
	for _, e := range audit(t, db, "org-a", "r1") {
		got = append(got, e.Actor+": "+e.Action+" "+e.Target)
	}
	want := []string{"pipeline key k1 (ci): requested release r1", "policy v: allowed release r1", "server: grant issued grant g1", "gateway gw-a: deployment failed release r1", "gateway gw-a: refused grant g1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
	for _, x := range [][2]string{{"org-a", "b1"}, {"org-b", "r1"}, {"org-a", "nothing"}} {
		if _, list, err := Audit(ctx, db.Server, x[0], x[1]); !errors.Is(err, ErrNotFound) || len(list) != 0 {
			t.Error(x, list, err)
		}
	}
	if _, _, err := Audit(ctx, db.Server, "org-x", ""); !errors.Is(err, ErrNoOrganisation) {
		t.Error(err)
	}
	if _, _, err := Audit(ctx, db.Admin, "org-a", ""); !errors.Is(err, ErrPowerful) {
		t.Error(err)
	}
}

// First part of AT-034.
func TestAuditRefusesABrokenChain(t *testing.T) {
	for name, sql := range map[string]string{
		"changed":   `update ucg.audit_events set data = replace(data::text, 'anna', 'eve')::json where data::text like '%"type":"key_created"%'`,
		"missing":   `delete from ucg.audit_events where data::text like '%"type":"policy"%'`,
		"reordered": "update ucg.audit_events set seq = -seq where seq in (2, 3); update ucg.audit_events set seq = 5 + seq where seq < 0",
		"release":   "update ucg.releases set status = 'succeeded' where id = 'r1'",
	} {
		db := database(t)
		p := open(t, db)
		must(t, p.RecordKey(ctx, sampleKey("k1")))
		must(t, p.SetPolicy(ctx, samplePolicy("v1", 1)))
		fill(t, p)
		must(t, storetest.Exec(db.Admin, "alter table ucg.audit_events disable trigger all; alter table ucg.audit_events drop constraint audit_events_seq_check; "+sql+"; alter table ucg.audit_events enable trigger all"))
		if _, list, err := Audit(ctx, db.Server, "org-a", "r1"); !errors.Is(err, ErrCorrupt) || list != nil {
			t.Error(name, list, err)
		}
	}
}

// Reading while the server writes must not look like damage.
func TestAuditWhileTheServerWrites(t *testing.T) {
	db := database(t)
	p := open(t, db)
	done := make(chan error)
	go func() {
		for i := range 150 {
			id := fmt.Sprint("r", i)
			if err := errors.Join(p.AddRelease(ctx, sample(id)), p.AddGrant(ctx, sample(id), sampleGrant("g"+id))); err != nil {
				done <- err
				return
			}
		}
		close(done)
	}()
	for {
		select {
		case err := <-done:
			must(t, err)
			return
		default:
			audit(t, db, "org-a", "")
		}
	}
}

// The databases of tasks 1.3 and 1.7 need more migrations, and keep their records.
func TestUpgradeToCompleteAudit(t *testing.T) {
	for _, version := range []string{"2", "3", "4"} {
		db := database(t)
		p := open(t, db)
		fill(t, p)
		must(t, p.Close())
		must(t, storetest.Exec(db.Admin, "drop table ucg.members; drop table ucg.connections; drop table ucg.connection_checks; drop table ucg.copies; drop table ucg.webhook_secrets; drop table ucg.messages; drop table ucg.evidence_files; drop table ucg.evidence; alter table ucg.releases drop column project, drop column cross_check, drop column identity, drop column approvals; drop index ucg.releases_waiting; "+map[bool]string{true: "drop table ucg.sessions; "}[version != "4"]+"alter table ucg.audit_events drop column ended; delete from ucg.schema_migrations where version > "+version))
		if _, err := start(db); !errors.Is(err, ErrMigration) {
			t.Fatal(err)
		}
		must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
		p = open(t, db)
		// The old releases have their project.
		if list, err := p.Releases(ctx, roles.Grant{Projects: []string{sample("r1").Request.Project}}, "", 9); err != nil || len(list) != 3 {
			t.Error(version, len(list), err)
		}
		must(t, p.RecordKey(ctx, sampleKey("k1")))
		must(t, p.AddSession(ctx, sampleSession(1), now, now))
	}
}

// An event that the next start would call damage is never written.
func TestImpossibleEventIsNotSaved(t *testing.T) {
	db := database(t)
	p := open(t, db)
	must(t, p.RecordKey(ctx, sampleKey("k1")))
	gone := sampleKey("gone")
	gone.Revoked, gone.RevokedAt = true, now
	must(t, p.RecordKey(ctx, gone))
	must(t, p.SetPolicy(ctx, samplePolicy("w", 2)))
	k := sampleKey("k1")
	for _, ev := range []event{{Type: "key_created", Key: &k}, {Type: "key_created", Key: &Key{}}, {Type: "key_created"}, {Type: "key_revoked", Revocation: &revocation{KeyID: "k2"}}, {Type: "policy"}, {Type: "refused"}, {Type: "signed_in"}, {Type: "signed_in", Person: &signed{Session: "x"}}, {Type: "signed_out"}, {Type: "member_set"}, {Type: "member_set", Member: &memberChange{}},
		{Type: "member_set", Member: &memberChange{Member: Member{Subject: "x", Grant: member("x", "developer").Grant}}},
		{Type: "member_set", Member: &memberChange{Member: Member{Issuer: idp, Grant: member("x", "developer").Grant}}},
		{Type: "member_set", Member: &memberChange{Member: Member{Issuer: idp, Subject: "x"}}},
		{Type: "key_revoked"}, {Type: "key_revoked", Revocation: &revocation{KeyID: "gone"}},
		{Type: "signed_in", Person: &signed{Subject: "x"}}, {Type: "policy", Policy: "v", Signed: new(samplePolicy("v", 1))}, {Type: "member_removed"}, {Type: "member_removed", Member: &memberChange{Member: member("x", "developer")}}} {
		if err := p.tx(ctx, &ev, nothing); err == nil {
			t.Errorf("saved: %+v", ev)
		}
	}
	must(t, p.Close())
	open(t, db)
}

// Old ledgers have their own limit, also after a restart.
func TestRollbacksAreLimited(t *testing.T) {
	db := database(t)
	o := open(t, db)
	for i := range maxRefusals + 10 {
		if i == 7 {
			o.Close()
			o = open(t, db)
		}
		must(t, o.AddRollback(ctx, "gw-a", Position{"ep", uint64(i), "h"}, "n"))
	}
	must(t, o.AddRefusal(ctx, Refusal{Gateway: "gw-a", GrantID: "g", Detail: "x"}))
	must(t, o.AddRollback(ctx, "gw-b", Position{"ep", 1, "h"}, "n"))
	list := audit(t, db, "org-a", "")
	if count(list, "refused") != maxRefusals+2 || count(list, "more refusals, not saved") != 1 {
		t.Error(count(list, "refused"), count(list, "more refusals, not saved"))
	}
}

// An expired release gets no grant any more, and a release with a grant does not expire.
func TestExpire(t *testing.T) {
	db := database(t)
	o := open(t, db)
	for _, id := range []string{"r1", "r2"} {
		must(t, o.AddRelease(ctx, sample(id)))
	}
	must(t, o.Expire(ctx, "r1", "too late"))
	must(t, o.AddGrant(ctx, sample("r2"), sampleGrant("g2")))
	for _, id := range []string{"r1", "r2", "none"} {
		if err := o.Expire(ctx, id, "again"); !errors.Is(err, ErrNotFound) {
			t.Error(id, err)
		}
	}
	if err := o.AddGrant(ctx, sample("r1"), sampleGrant("g1")); err == nil {
		t.Error("an expired release got a grant")
	}
	if r, err := o.Release(ctx, "r1"); err != nil || r.Status != StatusExpired || r.Reason != "too late" {
		t.Error(r, err)
	}
	if n := count(audit(t, db, "org-a", "r1"), "not deployed"); n != 1 {
		t.Error(n)
	}
}

// FR-137: refusals show the level too, when it is known. The same refusal is still saved once.
func TestRefusalShowsTheLevel(t *testing.T) {
	db := database(t)
	o := open(t, db)
	must(t, o.AddRefusal(ctx, Refusal{Gateway: "gw", GrantID: "g1", Detail: "used"}))
	must(t, o.AddRefusal(ctx, Refusal{Gateway: "gw", GrantID: "g1", Detail: "used", Level: 1})) // after an upgrade
	must(t, o.AddRefusal(ctx, Refusal{Gateway: "gw", GrantID: "g2", Detail: "used", Level: 1}))
	must(t, o.AddRefusal(ctx, Refusal{Gateway: "gw", GrantID: "g2", Code: "RESULT_CONFLICT", Detail: "other", Level: 2}))
	must(t, o.AddRefusal(ctx, Refusal{KeyID: "ci:main", Code: "TOO_MANY_RELEASES", Detail: "many", Level: 2}))
	var got []string
	for _, e := range audit(t, db, o.id, "") {
		if strings.Contains(e.Action, "refused") {
			got = append(got, e.Detail)
		}
	}
	want := []string{"used", "used, assurance level L1", "RESULT_CONFLICT: other, assurance level L2", "TOO_MANY_RELEASES: many, assurance level L2"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// Records of an older version have no file and no mode. They stay readable.
func TestOldPolicyRecords(t *testing.T) {
	db := database(t)
	o := open(t, db)
	must(t, o.change(ctx, func() (*event, error) {
		p := samplePolicy("v0", 0)
		p.File = nil
		return &event{Type: "policy", Policy: "v0", Signed: &p}, nil
	}, nothing))
	must(t, o.change(ctx, func() (*event, error) { return &event{Type: "policy", Policy: "older"}, nil }, nothing))
	must(t, o.SetPolicy(ctx, samplePolicy("v1", 1)))
	list, err := Policies(ctx, db.Server, o.id)
	if err != nil || len(list) != 3 || list[0].Version != "v0" || list[0].File != nil || list[0].Signer != "k" || list[1].Version != "older" || string(list[2].File) != "file of v1" {
		t.Fatal(list, err)
	}
	if o.admin.policy.File != nil || o.admin.newest.File != nil {
		t.Error("the file stays in memory")
	}
	p := samplePolicy("v2", 2)
	p.File = nil
	if o.SetPolicy(ctx, p) == nil {
		t.Error("recorded a policy without its file")
	}
}
