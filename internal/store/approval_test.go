package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/policy"
	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

// waits adds a release that needs so many approvals, and people who can give them.
func waits(t *testing.T, o *Organisation, id string, approvals int) *Release {
	t.Helper()
	for _, m := range []Member{{Issuer: idp, Subject: "ana"}, {Issuer: idp, Subject: "bob"}, {Issuer: "https://old.example", Subject: "ana-before"}} {
		m.Grant = roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"production"}}
		must(t, o.SetMember(ctx, admin1, m))
	}
	r := sample(id)
	r.Status, r.Decision.Approvals, r.Decision.ApprovalMinutes, r.Decision.Obligations = StatusWaiting, approvals, 60, []string{policy.HumanApproval}
	must(t, o.AddRelease(ctx, r))
	return read(t, o, id)
}

func read(t *testing.T, o *Organisation, id string) *Release {
	t.Helper()
	r, err := o.Release(ctx, id)
	must(t, err)
	return r
}

func yes(issuer, person string) Approval { return Approval{Time: now, Issuer: issuer, Person: person} }

// An answer to an old copy of the release is not saved, so two answers never overwrite each other.
func TestAnswerToAnOldCopy(t *testing.T) {
	db := database(t)
	o := open(t, db)
	old := waits(t, o, "w1", 2)
	must(t, o.Answer(ctx, old, yes(idp, "ana"), true))
	for _, approve := range []bool{true, false} {
		if err := o.Answer(ctx, old, yes(idp, "bob"), approve); !errors.Is(err, ErrNotWaiting) {
			t.Error(approve, err)
		}
	}
	if err := o.AddGrant(ctx, read(t, o, "w1"), sampleGrant("g1")); !errors.Is(err, ErrNotApproved) {
		t.Error("a grant with one of two approvals:", err)
	}
	must(t, o.Answer(ctx, read(t, o, "w1"), yes(idp, "bob"), true))
	if err := o.Answer(ctx, read(t, o, "w1"), yes(idp, "bob"), false); !errors.Is(err, ErrNotWaiting) {
		t.Error("rejected after the approval:", err)
	}
	must(t, o.AddGrant(ctx, read(t, o, "w1"), sampleGrant("g1")))
	if err := o.Answer(ctx, &Release{ID: "none", Request: old.Request, Decision: old.Decision}, yes(idp, "bob"), true); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	must(t, o.Close())
	open(t, db) // the records fit together
}

// One person can have an ID at the old and at the new identity provider.
func TestApprovalsOfTwoProviders(t *testing.T) {
	o := open(t, database(t))
	r := waits(t, o, "w1", 2)
	must(t, o.Answer(ctx, r, yes("https://old.example", "ana-before"), true))
	must(t, o.Answer(ctx, read(t, o, "w1"), yes(idp, "ana"), true))
	if r = read(t, o, "w1"); r.Status != StatusWaiting || len(r.Approvals) != 2 {
		t.Fatal(r.Status, r.Approvals)
	}
	must(t, o.Answer(ctx, r, yes(idp, "bob"), true))
	if r = read(t, o, "w1"); r.Status != StatusPending {
		t.Error(r.Status)
	}
}

// A person who gets the right back can answer again, and then the first approval counts.
func TestRightComesBack(t *testing.T) {
	o := open(t, database(t))
	r := waits(t, o, "w1", 2)
	must(t, o.Answer(ctx, r, yes(idp, "ana"), true))
	must(t, o.RemoveMember(ctx, admin1, idp, "ana"))
	if err := o.Answer(ctx, read(t, o, "w1"), yes(idp, "ana"), true); !errors.Is(err, ErrNotApprover) {
		t.Error(err)
	}
	must(t, o.Answer(ctx, read(t, o, "w1"), yes(idp, "bob"), true))
	if r = read(t, o, "w1"); r.Status != StatusWaiting {
		t.Fatal(r.Status)
	}
	must(t, o.SetMember(ctx, admin1, Member{Issuer: idp, Subject: "ana", Grant: roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"production"}}}))
	must(t, o.Answer(ctx, r, yes(idp, "ana"), true))
	if r = read(t, o, "w1"); r.Status != StatusPending {
		t.Error(r.Status)
	}
}

// Every change of an approval in the tables is damage.
func TestChangedApprovals(t *testing.T) {
	for _, change := range []string{
		"update ucg.releases set approvals = null", "update ucg.releases set status = 'waiting_approval'",
		`update ucg.releases set approvals = replace(approvals::text, 'ana', 'bob')::json`,
		`update ucg.members set approves = '{production,test}' where subject = 'ana'`, `update ucg.members set accounts = '{"https://a.example":"x:1"}' where subject = 'ana'`, `update ucg.members set accounts = '[]' where subject = 'ana'`,
	} {
		db := database(t)
		o := open(t, db)
		must(t, o.Answer(ctx, waits(t, o, "w1", 1), yes(idp, "ana"), true))
		must(t, o.Close())
		must(t, storetest.Exec(db.Admin, change))
		if _, err := start(db); !errors.Is(err, ErrCorrupt) {
			t.Error(change, err)
		}
	}
}

func TestUntil(t *testing.T) {
	r := sample("r")
	r.Decision.ApprovalMinutes = 30
	is := func(want time.Duration) {
		t.Helper()
		if got := r.Until().Sub(r.Created); got != want {
			t.Error(got, want)
		}
	}
	is(10 * time.Minute)
	r.Status = StatusWaiting
	is(30 * time.Minute)
	r.Approvals = []Approval{{Time: now}, {Time: now.Add(20 * time.Minute)}}
	is(30 * time.Minute)
	r.Status = StatusPending
	is(30 * time.Minute)
	r.Approvals[1].Time = now.Add(25 * time.Minute)
	is(35 * time.Minute)
}

// Two members with the same CI account are one person.
func TestTwoMembersWithOneAccount(t *testing.T) {
	o := open(t, database(t))
	ci := "https://gitlab.example"
	r := sample("w2")
	r.Status, r.Decision.Approvals, r.Decision.ApprovalMinutes, r.Decision.Obligations = StatusWaiting, 2, 60, []string{policy.HumanApproval}
	r.KeyID, r.Level = "ci:x", 2
	r.Identity = &Identity{Issuer: ci, StarterClaim: "login", Starter: "zoe"}
	must(t, o.AddRelease(ctx, r))
	for person, account := range map[string]string{"ana": "login:Ana", "bob": "login:ana", "eve": "login:eve"} {
		must(t, o.SetMember(ctx, admin1, Member{Issuer: idp, Subject: person, Grant: roles.Grant{Role: roles.SecurityAdmin, AllProjects: true,
			Approves: []string{"production"}, Accounts: map[string]string{ci: account}}}))
	}
	for _, c := range []struct{ person, status string }{{"ana", StatusWaiting}, {"bob", StatusWaiting}, {"eve", StatusPending}} {
		must(t, o.Answer(ctx, read(t, o, "w2"), yes(idp, c.person), true))
		if r = read(t, o, "w2"); r.Status != c.status {
			t.Fatal(c.person, r.Status)
		}
	}
}

// Before a grant, each approval is found again in the audit record.
func TestApprovalMustBeRecorded(t *testing.T) {
	free := "alter table ucg.audit_events disable trigger all; "
	for name, c := range map[string]struct {
		reject bool
		change string
	}{
		"a rejection as an approval": {true, `update ucg.releases set status = 'pending', reason = '', approvals = (select json_build_array(json_build_object('event', seq, 'time', data->'approval'->'time', 'issuer', data->'approval'->'issuer', 'subject', data->'approval'->'subject')) from ucg.audit_events where data::text like '%"type":"rejected"%')`},
		"another person":             {false, `update ucg.releases set approvals = replace(approvals::text, 'ana', 'bob')::json`},
		"an edited event":            {false, free + `update ucg.audit_events set time = time + interval '1 second' where data::text like '%"type":"approved"%'`},
		"an event without a person":  {false, `update ucg.releases set approvals = replace(approvals::text, '"event":' || (select seq from ucg.audit_events where data::text like '%"type":"approved"%'), '"event":' || (select seq from ucg.audit_events where data::text like '%"type":"requested"%'))::json`},
	} {
		db := database(t)
		o := open(t, db)
		must(t, o.Answer(ctx, waits(t, o, "w1", 1), yes(idp, "ana"), !c.reject))
		if r := read(t, o, "w1"); c.reject && r.Reason != "a person rejected this release" {
			t.Error(r.Reason)
		}
		must(t, storetest.Exec(db.Admin, c.change))
		if r := read(t, o, "w1"); len(r.Approvals) != 1 {
			t.Fatal(name, r.Approvals)
		} else if err := o.AddGrant(ctx, r, sampleGrant("g1")); !errors.Is(err, ErrCorrupt) {
			t.Error(name, err)
		}
	}
}

// A decision that asks for people but does not say how many gets no grant.
func TestApprovalsWithoutANumber(t *testing.T) {
	o := open(t, database(t))
	r := waits(t, o, "w1", 1)
	r.Decision.Approvals = 0
	if o.enough(r, nil) || o.enough(r, []Approval{yes(idp, "ana")}) {
		t.Error("enough")
	}
}

// Nobody knows who asked with a key, so members who share an account anywhere are one person.
func TestOnePersonWithSeveralMembers(t *testing.T) {
	o := open(t, database(t))
	waits(t, o, "w1", 2)
	for person, accounts := range map[string]map[string]string{
		"ana": {"https://gitlab.example": "id:42"}, "bob": {"https://github.example": "id:7"}, "eve": {"https://gitlab.example": "id:7"},
		"link": {"https://gitlab.example": "ID:42", "https://github.example": "id:7"}, // approves nothing, but shows that ana is bob
	} {
		must(t, o.SetMember(ctx, admin1, Member{Issuer: idp, Subject: person, Grant: roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"production"}, Accounts: accounts}}))
	}
	for _, c := range []struct{ person, status string }{{"ana", StatusWaiting}, {"link", StatusWaiting}, {"bob", StatusWaiting}, {"eve", StatusPending}} {
		must(t, o.Answer(ctx, read(t, o, "w1"), yes(idp, c.person), true))
		if r := read(t, o, "w1"); r.Status != c.status {
			t.Fatal(c.person, r.Status)
		}
	}
}

// A release that ended gets no grant, also when somebody changes the table and the approvals are real.
func TestEndedReleaseStaysEnded(t *testing.T) {
	for _, end := range []string{"rejected", "expired"} {
		db := database(t)
		o := open(t, db)
		r := waits(t, o, "w1", 1)
		if end == "rejected" { // two approvals, but the first did not count at that moment
			r = sample("w2")
			r.Status, r.Decision.Approvals, r.Decision.ApprovalMinutes, r.Decision.Obligations = StatusWaiting, 2, 60, []string{policy.HumanApproval}
			must(t, o.AddRelease(ctx, r))
			must(t, o.Answer(ctx, r, yes(idp, "ana"), true))
			must(t, o.RemoveMember(ctx, admin1, idp, "ana"))
			must(t, o.Answer(ctx, read(t, o, "w2"), yes(idp, "bob"), true))
			must(t, o.SetMember(ctx, admin1, Member{Issuer: idp, Subject: "ana", Grant: roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"production"}}}))
			must(t, o.Answer(ctx, read(t, o, "w2"), yes(idp, "bob"), false))
		} else {
			must(t, o.Answer(ctx, r, yes(idp, "ana"), true))
			must(t, o.Expire(ctx, "w1", "late"))
		}
		must(t, storetest.Exec(db.Admin, "update ucg.releases set status = 'pending', reason = '' where id = '"+r.ID+"'"))
		if err := o.AddGrant(ctx, read(t, o, r.ID), sampleGrant("g1")); !errors.Is(err, ErrCorrupt) {
			t.Error(end, err)
		}
	}
}

// The list of waiting releases has only those of the gateway that wait for people.
func TestWaitingList(t *testing.T) {
	o := open(t, database(t))
	waits(t, o, "w1", 1)
	waits(t, o, "w2", 1)
	must(t, o.AddRelease(ctx, sample("r1")))
	list, err := o.Waiting(ctx, "gw-a")
	if err != nil || len(list) != 2 || list[0].ID != "w1" {
		t.Error(len(list), err)
	}
	if list, err = o.Waiting(ctx, "gw-b"); err != nil || len(list) != 0 {
		t.Error(len(list), err)
	}
}

// Before a grant, UCG looks for an end of the release after its first approval. A pipeline that asks very often
// meanwhile must not make that slow: it would stop the grants of all organisations.
func TestEndIsFoundWithAnIndex(t *testing.T) {
	db := database(t)
	o := open(t, db)
	r := waits(t, o, "w1", 1)
	must(t, o.Answer(ctx, r, yes(idp, "ana"), true))
	must(t, storetest.Exec(db.Admin, `insert into ucg.audit_events (tenant_id, seq, time, prev, data, hash)
		select tenant_id, seq + n, time, prev, ('{"type":"requested","x":"' || repeat('w1 ', 300) || '"}')::json, hash from ucg.audit_events, generate_series(1, 20000) n
		where seq = (select max(seq) from ucg.audit_events)`))
	must(t, storetest.Exec(db.Admin, "analyze ucg.audit_events"))
	err := o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		rows, _ := tx.Query(ctx, "explain (analyze, buffers) "+entries+laterEnd, int64(1), "w1")
		plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if text := strings.Join(plan, "\n"); !strings.Contains(text, "audit_events_ended") || strings.Contains(text, "Seq Scan") {
			t.Error(text)
		}
		return err
	})
	must(t, err)
}

func TestKnowsStarter(t *testing.T) {
	var nobody *Identity
	if nobody.KnowsStarter() || (&Identity{StarterClaim: "user_id"}).KnowsStarter() || (&Identity{Starter: "7"}).KnowsStarter() || !(&Identity{StarterClaim: "user_id", Starter: "7"}).KnowsStarter() {
		t.Error("the starter is known only with the claim and its value")
	}
}
