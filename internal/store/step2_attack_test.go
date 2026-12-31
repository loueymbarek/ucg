package store

import (
	"errors"
	"testing"

	"guardian/internal/store/storetest"
)

// asServerUser changes releases with nothing but what the server's database user may do.
func asServerUser(t *testing.T, db storetest.Database, sql string) {
	t.Helper()
	must(t, storetest.Exec(db.Server, "begin; select set_config('ucg.tenant', 'org-a', true); "+sql+"; commit"))
}

// A rejected release never got a grant, so no ledger can refuse it later. The audit record says that it ended. The
// server's database user sets it back to waiting and removes the list of approvals. After one new approval, a grant
// must still not be made.
func TestAttackStep2RejectedLivesAgain(t *testing.T) {
	db := database(t)
	o := open(t, db)
	r := waits(t, o, "w1", 1)
	must(t, o.Answer(ctx, r, yes(idp, "bob"), false))
	asServerUser(t, db, "update ucg.releases set status = 'waiting_approval', approvals = null, reason = '' where id = 'w1'")
	must(t, o.Answer(ctx, read(t, o, "w1"), yes(idp, "ana"), true))
	if err := o.AddGrant(ctx, read(t, o, "w1"), sampleGrant("g1")); !errors.Is(err, ErrCorrupt) {
		t.Error(err, "a grant for a release that a person rejected: the end is only looked for after the first approval of the table")
	}
}

// The same with the approvals left in place: the end is after them, and it is found.
func TestAttackStep2ExpiredAfterApprovalStaysEnded(t *testing.T) {
	db := database(t)
	o := open(t, db)
	// Texts that look like the end of another release, or are hard for the database.
	hostile := "\x00 \\ \" {\"type\":\"expired\",\"id\":\"w2\""
	w1, w2 := waits(t, o, "w1", 1), waits(t, o, "w2", 1)
	a := yes(idp, "ana")
	a.Comment = hostile
	must(t, o.Answer(ctx, w1, a, true))
	must(t, o.Answer(ctx, w2, a, true))
	must(t, o.Expire(ctx, "w1", "late"))
	asServerUser(t, db, "update ucg.releases set status = 'pending', reason = '' where id = 'w1'")
	if err := o.AddGrant(ctx, read(t, o, "w1"), sampleGrant("g1")); !errors.Is(err, ErrCorrupt) {
		t.Error("expired, then set back:", err)
	}
	// A database from before migration 14: the column is made for the events that are there.
	must(t, o.Close())
	must(t, storetest.Exec(db.Admin, "alter table ucg.audit_events drop column ended; drop table ucg.evidence_files; drop table ucg.evidence; delete from ucg.schema_migrations where version >= 14"))
	asServerUser(t, db, "update ucg.releases set status = 'expired', reason = 'late' where id = 'w1'")
	must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
	ended, err := storetest.Text(db.Admin, "select string_agg(ended, ',' order by seq) from ucg.audit_events where ended is not null")
	must(t, err)
	if ended != "w1" {
		t.Error("ended after the upgrade:", ended)
	}
	o = open(t, db)
	asServerUser(t, db, "update ucg.releases set status = 'pending', reason = '' where id = 'w1'")
	if err := o.AddGrant(ctx, read(t, o, "w1"), sampleGrant("g1")); !errors.Is(err, ErrCorrupt) {
		t.Error("after the upgrade:", err)
	}
	// And the comment of one release does not end another one.
	must(t, o.AddGrant(ctx, read(t, o, "w2"), sampleGrant("g2")))
}
