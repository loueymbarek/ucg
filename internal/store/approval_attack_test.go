package store

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"guardian/internal/journal"
	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

// An answer whose commit is unsure is either fully there or not at all.
func TestAttackUnsureAnswers(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, approve := range []bool{true, false} {
			db := database(t)
			o := open(t, db)
			r := waits(t, o, "w1", 1)
			o.commit = func(ctx context.Context, tx pgx.Tx) error {
				if saved {
					must(t, tx.Commit(ctx))
				}
				return errors.New("connection lost")
			}
			if err := o.Answer(ctx, r, yes(idp, "ana"), approve); !errors.Is(err, ErrUnsure) {
				t.Fatal(err)
			}
			o.commit = commit
			now := read(t, o, "w1")
			if (now.Status != StatusWaiting) != saved {
				t.Fatal(saved, approve, now.Status)
			}
			if err := o.Answer(ctx, r, yes(idp, "bob"), true); saved != errors.Is(err, ErrNotWaiting) {
				t.Error(saved, approve, err)
			}
			must(t, o.Close())
			open(t, db)
		}
	}
}

// The removal of an approver whose commit is unsure counts for the next grant, if it was saved.
func TestAttackUnsureRemovalThenGrant(t *testing.T) {
	for _, saved := range []bool{true, false} {
		o := open(t, database(t))
		must(t, o.Answer(ctx, waits(t, o, "w1", 1), yes(idp, "ana"), true))
		r := read(t, o, "w1")
		o.commit = func(ctx context.Context, tx pgx.Tx) error {
			if saved {
				must(t, tx.Commit(ctx))
			}
			return errors.New("connection lost")
		}
		if err := o.RemoveMember(ctx, admin1, idp, "ana"); !errors.Is(err, ErrUnsure) {
			t.Fatal(err)
		}
		o.commit = commit
		if err := o.AddGrant(ctx, r, sampleGrant("g1")); errors.Is(err, ErrNotApproved) != saved || !saved && err != nil {
			t.Error(saved, err)
		}
	}
}

// Somebody with the database user of the server changes rows while the server runs. Nothing
// that lacks approvals gets a grant.
func TestAttackForgedRevival(t *testing.T) {
	for name, change := range map[string]string{
		"a rejected release":     "update ucg.releases set status = 'pending'",
		"one approval twice":     "update ucg.releases set status = 'pending', approvals = (select ('[' || (approvals->0)::text || ',' || (approvals->0)::text || ']')::json from ucg.releases where id = 'w1')",
		"a second person added":  "update ucg.releases set status = 'pending', approvals = (select ('[' || (approvals->0)::text || ',' || replace((approvals->0)::text, 'ana', 'bob') || ']')::json from ucg.releases where id = 'w1')",
		"a member row added too": "insert into ucg.members (tenant_id, issuer, subject, role, projects, all_projects, approves) values ('org-a', 'https://idp.example', 'eve', 'tenant-owner', '{}', true, '{production}'); update ucg.releases set status = 'pending'",
	} {
		db := database(t)
		o := open(t, db)
		must(t, o.Answer(ctx, waits(t, o, "w1", 2), yes(idp, "ana"), true))
		if name == "a rejected release" {
			must(t, o.Answer(ctx, read(t, o, "w1"), yes(idp, "bob"), false))
		}
		must(t, storetest.Exec(db.Admin, change))
		r := read(t, o, "w1")
		if err := o.AddGrant(ctx, r, sampleGrant("g1")); err == nil {
			t.Error(name, "got a grant")
		}
	}
}

// A database of the version before approvals, with members and releases, is upgraded.
func TestAttackUpgradeBeforeApprovals(t *testing.T) {
	db := empty(t)
	cfg, err := parse(db.Owner)
	must(t, err)
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(t, err)
	defer closeConn(c)
	old := fstest.MapFS{}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	must(t, err)
	for _, name := range names {
		if name < "migrations/0009" {
			b, err := migrations.ReadFile(name)
			must(t, err)
			old[name] = &fstest.MapFile{Data: b}
		}
	}
	must(t, migrate(ctx, c, old, "org-a"))
	tx, err := c.Begin(ctx)
	must(t, err)
	_, err = tx.Exec(ctx, setTenant, "org-a")
	must(t, err)
	seq, head, err := last(ctx, tx)
	must(t, err)
	add := func(ev event) uint64 {
		data, err := json.Marshal(ev)
		must(t, err)
		e := journal.Next(seq, head, now, data)
		must(t, insert(ctx, tx, "org-a", e))
		seq, head = e.Seq, e.Hash
		return seq
	}
	if seq == 0 {
		add(event{Type: "organisation_added", Tenant: "org-a"})
	}
	m := Member{Issuer: idp, Subject: "cem", Grant: roles.Grant{Role: roles.TenantOwner, AllProjects: true}}
	add(event{Type: "member_set", Member: &memberChange{m, admin1}})
	_, err = tx.Exec(ctx, "insert into members (tenant_id, issuer, subject, role, projects, all_projects) values ('org-a', $1, 'cem', 'tenant-owner', '{}', true)", idp)
	must(t, err)
	r := sample("r1")
	n := add(event{Type: "requested", Release: r, Idem: r.IdempotencyKey, BodyHash: r.BodyHash})
	request, _ := json.Marshal(r.Request)
	decision, _ := json.Marshal(r.Decision)
	_, err = tx.Exec(ctx, `insert into releases (tenant_id, id, requested_seq, pipeline_key_id, idempotency_key, body_sha256, assurance_level, request, decision, gateway, created, status, reason)
		values ('org-a', 'r1', $1, 'k1', $2, 'h', 1, $3, $4, 'gw-a', $5, 'pending', '')`, n, r.IdempotencyKey, request, decision, now)
	must(t, err)
	must(t, tx.Commit(ctx))
	must(t, Migrate(ctx, db.Owner, storetest.ServerUser, "org-a"))
	o := open(t, db)
	if got, err := o.Member(ctx, idp, "cem"); err != nil || got.Approves != nil || got.Accounts != nil {
		t.Error(got, err)
	}
	must(t, o.AddGrant(ctx, read(t, o, "r1"), sampleGrant("g1")))
	// And the upgraded records can hold approvals.
	must(t, o.Answer(ctx, waits(t, o, "w1", 1), yes(idp, "bob"), true))
	must(t, o.Close())
	open(t, db)
}
