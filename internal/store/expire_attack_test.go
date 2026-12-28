package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The connection breaks while "expired" is being saved. Saved or not, the server
// goes on, a restart accepts the records, and an expired release never gets a grant.
func TestAttackUnsureExpire(t *testing.T) {
	for name, saved := range map[string]bool{"saved": true, "not saved": false} {
		t.Run(name, func(t *testing.T) {
			db := database(t)
			p := open(t, db)
			fill(t, p)
			p.commit = func(ctx context.Context, tx pgx.Tx) error {
				if saved {
					must(t, tx.Commit(ctx))
				}
				return errors.New("connection lost")
			}
			if err := p.Expire(ctx, "r3", "too late"); !errors.Is(err, ErrUnsure) {
				t.Fatal(err)
			}
			p.commit = commit
			// The retry: nothing left to do if it was saved, else it is saved now.
			if err := p.Expire(ctx, "r3", "too late"); saved != errors.Is(err, ErrNotFound) || !saved && err != nil {
				t.Fatal(err)
			}
			if err := p.AddGrant(ctx, sample("r3"), sampleGrant("g3")); err == nil {
				t.Error("an expired release got a grant")
			}
			must(t, p.Close())
			p = open(t, db)
			r, err := p.Release(ctx, "r3")
			must(t, err)
			if n := count(audit(t, db, "org-a", ""), "not deployed"); r.Status != StatusExpired || r.Grant != nil || n != 1 {
				t.Error(r.Status, r.Grant, n)
			}
		})
	}
}
