package store

import (
	"errors"
	"testing"

	"guardian/internal/store/storetest"
)

func confirmed(id string) *Release {
	r := sample(id)
	r.KeyID, r.Level = "ci:main", 3
	r.Identity = &Identity{Pipeline: "main", CISystem: "gitlab", Issuer: "https://gitlab.example", Project: "1", Branch: "refs/heads/main", PipelineFile: "x", Run: "7"}
	r.CrossCheck = &CrossCheck{Confirmed: true, Time: now, Commit: "c", Warnings: []string{"w"}}
	return r
}

// FR-137: there is no level L3 without an answer of the CI system, and no grant without a new one.
func TestLevel3NeedsAnAnswer(t *testing.T) {
	db := database(t)
	p := open(t, db)
	for name, change := range map[string]func(*Release){
		"no answer":     func(r *Release) { r.CrossCheck = nil },
		"not confirmed": func(r *Release) { r.CrossCheck.Confirmed = false },
		"a key":         func(r *Release) { r.Identity, r.KeyID = nil, "0123456789ab" },
	} {
		r := confirmed("bad-" + name)
		if change(r); p.AddRelease(ctx, r) == nil {
			t.Error("saved:", name)
		}
	}
	r := confirmed("good")
	must(t, p.AddRelease(ctx, r))
	g := sampleGrant("g")
	if err := p.AddGrant(ctx, r, g); err == nil {
		t.Error("a grant without a new answer")
	}
	low := sample("low")
	must(t, p.AddRelease(ctx, low))
	g.Confirmed = &now
	if err := p.AddGrant(ctx, low, g); err == nil {
		t.Error("a new answer for a release without L3")
	}
	must(t, p.AddGrant(ctx, r, g))
	must(t, p.Close())
	p = open(t, db)
	if got, err := p.Release(ctx, "good"); err != nil || got.CrossCheck == nil || !same(got.CrossCheck, r.CrossCheck) {
		t.Fatal(got, err)
	}
	must(t, p.Close())
	// Somebody who changes the row in the database is noticed.
	must(t, storetest.Exec(db.Admin, `update ucg.releases set cross_check = '{"confirmed":true,"time":"2026-01-01T00:00:00Z"}' where id = 'good'`))
	if _, err := start(db); !errors.Is(err, ErrCorrupt) {
		t.Error(err)
	}
}
