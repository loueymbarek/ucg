package evidence

import (
	"math/rand/v2"
	"testing"
	"time"

	"guardian/internal/policyfile"
)

// ADR-0041: a newer failed result counts also when another run made it. A still newer result that
// proves nothing (skipped or not finished) must not make it disappear.
func TestAttackChecksNothingHidesAFailure(t *testing.T) {
	k := setUp(t)
	k.policy.Environments["production"] = policyfile.Environment{Checks: map[string]policyfile.RequiredCheck{"secrets": {Tool: "gitleaks", MaxAge: 24}}}
	about := About{"pay", "production", file, "c0ffee", "7"}
	made := func(run, status string, ago time.Duration) Evidence {
		r := good()
		r.Run, r.Status, r.Finished = run, status, now.Add(-ago)
		e, err := Read(sign(t, r, []string{file}, k.scanner), k.policy, "pay", now)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	passed, failed := made("7", "passed", 3*time.Hour), made("8", "failed", 2*time.Hour)
	for name, later := range map[string]Evidence{
		"skipped later":            made("9", "skipped", time.Hour),
		"not finished later":       made("9", "incomplete", time.Hour),
		"skipped at the same time": made("9", "skipped", 2*time.Hour),
	} {
		if state, reason, i := Judge(k.policy, about, "secrets", []Evidence{passed, failed, later}, now); Good(state) {
			t.Errorf("%s: the failed result is hidden: %s %s %d", name, state, reason, i)
		}
	}
}

// Property: Judge says VERIFIED only when a simple reference agrees. The reference: the newest
// fitting result passed and is fresh, and every believable failed result that is not older has a
// later passed one.
func TestAttackChecksAgainstAReference(t *testing.T) {
	k := setUp(t)
	k.policy.Environments["production"] = policyfile.Environment{Checks: map[string]policyfile.RequiredCheck{"secrets": {Tool: "gitleaks", MaxAge: 24}}}
	about := About{"pay", "production", file, "c0ffee", "7"}
	type made struct {
		e             Evidence
		believed, fit bool
	}
	pool := []made{}
	for _, status := range []string{"passed", "failed", "skipped"} {
		for _, run := range []string{"7", "8", ""} {
			for _, tool := range []string{"gitleaks", "leaks"} {
				for _, hours := range []int{1, 2, 30} {
					for n := range 2 {
						r := good()
						r.Status, r.Run, r.Tool.Name, r.Finished = status, run, tool, now.Add(-time.Duration(hours)*time.Hour)
						s, err := Statement(r, []string{file})
						if err != nil {
							t.Fatal(err)
						}
						var raw []byte
						if n == 0 {
							raw = seal(t, s, k.scanner)
						} else {
							raw = seal(t, s, k.build)
						}
						e, err := Read(raw, k.policy, "pay", now)
						if err != nil {
							t.Fatal(err)
						}
						pool = append(pool, made{e, n == 0 && tool == "gitleaks", run == "7"})
					}
				}
			}
		}
	}
	rng, verified, holes := rand.New(rand.NewPCG(1, 2)), 0, 0
	for range 20000 {
		list, in := []Evidence{}, []made{}
		for range rng.IntN(5) {
			m := pool[rng.IntN(len(pool))]
			list, in = append(list, m.e), append(in, m)
		}
		state, _, _ := Judge(k.policy, about, "secrets", list, now)
		if state != Verified {
			continue
		}
		verified++
		var newest time.Time
		for _, m := range in {
			if m.believed && m.fit && m.e.Finished.After(newest) {
				newest = *m.e.Finished
			}
		}
		ok := !newest.IsZero() && now.Sub(newest) <= 24*time.Hour
		for _, x := range in {
			if x.believed && x.fit && x.e.Finished.Equal(newest) && x.e.Status != "passed" {
				ok = false
			}
			if x.believed && x.e.Status == "failed" && !x.e.Finished.Before(newest) {
				lifted := false
				for _, y := range in {
					lifted = lifted || y.believed && y.e.Status == "passed" && y.e.Finished.After(*x.e.Finished)
				}
				ok = ok && lifted
			}
		}
		if !ok {
			if holes++; holes == 1 {
				for _, m := range in {
					t.Log(m.e.Status, "run", m.e.Run, m.e.Tool.Name, now.Sub(*m.e.Finished), "believed", m.believed)
				}
			}
		}
	}
	if verified == 0 || holes > 0 {
		t.Errorf("%d of %d VERIFIED answers are wrong", holes, verified)
	}
}
