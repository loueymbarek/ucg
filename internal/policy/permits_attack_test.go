package policy

import (
	"context"
	"encoding/json"
	"math"
	"math/rand/v2"
	"slices"
	"testing"

	"guardian/internal/policyfile"
)

// policyfile.Permits and the Rego rules agree for random policies and inputs.
func TestAttackPermitsAgreesWithRego(t *testing.T) {
	names := []string{"a", "b", "production", "environments", "mode", "projects", "a-1", "constructor"}
	odd := append([]string{"", "A", "a ", "a.b", "a/b", `x"]`, "data", "ａ"}, names...)
	levels := []int{math.MinInt, -1, 0, 1, 2, 3, 4, 5, math.MaxInt}
	pick := func(s []string) string { return s[rand.IntN(len(s))] }
	allowed := 0
	for range 60 {
		envs := map[string]policyfile.Environment{}
		for range 1 + rand.IntN(5) {
			var projects []string
			for range rand.IntN(4) {
				projects = append(projects, pick(names))
			}
			slices.Sort(projects)
			projects = slices.Compact(projects)
			e := policyfile.Environment{Gateway: "g", Projects: projects, MinLevel: 1 + rand.IntN(4), Mode: []string{"enforce", "observe", "warn", "canary"}[rand.IntN(4)], Approvals: rand.IntN(3)}
			if e.Mode == "canary" && len(projects) > 0 {
				e.Canary = projects[:1+rand.IntN(len(projects))]
			}
			envs[pick(names)] = e
		}
		doc, _ := json.Marshal(map[string]any{"environments": envs})
		r, err := Load(doc)
		if err != nil {
			continue // a name that is not allowed
		}
		for range 200 {
			in := Input{pick(odd), pick(odd), levels[rand.IntN(len(levels))], rand.IntN(2) == 0, nil}
			d, err := r.Decide(context.Background(), in)
			if err != nil {
				t.Fatal(string(doc), in, err)
			}
			if got := r.Permits(in.Project, in.Environment, "g", in.Level) == nil; got != d.Allow {
				t.Fatal("disagree", string(doc), in, "rego", d.Allow, "permits", got)
			}
			// The approvals, written again: how many, and whether the release waits for them.
			e := r.Environments[in.Environment]
			need := 0
			if slices.Contains(e.Projects, in.Project) && e.Approvals > 0 {
				if need = e.Approvals; !in.StarterKnown {
					need = 2
				}
			}
			waits := d.Allow && need > 0 && e.Enforces(in.Project)
			if d.Approvals != need || waits != slices.Equal(d.Obligations, []string{HumanApproval}) || !waits && d.Obligations != nil || waits && d.WouldDeny || need > 0 && d.Allow && !waits && !d.WouldDeny {
				t.Fatal("approvals", string(doc), in, d)
			}
			if d.Allow {
				allowed++
				if r.Permits(in.Project, in.Environment, "G", in.Level) == nil {
					t.Fatal("another gateway is allowed")
				}
			}
		}
	}
	if allowed == 0 {
		t.Fatal("nothing was allowed; the test shows nothing")
	}
}
