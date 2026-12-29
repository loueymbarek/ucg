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
			e := policyfile.Environment{Gateway: "g", Projects: projects, MinLevel: 1 + rand.IntN(4), Mode: []string{"enforce", "observe", "warn", "canary"}[rand.IntN(4)]}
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
			in := Input{pick(odd), pick(odd), levels[rand.IntN(len(levels))]}
			d, err := r.Decide(context.Background(), in)
			if err != nil {
				t.Fatal(string(doc), in, err)
			}
			if got := r.Permits(in.Project, in.Environment, "g", in.Level) == nil; got != d.Allow {
				t.Fatal("disagree", string(doc), in, "rego", d.Allow, "permits", got)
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
