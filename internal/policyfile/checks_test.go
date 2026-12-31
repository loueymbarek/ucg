package policyfile

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"testing"
	"time"
)

func TestRequiredChecks(t *testing.T) {
	a, _, _ := ed25519.GenerateKey(nil)
	b, _, _ := ed25519.GenerateKey(nil)
	load := func(checks any) (*Policy, error) {
		doc, _ := json.Marshal(map[string]any{
			"environments": map[string]any{"p": map[string]any{"gateway": "g", "projects": []string{"pay", "web"}, "min_level": 1, "mode": "enforce", "checks": checks}},
			"evidence_keys": map[string]any{
				"scanner": map[string]any{"public_key": pemKey(t, a), "signer": "independent", "projects": []string{"pay", "web"}, "checks": []string{"secrets"}},
				"build":   map[string]any{"public_key": pemKey(t, b), "signer": "build_job", "projects": []string{"pay"}, "checks": []string{"tests"}},
			}})
		return Load(doc)
	}
	check := func(change map[string]any) map[string]any {
		c := map[string]any{"tool": "gitleaks"}
		maps.Copy(c, change)
		return c
	}
	p, err := load(map[string]any{"secrets": check(nil), "tests": check(map[string]any{"self_attested": true, "not_for": []string{"web"}, "max_age_hours": 720, "versions": []string{"1", "2"}})})
	if err != nil || p.Environments["p"].Checks["secrets"].Age() != 24*time.Hour || p.Environments["p"].Checks["tests"].Age() != 720*time.Hour {
		t.Fatal(p, err)
	}
	many := map[string]any{}
	for i := range maxChecks + 1 {
		many[fmt.Sprint("c", i)] = check(map[string]any{"not_for": []string{"pay", "web"}})
	}
	if _, err := load(many); err == nil {
		t.Error("too many")
	}
	delete(many, "c0")
	if _, err := load(many); err != nil {
		t.Error(err)
	}
	for name, checks := range map[string]map[string]any{
		"no tool":             {"secrets": check(map[string]any{"tool": ""})},
		"an odd name":         {"Secrets": check(map[string]any{"not_for": []string{"pay", "web"}})},
		"a negative age":      {"secrets": check(map[string]any{"max_age_hours": -1})},
		"too old":             {"secrets": check(map[string]any{"max_age_hours": 721})},
		"an empty version":    {"secrets": check(map[string]any{"versions": []string{""}})},
		"a version twice":     {"secrets": check(map[string]any{"versions": []string{"1", "1"}})},
		"a strange project":   {"secrets": check(map[string]any{"not_for": []string{"shop"}})},
		"a project twice":     {"secrets": check(map[string]any{"not_for": []string{"pay", "pay"}})},
		"nobody signs it":     {"sast": check(nil)},
		"not for one project": {"tests": check(map[string]any{"self_attested": true})},
		"only the build job":  {"tests": check(map[string]any{"not_for": []string{"web"}})},
		"an unknown setting":  {"secrets": check(map[string]any{"optional": true})},
	} {
		if _, err := load(checks); err == nil {
			t.Error(name)
		}
	}
}
