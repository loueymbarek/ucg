package policyfile

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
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

// A check can be a Cosign signature (FR-084). It has no tool and no age.
func TestCosignChecks(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	company := any(&ec.PublicKey)
	b, _, _ := ed25519.GenerateKey(nil)
	load := func(checks, elsewhere map[string]any, may ...string) (*Policy, error) {
		env := func(checks map[string]any) map[string]any {
			return map[string]any{"gateway": "g", "projects": []string{"pay"}, "min_level": 1, "mode": "enforce", "checks": checks}
		}
		doc, _ := json.Marshal(map[string]any{
			"environments": map[string]any{"p": env(checks), "q": env(elsewhere)},
			"evidence_keys": map[string]any{
				"company": map[string]any{"public_key": pemKey(t, company), "signer": "independent", "projects": []string{"pay"}, "checks": may},
				"scanner": map[string]any{"public_key": pemKey(t, b), "signer": "independent", "projects": []string{"pay"}, "checks": []string{"secrets"}},
			}})
		return Load(doc)
	}
	cosign := func(change map[string]any) map[string]any {
		c := map[string]any{"kind": "cosign_file"}
		maps.Copy(c, change)
		return c
	}
	scan := map[string]any{"tool": "gitleaks"}
	p, err := load(map[string]any{"signature": cosign(map[string]any{"self_attested": true})}, map[string]any{"secrets": scan}, "signature")
	if err != nil || p.Environments["p"].Checks["signature"].MaxAge != 0 {
		t.Fatal(p, err)
	}
	if k := p.EvidenceKeys["company"]; !p.Signs(k, "pay", CosignFile) || p.Signs(k, "pay", CosignImage) || p.Signs(k, "web", CosignFile) || p.Signs(p.EvidenceKeys["scanner"], "pay", CosignFile) {
		t.Error("who may sign files")
	}
	for name, c := range map[string]struct {
		checks, elsewhere map[string]any
		may               []string
	}{
		"a tool":                {map[string]any{"signature": cosign(scan)}, nil, []string{"signature"}},
		"a version":             {map[string]any{"signature": cosign(map[string]any{"versions": []string{"3"}})}, nil, []string{"signature"}},
		"an age":                {map[string]any{"signature": cosign(map[string]any{"max_age_hours": 3})}, nil, []string{"signature"}},
		"another run":           {map[string]any{"signature": cosign(map[string]any{"other_run": true})}, nil, []string{"signature"}},
		"files and images":      {map[string]any{"signature": cosign(nil), "image": cosign(map[string]any{"kind": "cosign_image"})}, nil, []string{"signature", "image"}},
		"only cosign":           {map[string]any{"signature": cosign(map[string]any{"kind": "cosign"})}, nil, []string{"signature"}},
		"one that nobody needs": {map[string]any{"signature": cosign(nil)}, nil, []string{"signature", "sast"}},
		"an unknown kind":       {map[string]any{"signature": map[string]any{"kind": "pgp"}}, nil, []string{"signature"}},
		"a kind and a tool":     {map[string]any{"secrets": map[string]any{"kind": "pgp", "tool": "gitleaks"}}, nil, []string{"signature"}},
		"nobody signs it":       {map[string]any{"signature": cosign(nil)}, nil, []string{"other"}},
		"two meanings":          {map[string]any{"signature": cosign(nil)}, map[string]any{"signature": scan}, []string{"signature"}},
		"one key for both":      {map[string]any{"signature": cosign(nil)}, map[string]any{"secrets": scan}, []string{"secrets", "signature"}},
	} {
		if _, err := load(c.checks, c.elsewhere, c.may...); err == nil {
			t.Error(name)
		}
	}
	// Ed25519 signs the whole file, and UCG has only its digest. For an image there is a short statement.
	company, _, _ = ed25519.GenerateKey(nil)
	if _, err := load(map[string]any{"signature": cosign(nil)}, nil, "signature"); err == nil || !strings.Contains(err.Error(), "ECDSA") {
		t.Error("nobody can pass this check:", err)
	}
	if _, err := load(map[string]any{"signature": cosign(map[string]any{"kind": "cosign_image"})}, nil, "signature"); err != nil {
		t.Error(err)
	}
}
