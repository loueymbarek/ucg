package policyfile

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"
)

// AT-020 for the gateway: only the mode and the named projects make a level necessary.
func TestModes(t *testing.T) {
	for mode, blocked := range map[string][2]bool{ // the project "pay", then "web"
		`"mode":"enforce"`:                       {true, true},
		`"mode":"canary","canary":["pay"]`:       {true, false},
		`"mode":"canary","canary":["pay","web"]`: {true, true},
		`"mode":"warn"`:                          {false, false},
		`"mode":"observe"`:                       {false, false},
	} {
		p, err := Load(fmt.Appendf(nil, `{"environments":{"production":{"gateway":"g","projects":["pay","web"],"min_level":2,%s}}}`, mode))
		if err != nil {
			t.Fatal(mode, err)
		}
		for i, project := range []string{"pay", "web"} {
			if err := p.Permits(project, "production", "g", 1); (err != nil) != blocked[i] {
				t.Error(mode, project, err)
			}
			if err := p.Permits(project, "production", "g", 2); err != nil {
				t.Error(mode, project, err)
			}
		}
		// No mode opens an environment for another project, another gateway or an unknown name.
		if p.Permits("other", "production", "g", 4) == nil || p.Permits("pay", "production", "h", 4) == nil || p.Permits("pay", "moon", "g", 4) == nil {
			t.Error(mode, "is too open")
		}
	}
	for _, mode := range []string{"", "Observe", "audit"} { // Load refuses them, and nothing may depend on that
		if e := (Environment{Mode: mode}); !e.Enforces("pay") {
			t.Error("not enforced:", mode)
		}
	}
}

func TestModeMistakes(t *testing.T) {
	for name, mode := range map[string]string{
		"unknown mode":        `"mode":"audit"`,
		"no mode":             `"min_level":2`,
		"other letters":       `"mode":"Canary","canary":["pay"]`,
		"canary for nobody":   `"mode":"canary"`,
		"an empty canary":     `"mode":"canary","canary":[]`,
		"an unknown project":  `"mode":"canary","canary":["shop"]`,
		"a project twice":     `"mode":"canary","canary":["pay","pay"]`,
		"names with enforce":  `"mode":"enforce","canary":["pay"]`,
		"names with warn":     `"mode":"warn","canary":["pay"]`,
		"nobody with observe": `"mode":"observe","canary":[]`,
	} {
		if name != "no mode" {
			mode = `"min_level":2,` + mode
		}
		if _, err := Load(fmt.Appendf(nil, `{"environments":{"production":{"gateway":"g","projects":["pay","web"],%s}}}`, mode)); err == nil || !strings.Contains(err.Error(), "environment production") {
			t.Error(name, err)
		}
	}
}

// The text of a signed policy is there again, byte for byte.
func TestText(t *testing.T) {
	doc := "{ \"environments\": {\n\t\"production\":{\"gateway\":\"g\",\"projects\":[\"pay\"],\"min_level\":2,\"mode\":\"warn\"}}}\n"
	pub, key, _ := ed25519.GenerateKey(nil)
	file, err := Sign([]byte(doc), "org", key, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Verify(file, "org", pub, time.Now())
	if err != nil || p.Text != doc {
		t.Error(p, err)
	}
	if text, err := Text(file); err != nil || text != doc {
		t.Error(text, err)
	}
	for _, bad := range []string{"", "{}", doc, strings.Replace(string(file), "policy.v1", "grant.v1", 1), strings.Replace(string(file), `"payload": "ey`, `"payload": "AA`, 1)} {
		if text, err := Text([]byte(bad)); err == nil || text != "" {
			t.Error("read:", bad)
		}
	}
}
