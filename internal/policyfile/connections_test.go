package policyfile

import (
	"strings"
	"testing"
	"time"
)

// The type says which connector may send a token there.
func TestTypeOfACISystem(t *testing.T) {
	const github = "https://token.actions.githubusercontent.com"
	for _, c := range []struct {
		kind, issuer string
		ok           bool
	}{
		{"", "https://gitlab.example", true}, {"", github, true}, {"gitlab", "https://gitlab.example", true}, {"github", github, true}, {"github", github + "/acme", true},
		{"gitlab", github, false}, {"gitlab", github + "/acme", false}, {"github", "https://gitlab.example", false}, {"github", github + ".evil.example", false}, {"jenkins", "https://j.example", false}, {"GitLab", "https://gitlab.example", false},
	} {
		doc := strings.NewReplacer("KIND", c.kind, "ISSUER", c.issuer).Replace(`{"environments":{"production":{"gateway":"gw","projects":["pay"],"min_level":1,"mode":"enforce"}},
			"ci_systems":{"main":{"type":"KIND","issuer":"ISSUER","audience":"https://ucg.example/org","claims":{"project":"a","branch":"b","pipeline_file":"c","run":"d"}}}}`)
		if _, err := Load([]byte(doc)); (err == nil) != c.ok {
			t.Error(c, err)
		}
	}
}

func TestKeepConnections(t *testing.T) {
	doc := func(more string) []byte {
		return []byte(`{` + more + `"environments":{"production":{"gateway":"gw","projects":["pay"],"min_level":1,"mode":"enforce"}}}`)
	}
	for more, days := range map[string]int{"": 90, `"keep_removed_connections_days":1,`: 1, `"keep_removed_connections_days":3650,`: 3650} {
		if r, err := Load(doc(more)); err != nil || r.KeepConnections() != time.Duration(days)*24*time.Hour {
			t.Error(more, err)
		}
	}
	for _, bad := range []string{"0", "-1", "3651", `"90"`, "1.5"} {
		if _, err := Load(doc(`"keep_removed_connections_days":` + bad + `,`)); err == nil {
			t.Error("accepted:", bad)
		}
	}
}

// Each name of a claim is plain text.
func TestNamesOfClaims(t *testing.T) {
	for _, claim := range []string{"project", "branch", "pipeline_file", "run", "commit", "starter"} {
		for name, ok := range map[string]bool{"abc": true, `a\nb`: false, strings.Repeat("a", 201): false} {
			doc := `{"environments":{"production":{"gateway":"gw","projects":["pay"],"min_level":1,"mode":"enforce"}},
				"ci_systems":{"main":{"issuer":"https://a.example","audience":"https://ucg.example/org","claims":{"project":"x","branch":"x","pipeline_file":"x","run":"x","commit":"x","starter":"x"}}}}`
			if _, err := Load([]byte(strings.Replace(doc, `"`+claim+`":"x"`, `"`+claim+`":"`+name+`"`, 1))); (err == nil) != ok {
				t.Error(claim, name, err)
			}
		}
	}
}
