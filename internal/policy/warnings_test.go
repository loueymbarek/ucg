package policy

import (
	"strings"
	"testing"

	"guardian/internal/policyfile"
)

// AT-020: a policy below L3, or without evidence or human approval, shows a warning.
func TestWarnings(t *testing.T) {
	r, err := Load([]byte(`{"environments":{"b":{"gateway":"g","projects":["p"],"min_level":2,"mode":"observe"},"a":{"gateway":"g","projects":["p"],"min_level":3,"mode":"enforce"},"c":{"gateway":"g","projects":["p"],"min_level":3,"mode":"warn"},"d":{"gateway":"g","projects":["p","q"],"min_level":3,"mode":"canary","canary":["q"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	w := r.Warnings()
	if len(w) != 4 || !strings.HasPrefix(w[0], "a: ") || !strings.HasPrefix(w[1], "b: ") {
		t.Fatal(w)
	}
	for _, text := range w {
		if !strings.Contains(text, "evidence") || !strings.Contains(text, "approval") {
			t.Error(text)
		}
	}
	e := r.Environments["c"]
	e.Checks = map[string]policyfile.RequiredCheck{"sast": {SelfAttested: true, OtherRun: true, NotFor: []string{"p"}}}
	r.Environments["c"] = e
	for _, want := range []string{"does not need the checks", "the build job itself may sign the check sast", "may come from another run", "is not needed for p"} {
		if text := r.Warnings()[2]; !strings.Contains(text, want) || strings.Contains(text, "no security evidence") {
			t.Error(text)
		}
	}
	if strings.Contains(w[0], "level") || strings.Contains(w[0], "observe") || !strings.Contains(w[1], "level L2") || !strings.Contains(w[1], "observe") {
		t.Error(w)
	}
	if !strings.Contains(w[2], "warn mode accepts every level") || !strings.Contains(w[3], "canary mode accepts every level, except for q") {
		t.Error(w)
	}
}
