package policy

import (
	"context"
	"testing"
)

func TestDecide(t *testing.T) {
	r, err := Load([]byte(`{"environments":{"production":{"gateway":"g","projects":["pay"],"min_level":2,"mode":"enforce"},"trial":{"gateway":"g","projects":["pay"],"min_level":2,"mode":"observe"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in           Input
		allow, would bool
	}{
		{Input{Project: "pay", Environment: "production", Level: 2}, true, false},
		{Input{Project: "pay", Environment: "production", Level: 1}, false, false}, // AT-020
		{Input{Project: "pay", Environment: "trial", Level: 1}, true, true},
		{Input{Project: "other", Environment: "production", Level: 4}, false, false},
		{Input{Project: "other", Environment: "trial", Level: 4}, false, false},
		{Input{Project: "pay", Environment: "nowhere", Level: 4}, false, false},
	} {
		d, err := r.Decide(context.Background(), c.in)
		if err != nil || d.Allow != c.allow || d.WouldDeny != c.would || d.Version == "" || (!d.Allow && len(d.Reasons) == 0) {
			t.Errorf("%+v: %+v", c.in, d)
		}
	}
}

// AT-015: a policy with a mistake is refused, never partly applied.
func TestLoadRefusesMistakes(t *testing.T) {
	for _, s := range []string{``, `{}`, `{"environments":{}}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"min_levle":2,"mode":"enforce"}}}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"mode":"enforce"}}}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"min_level":5,"mode":"enforce"}}}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"min_level":1}}}`,
		`{"environments":{"p":{"projects":[],"min_level":1,"mode":"enforce"}}}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"min_level":1,"mode":"enforce"}}} {}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"min_level":4,"mode":"enforce"}},"environmentſ":{"p":{"gateway":"g","projects":[],"min_level":1,"mode":"enforce"}}}`} {
		if _, err := Load([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
