//go:build unix

package gateway

import (
	"testing"

	"guardian/internal/artifact"
)

func config(change func(*Command)) Config {
	m := Command{Project: "p", Environment: "e", Artifact: artifact.KindImage, Repository: "app", Argv: []string{"/bin/true", "{artifact}"}, TimeoutSeconds: 1}
	change(&m)
	return Config{ID: "g", Organisation: "o", StateDir: "/x", Commands: []Command{m}}
}

// Even a careless pattern cannot let a value become a command option.
func TestCarelessPattern(t *testing.T) {
	c := config(func(m *Command) { m.Params = map[string]string{"v": "(?s).*"} })
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"-x", "--exec=sh", "a\x00b"} {
		if c.Commands[0].checkParams(map[string]string{"v": v}) == nil {
			t.Errorf("accepted %q", v)
		}
	}
	if err := c.Commands[0].checkParams(map[string]string{"v": "1.2-x"}); err != nil {
		t.Error(err)
	}
}

func TestConfigMistakesAreRefused(t *testing.T) {
	for name, change := range map[string]func(*Command){
		"relative program":    func(m *Command) { m.Argv[0] = "deploy.sh" },
		"program placeholder": func(m *Command) { m.Argv[0] = "/bin/{project}" },
		"unknown placeholder": func(m *Command) { m.Argv = append(m.Argv, "{param.x}") },
		"no repository":       func(m *Command) { m.Repository = "" },
		"no timeout":          func(m *Command) { m.TimeoutSeconds = 0 },
		"bad pattern":         func(m *Command) { m.Params = map[string]string{"v": "("} },
		"file without folder": func(m *Command) { m.Artifact = artifact.KindFile },
		"secret without dir":  func(m *Command) { m.Credential = "prod" },
	} {
		if c := config(change); c.Check() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	c := config(func(*Command) {})
	c.Commands = append(c.Commands, c.Commands[0])
	if c.Check() == nil {
		t.Error("accepted two commands for one environment")
	}
}
