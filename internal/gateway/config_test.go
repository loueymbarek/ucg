//go:build unix

package gateway

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"guardian/internal/artifact"
	"guardian/internal/pki"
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
	if c.Commands[0].checkParams(nil) == nil {
		t.Error("accepted a missing parameter")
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
		"no project":          func(m *Command) { m.Project = "" },
		"no environment":      func(m *Command) { m.Environment = "a/b" },
		"no program":          func(m *Command) { m.Argv = nil },
		"long timeout":        func(m *Command) { m.TimeoutSeconds = 3601 },
		"half a placeholder":  func(m *Command) { m.Params = map[string]string{"v": "x"}; m.Argv = append(m.Argv, "{v}") },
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
	for name, change := range map[string]func(*Config){
		"no id":           func(c *Config) { c.ID = "" },
		"no organisation": func(c *Config) { c.Organisation = "" },
		"no state folder": func(c *Config) { c.StateDir = "" },
		"no commands":     func(c *Config) { c.Commands = nil },
	} {
		c := config(func(*Command) {})
		if change(&c); c.Check() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	c := config(func(*Command) {})
	c.Commands = append(c.Commands, c.Commands[0])
	if c.Check() == nil {
		t.Error("accepted two commands for one environment")
	}
}

func TestVaultConfig(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Config)
		ok     bool
	}{
		"good":             {func(*Config) {}, true},
		"all fields":       {func(c *Config) { c.Vault.Mount, c.Vault.AuthMount, c.Vault.Namespace = "kv/team", "cert-ucg", "a/b" }, true},
		"with secret_dir":  {func(c *Config) { c.SecretDir = "/s" }, false},
		"http":             {func(c *Config) { c.Vault.Address = "http://vault:8200" }, false},
		"no address":       {func(c *Config) { c.Vault.Address = "" }, false},
		"no host":          {func(c *Config) { c.Vault.Address = "https://" }, false},
		"address and path": {func(c *Config) { c.Vault.Address = "https://vault/v1" }, false},
		"address and user": {func(c *Config) { c.Vault.Address = "https://u:p@vault" }, false},
		"address, query":   {func(c *Config) { c.Vault.Address = "https://vault?x=1" }, false},
		"no ca":            {func(c *Config) { c.Vault.CA = "" }, false},
		"no role":          {func(c *Config) { c.Vault.Role = "" }, false},
		"no path":          {func(c *Config) { c.Vault.Path = "" }, false},
		"path up":          {func(c *Config) { c.Vault.Path = "ucg/../other" }, false},
		"path dots":        {func(c *Config) { c.Vault.Path = "ucg/." }, false},
		"path query":       {func(c *Config) { c.Vault.Path = "ucg?version=1" }, false},
		"path escape":      {func(c *Config) { c.Vault.Path = "ucg%2f.." }, false},
		"path empty part":  {func(c *Config) { c.Vault.Path = "ucg//a" }, false},
		"path slash":       {func(c *Config) { c.Vault.Path = "/ucg" }, false},
		"mount":            {func(c *Config) { c.Vault.Mount = ".." }, false},
		"auth mount":       {func(c *Config) { c.Vault.AuthMount = "a b" }, false},
		"namespace":        {func(c *Config) { c.Vault.Namespace = "a\r\nX-Vault-Token: x" }, false},
	} {
		cfg := config(func(m *Command) { m.Credential = "prod" })
		cfg.Vault = &Vault{Address: "https://vault.example.tn:8200", CA: "/ca", Role: "gw", Path: "ucg/prod"}
		c.change(&cfg)
		if err := cfg.Check(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A proxy from the environment would see where the gateway goes, and could stop it.
func TestNoProxy(t *testing.T) {
	ca, err := pki.NewCA("x")
	if err != nil {
		t.Fatal(err)
	}
	crt, key, err := ca.Gateway("o", "g")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, b := range map[string][]byte{"ca": ca.PEM, "crt": crt, "key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := secureClient(filepath.Join(dir, "ca"), filepath.Join(dir, "crt"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Error("the gateway uses a proxy")
	}
}
