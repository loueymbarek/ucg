//go:build unix

package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/grant"
	"guardian/internal/ledger"
	"guardian/internal/pki"
)

const digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// fake is a server that answers what a test wants, and writes down the requests.
type fake struct {
	mu     sync.Mutex
	calls  []string
	answer func(call string) (int, string)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	code, body := f.answer(call)
	w.WriteHeader(code)
	w.Write([]byte(body))
}

func (f *fake) count(call string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

func start(t *testing.T, answer func(call string) (int, string)) (*Gateway, *Client, *fake) {
	t.Helper()
	cfg := config(func(*Command) {})
	cfg.StateDir = t.TempDir()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	policy, _, _ := ed25519.GenerateKey(rand.Reader)
	g, err := New(cfg, []ed25519.PublicKey{pub}, policy, DirSecrets{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	f := &fake{answer: answer}
	web := httptest.NewServer(f)
	t.Cleanup(web.Close)
	return g, &Client{Base: web.URL, ID: "g", HTTP: web.Client()}, f
}

// forged is an answer with grants that no gateway accepts.
func forged(n int) string {
	b, _ := json.Marshal(map[string]any{"grants": make([]grant.Envelope, n)})
	return string(b)
}

// Rule 4: when something fails, the gateway stops this round and tries again later.
func TestOnceStopsWhenSomethingFails(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(*Gateway)
		answer  func(call string) (int, string)
		never   string // a request that must not follow
	}{
		"ledger check": {nil, func(call string) (int, string) {
			if call == "GET ledger" {
				return 503, "{}"
			}
			return 200, "{}"
		}, "GET grants"},
		"outcome that waits": {func(g *Gateway) {
			g.ledger.Reserve("gr_1", "rel_1", digest)
			g.ledger.Finish("gr_1", ledger.Succeeded, "")
		}, func(call string) (int, string) {
			if call == "POST results" {
				return 503, "{}"
			}
			return 200, "{}"
		}, "GET grants"},
		"refusal that cannot be reported": {nil, func(call string) (int, string) {
			switch call {
			case "GET grants":
				return 200, forged(1)
			case "POST results":
				return 503, "{}"
			}
			return 200, "{}"
		}, ""},
		"cut answer": {nil, func(string) (int, string) { return 200, `{"grants":` }, "GET grants"},
	} {
		t.Run(name, func(t *testing.T) {
			g, client, f := start(t, c.answer)
			if c.prepare != nil {
				c.prepare(g)
			}
			if err := g.Once(t.Context(), client); err == nil {
				t.Error("no error")
			}
			if c.never != "" && f.count(c.never) != 0 {
				t.Error("it went on with", c.never)
			}
		})
	}
}

func TestStoppedGatewayTakesNoOtherGrant(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	g, client, f := start(t, func(call string) (int, string) {
		if call == "GET grants" {
			return 200, forged(3)
		}
		if call == "POST results" {
			cancel()
		}
		return 200, "{}"
	})
	if err := g.Once(ctx, client); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if n := f.count("POST results"); n != 1 {
		t.Errorf("%d grants were taken after the stop, want only the first", n)
	}
}

func TestOnlyFinishedDeploymentsAreReported(t *testing.T) {
	g, client, f := start(t, func(string) (int, string) { return 200, "{}" })
	if err := g.ledger.Reserve("gr_1", "rel_1", digest); err != nil {
		t.Fatal(err)
	}
	if err := g.Once(t.Context(), client); err != nil || f.count("POST results") != 0 {
		t.Error("a deployment without an end was reported", err)
	}
	if err := g.ledger.Finish("gr_1", ledger.Succeeded, ""); err != nil {
		t.Fatal(err)
	}
	// The outcome arrives, but the gateway cannot write that down.
	f.answer = func(call string) (int, string) {
		if call == "POST results" {
			g.ledger.Close()
		}
		return 200, "{}"
	}
	if err := g.Once(t.Context(), client); err == nil || f.count("POST results") != 1 {
		t.Error("an outcome that could not be marked gave no error")
	}
}

// AT-018: an older ledger stops the gateway, whichever answer shows it.
func TestRollbackStopsTheGateway(t *testing.T) {
	for name, answer := range map[string]func(call string) (int, string){
		"the server says it": func(call string) (int, string) {
			if call == "GET grants" {
				return 409, `{"error":{"code":"LEDGER_ROLLBACK","message":"m"}}`
			}
			return 200, "{}"
		},
		"the gateway sees it": func(string) (int, string) { return 200, `{"epoch":"EPOCH","seq":99,"head":"x"}` },
	} {
		t.Run(name, func(t *testing.T) {
			var g *Gateway
			g, client, _ := start(t, func(call string) (int, string) {
				code, body := answer(call)
				return code, strings.Replace(body, "EPOCH", g.ledger.Epoch(), 1)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := g.Run(ctx, client, time.Millisecond); !errors.Is(err, ErrRollback) {
				t.Error("the gateway did not stop:", err)
			}
		})
	}
}

func TestBrokenConnections(t *testing.T) {
	g, client, _ := start(t, func(string) (int, string) { return 200, "{}" })
	client.Base = "http://bad address\x7f"
	if client.CheckLedger(t.Context(), g.ledger) == nil {
		t.Error("CheckLedger")
	}
	if _, _, err := client.Grants(t.Context(), g.ledger); err == nil {
		t.Error("Grants")
	}
	if client.Report(t.Context(), "r", "g", Refused, "") == nil {
		t.Error("Report")
	}
	// The connection ends in the middle of an answer that already looks complete.
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.Write([]byte("{}"))
	}))
	defer web.Close()
	client.Base = web.URL
	if _, _, err := client.Grants(t.Context(), g.ledger); err == nil {
		t.Error("a cut answer was accepted")
	}
}

func TestClientNeedsGoodFiles(t *testing.T) {
	ca, err := pki.NewCA("x")
	if err != nil {
		t.Fatal(err)
	}
	crt, key, _ := ca.Gateway("o", "g")
	_, other, _ := ca.Gateway("o", "g")
	dir := t.TempDir()
	save := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := Config{ID: "g", Server: "https://localhost", CA: save("ca", ca.PEM, 0o600), Cert: save("crt", crt, 0o600), Key: save("key", key, 0o600)}
	if _, err := NewClient(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"http":                   func(c *Config) { c.Server = "http://localhost" },
		"no CA":                  func(c *Config) { c.CA = dir + "/none" },
		"key that others read":   func(c *Config) { c.Key = save("open", key, 0o644) },
		"key of another gateway": func(c *Config) { c.Key = save("other", other, 0o600) },
	} {
		c := good
		change(&c)
		if _, err := NewClient(c); err == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.json")
	good := `{"id":"g","organisation":"o","state_dir":"s","commands":[{"project":"p","environment":"e","artifact":"image","repository":"app","argv":["/bin/true"],"timeout_seconds":1}]`
	for text, ok := range map[string]bool{good + "}": true, good + `,"surprise":1}`: false, good + "} {}": false, good: false} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); (err == nil) != ok {
			t.Errorf("%s: %v", text, err)
		}
	}
	if _, err := LoadConfig(path + "x"); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

func TestNewNeedsKeysAndFolders(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	policy, _, _ := ed25519.GenerateKey(rand.Reader)
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	for name, c := range map[string]struct {
		change func(*Config)
		keys   []ed25519.PublicKey
	}{
		"bad configuration": {func(c *Config) { c.Commands = nil }, []ed25519.PublicKey{pub}},
		"no grant key":      {func(*Config) {}, nil},
		"state in a file":   {func(c *Config) { c.StateDir = file + "/state" }, []ed25519.PublicKey{pub}},
	} {
		cfg := config(func(*Command) {})
		cfg.StateDir = t.TempDir()
		c.change(&cfg)
		if g, err := New(cfg, c.keys, policy, DirSecrets{}, nil); err == nil {
			g.Close()
			t.Error("accepted:", name)
		}
	}
}

// SEC-022: each project and environment has its own command and its own artifact.
func TestMatch(t *testing.T) {
	c := config(func(*Command) {})
	add := func(project, environment string, kind artifact.Kind, name string) {
		m := c.Commands[0]
		m.Project, m.Environment, m.Artifact, m.Repository, m.Argv = project, environment, kind, name, []string{"/bin/" + project + "-" + environment}
		c.Commands = append(c.Commands, m)
	}
	c.Commands[0].Argv = []string{"/bin/p-e"}
	c.ArtifactDir = "/a"
	add("q", "e", artifact.KindImage, "app")
	add("p", "f", artifact.KindImage, "app")
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{cfg: c, log: slog.New(slog.DiscardHandler)}
	for _, x := range [][2]string{{"p", "e"}, {"q", "e"}, {"p", "f"}} {
		m, _, err := g.match(grant.Grant{Project: x[0], Environment: x[1], Artifact: "app@" + digest})
		if err != nil || m.Argv[0] != "/bin/"+x[0]+"-"+x[1] {
			t.Errorf("%v: %v %v", x, m, err)
		}
	}
	for name, gr := range map[string]grant.Grant{
		"no command":     {Project: "q", Environment: "f", Artifact: "app@" + digest},
		"other artifact": {Project: "p", Environment: "e", Artifact: "other@" + digest},
		"other kind":     {Project: "p", Environment: "e", Artifact: "file:app@" + digest},
		"tag":            {Project: "p", Environment: "e", Artifact: "app:latest"},
	} {
		if _, _, err := g.match(gr); err == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestStageFailures(t *testing.T) {
	g, _, _ := start(t, nil)
	ref := artifact.Ref{Kind: artifact.KindFile, Name: "app", Digest: digest}
	g.cfg.ArtifactDir = filepath.Join(t.TempDir(), "none")
	if _, err := g.stage(t.TempDir(), ref); err == nil {
		t.Error("no artifact folder")
	}
	g.cfg.ArtifactDir = t.TempDir()
	if _, err := g.stage(t.TempDir(), ref); err == nil || err.Error() != "the artifact was not found" {
		t.Error("no artifact:", err)
	}
	// Without a private folder there is no deployment. Nobody can make a folder in /proc.
	if err := os.Symlink("/proc", g.staging()); err != nil {
		t.Fatal(err)
	}
	ran := filepath.Join(t.TempDir(), "ran")
	m := &Command{Argv: []string{"/usr/bin/touch", ran}, TimeoutSeconds: 5}
	if state, why := g.deploy(t.Context(), grant.Grant{}, m, artifact.Ref{Kind: artifact.KindImage, Name: "app", Digest: digest}); state != ledger.Failed {
		t.Error(state, why)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("the command ran without a private folder")
	}
}

func TestOutputIsRedacted(t *testing.T) {
	for _, c := range []struct {
		max  int
		in   string
		want string
	}{
		{100, "the key is secret", "the key is [credential]"},
		{100, "it ends with s", "it ends with s"}, // complete, so nothing is taken away
		{16, "the key is secret", "the key is [the rest of the output is not kept]"},
	} {
		l := limited{max: c.max}
		l.Write([]byte(c.in))
		if got := l.redacted([]byte("secret\n")); got != c.want {
			t.Errorf("%q", got)
		}
	}
	if _, err := NewVault(Config{}); err == nil {
		t.Error("a vault without settings")
	}
}

func TestStageTakesOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{cfg: Config{ArtifactDir: dir}}
	if _, err := g.stage(t.TempDir(), artifact.Ref{Kind: artifact.KindFile, Name: "app", Digest: digest}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Error("a directory:", err)
	}
}

// What a deployment command gets: the password in a file that only its user can
// read, and nothing of the environment of the gateway.
func TestCommandGetsOnlyWhatItNeeds(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "of-the-gateway")
	g, _, _ := start(t, nil)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deploy-key"), []byte("password"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.secrets = DirSecrets{dir}
	seen := filepath.Join(dir, "seen")
	m := &Command{Argv: []string{"/bin/sh", "-c", `{ stat -L -c "mode %a" "$UCG_CREDENTIAL_FILE"; cat "$UCG_CREDENTIAL_FILE"; echo; env; } > ` + seen}, Credential: "deploy-key", TimeoutSeconds: 5}
	if state, why := g.deploy(t.Context(), grant.Grant{}, m, artifact.Ref{Kind: artifact.KindImage, Name: "app", Digest: digest}); state != ledger.Succeeded {
		t.Fatal(state, why)
	}
	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	if out := string(b); !strings.HasPrefix(out, "mode 600\npassword\n") || strings.Contains(out, "of-the-gateway") {
		t.Error(out)
	}
	if left, _ := os.ReadDir(g.staging()); len(left) != 0 {
		t.Error("left behind:", left)
	}
}
