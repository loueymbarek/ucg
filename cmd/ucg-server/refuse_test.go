//go:build unix

package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"syscall"
	"time"

	"encoding/json"
	"errors"
	"guardian/internal/pki"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

// refuses runs a command that must stop with an error that has this text.
func refuses(t *testing.T, want string, args ...string) {
	t.Helper()
	if err := run(args); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s\n got %v\nwant ... %s ...", strings.Join(args, " "), err, want)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// settings changes server.json, and returns a call that puts it back.
func settings(t *testing.T, path string, change map[string]any) (undo func()) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(before, &c); err != nil {
		t.Fatal(err)
	}
	for k, v := range change {
		if c[k] = v; v == nil {
			delete(c, k)
		}
	}
	b, _ := json.Marshal(c)
	write(t, path, string(b))
	return func() { write(t, path, string(before)) }
}

func TestCommandsRefuse(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	commands := [][]string{{"init"}, {"migrate"}, {"run"}, {"encrypt"}, {"policy", "key"}, {"policy", "sign"}, {"organisation", "add"}, {"organisation", "list"},
		{"organisation", "init"}, {"key", "create"}, {"key", "revoke"}, {"member", "add"}, {"audit", "timeline"}, {"audit", "verify"}, {"policy", "history"}, {"policy", "show"}}
	for _, c := range commands {
		refuses(t, "not defined", append(slices.Clone(c), "-wrong")...)
		if name := strings.Join(c, " "); !strings.Contains("init encrypt policy key policy sign organisation add organisation list", name) {
			refuses(t, "no such file", append(slices.Clone(c), "-config", missing)...)
		}
	}
	for _, args := range [][]string{{}, {"key"}, {"key", "x"}, {"organisation", "x"}, {"member", "x"}, {"audit", "x"}, {"policy", "x"}, {"x"}} {
		if run(args) == nil {
			t.Error("accepted", args)
		}
	}
	refuses(t, "-owner is required", "organisation", "add", "-name", "b")
	refuses(t, "-owner is required", "organisation", "list")
	refuses(t, "cannot connect", "organisation", "add", "-name", "b", "-owner", "postgres:///none?host=/nowhere")
	refuses(t, "cannot connect", "organisation", "list", "-owner", "postgres:///none?host=/nowhere")
	refuses(t, "-out is required", "policy", "key")
	refuses(t, "-key is required", "encrypt")
	folder := filepath.Join(t.TempDir(), "ca.key")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	refuses(t, "is not a file", "encrypt", "-key", folder)
	complete := []string{"-policy", missing, "-key", missing, "-organisation", "a", "-out", missing + "-too"}
	for i := 0; i < len(complete); i += 2 {
		refuses(t, "are required", append([]string{"policy", "sign"}, slices.Delete(slices.Clone(complete), i, i+2)...)...)
	}
	for _, days := range []string{"0", "367"} {
		refuses(t, "-days must be", append([]string{"policy", "sign", "-days", days}, complete...)...)
	}
	refuses(t, "no such file", append([]string{"policy", "sign"}, complete...)...)
}

func TestSettingsRefuse(t *testing.T) {
	dir, _, _ := install(t)
	path := filepath.Join(dir, "server", "server.json")
	if _, err := load(path); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"database": `"database" is missing`, "passphrase_file": `"passphrase_file" is missing`, "cert": "a path is missing", "key": "a path is missing",
		"client_ca": "a path is missing", "state_dir": "a path is missing", "organisation_dir": "a path is missing"} {
		undo := settings(t, path, map[string]any{name: nil})
		if _, err := load(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Error("without", name, err)
		}
		undo()
	}
	undo := settings(t, path, map[string]any{"unknown": 1})
	if _, err := load(path); err == nil {
		t.Error("an unknown setting")
	}
	undo()
	b, _ := os.ReadFile(path)
	write(t, path, string(b)+"{}")
	if _, err := load(path); err == nil || !strings.Contains(err.Error(), "data after") {
		t.Error("data after the settings:", err)
	}
}

func TestInitRefuses(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "data")
	refuses(t, "use lower-case letters", "init", "-dir", dir, "-organisation", "Org")
	refuses(t, "use lower-case letters", "init", "-dir", dir, "-gateway", "../g")
	refuses(t, "missing port", "init", "-dir", dir, "-listen", "localhost")
	refuses(t, "no such file", "init", "-dir", filepath.Join(dir, "deeper"))
	was := ask
	defer func() { ask = was }()
	noTerminal := errors.New("there is no terminal")
	ask = func(string) ([]byte, error) { return nil, noTerminal }
	refuses(t, noTerminal.Error(), "init", "-dir", dir)
	refuses(t, noTerminal.Error(), "policy", "key", "-out", dir)
	n := 0
	ask = func(string) ([]byte, error) {
		if n++; n == 2 {
			return nil, noTerminal
		}
		return []byte(offlinePass), nil
	}
	refuses(t, noTerminal.Error(), "policy", "key", "-out", dir)
	absent(t, dir)
}

func TestOrganisationInitNeedsEverything(t *testing.T) {
	dir, orgs, _ := install(t)
	config, caKey, out := filepath.Join(dir, "server", "server.json"), filepath.Join(dir, "offline", "ca.key"), filepath.Join(dir, "gw-b")
	with := func(more ...string) []string {
		return append([]string{"organisation", "init", "-config", config, "-name", "b"}, more...)
	}
	const address = "https://localhost:8443"
	refuses(t, "are required", with("-out", out, "-server", address)...)
	refuses(t, "are required", with("-ca-key", caKey, "-server", address)...)
	refuses(t, "are required", with("-ca-key", caKey, "-out", out)...)
	refuses(t, "are required", with("-ca-key", caKey, "-out", out, "-server", "http://localhost:8443")...)
	good := with("-ca-key", caKey, "-out", out, "-server", address)
	for name, want := range map[string]string{"client_ca": "no such file", "passphrase_file": "no such file"} {
		undo := settings(t, config, map[string]any{name: "gone"})
		refuses(t, want, good...)
		undo()
	}
	refuses(t, "no such file", with("-ca-key", caKey+"x", "-out", out, "-server", address)...)
	refuses(t, "no such file", append(slices.Clone(good), "-passphrase-file", "gone")...)
	absent(t, out, filepath.Join(orgs, "b"), filepath.Join(dir, "offline", "b"))
	write(t, filepath.Join(dir, "file"), "")
	undo := settings(t, config, map[string]any{"organisation_dir": filepath.Join(dir, "file")})
	refuses(t, "exists already", good...) // nobody can tell what is there
	undo()
	absent(t, out)
	if err := run(good); err != nil {
		t.Fatal(err)
	}
}

func TestPolicySignRefuses(t *testing.T) {
	dir, _, _ := install(t)
	offline := filepath.Join(dir, "offline", "my-organisation")
	out := filepath.Join(dir, "out")
	sign := func(more ...string) []string {
		return append([]string{"policy", "sign", "-policy", filepath.Join(offline, "policy.json"), "-key", filepath.Join(offline, "policy-signing.key"), "-organisation", "my-organisation", "-out", out}, more...)
	}
	refuses(t, "no such file", sign("-passphrase-file", "gone")...)
	refuses(t, "no such file", sign("-key", "gone")...)
	refuses(t, "is a directory", sign("-out", dir)...)
	refuses(t, "no such file", sign("-out", filepath.Join(dir, "gone", "x"))...)
	const ci = `{"environments":{"production":{"gateway":"gw","projects":[],"min_level":2,"mode":"enforce"}},"ci_systems":{"gitlab":{"issuer":"https://gitlab.example","audience":"https://ucg.example/ORG","ca":"x","claims":{"project":"a","branch":"b","pipeline_file":"c","run":"d"}}}}`
	write(t, filepath.Join(offline, "policy.json"), strings.Replace(ci, "ORG", "my-organisation", 1))
	refuses(t, "CI system gitlab: ca is not a certificate", sign()...)
	write(t, filepath.Join(offline, "policy.json"), strings.Replace(ci, "ORG", "client-b", 1))
	refuses(t, "the audience must end with /my-organisation", sign()...)
	write(t, filepath.Join(offline, "policy.json"), `{"environments":{}, "x":1}`)
	refuses(t, "", sign()...)
	absent(t, out)
}

// The server does not start with anything missing. It never listens then.
func TestServerDoesNotStart(t *testing.T) {
	db, err := storetest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Remove)
	dir, orgs, _ := install(t)
	config := filepath.Join(dir, "server", "server.json")
	// If a check is lost, the command ends at the address, which nobody can use.
	settings(t, config, map[string]any{"database": db.Server, "listen": "256.0.0.1:1"})
	server := []string{"run", "-config", config}
	at := func(name string) string { return filepath.Join(dir, "server", name) }
	org := filepath.Join(orgs, "my-organisation")

	refuses(t, "run ucg-server migrate", server...)
	refuses(t, "run ucg-server migrate", "audit", "verify", "-config", config)
	refuses(t, "-owner is required", "migrate", "-config", config)
	refuses(t, store.ErrPowerful.Error(), "migrate", "-config", config, "-owner", db.Server)
	undo := settings(t, config, map[string]any{"database": "postgres://u@db.example.tn/x"})
	refuses(t, "verify-full", "migrate", "-config", config, "-owner", db.Owner)
	undo()
	if err := run([]string{"migrate", "-config", config, "-owner", db.Owner}); err != nil {
		t.Fatal(err)
	}
	refuses(t, "no organisation has usable records", server...) // its policy is not signed yet

	for name, want := range map[string]string{"passphrase_file": "no such file", "key": "no such file", "cert": "no such file", "client_ca": "no such file"} {
		undo := settings(t, config, map[string]any{name: "gone"})
		refuses(t, want, server...)
		undo()
	}
	undo = settings(t, config, map[string]any{"organisations": []string{"my-organisation", "b"}})
	refuses(t, "organisation b", server...)
	if err := os.CopyFS(filepath.Join(orgs, "b"), os.DirFS(org)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(orgs, "b", "grant-signing.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuses(t, store.ErrNoOrganisation.Error(), server...)
	undo()
	write(t, at("file"), "")
	undo = settings(t, config, map[string]any{"state_dir": "file"})
	refuses(t, "not a directory", server...)
	refuses(t, "not a directory", "key", "create", "-config", config, "-project", "p", "-name", "n")
	undo()
	if err := os.Chmod(at("server.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	refuses(t, "server.key", server...)
	if err := os.Chmod(at("server.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(at("state"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(at("state"), "audit.jsonl")
	write(t, old, "")
	refuses(t, "earlier version", server...)
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}

	refuses(t, "-id is needed", "audit", "timeline", "-config", config)
	refuses(t, "-id is needed", "audit", "verify", "-config", config, "-id", "rel_1")
	refuses(t, "must be one of", "audit", "verify", "-config", config, "-organisation", "b")
	refuses(t, store.ErrNotFound.Error(), "audit", "timeline", "-config", config, "-id", "rel_1")
	refuses(t, "must be one of", "key", "create", "-config", config, "-organisation", "b", "-project", "p", "-name", "n")
	refuses(t, "", "key", "create", "-config", config, "-project", "", "-name", "n")
	refuses(t, "no key with id", "key", "revoke", "-config", config, "-id", "none")
	absent(t, keyFile(settingsOf(t, config)).Path)

	write(t, filepath.Join(org, "sign-in.json"), `{"issuer":"https://login.example","client_id":"ucg"}`)
	member := []string{"member", "add", "-config", config, "-owner", "ana"}
	refuses(t, "sign-in.secret", member...)
	write(t, filepath.Join(org, "sign-in.secret"), "secret")
	p, err := store.Open(t.Context(), db.Server)
	if err != nil {
		t.Fatal(err)
	}
	refuses(t, "stop the server first", member...)
	refuses(t, "issuer=claim:value", append(member, "-account", "https://gitlab.example")...)
	refuses(t, "-account twice", append(member, "-account", "https://a.example=x:1", "-account", "https://a.example=x:2")...)
	refuses(t, store.ErrLocked.Error(), server...)
	p.Close()
	refuses(t, "approves is not valid", append(member, "-approves", "production,")...)
	refuses(t, "accounts must look like", append(member, "-account", "https://a.example=1")...)
	if text := shown(t, append(member, "-approves", "production,test", "-account", "https://a.example=user_id:1")...); !strings.Contains(text, "may approve releases in production, test") {
		t.Error(text)
	}
	if err := run(member); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(db.Admin, "delete from ucg.members"); err != nil {
		t.Fatal(err)
	}
	refuses(t, store.ErrCorrupt.Error(), member...)
	refuses(t, "no organisation has usable records", server...)
	if err := run([]string{"organisation", "add", "-owner", db.Owner, "-name", "b"}); err != nil {
		t.Fatal(err)
	}
	if list, err := store.Organisations(t.Context(), db.Owner); err != nil || !slices.Equal(list, []string{"b", "my-organisation"}) {
		t.Error(list, err)
	}
	undo = settings(t, config, map[string]any{"database": "postgres:///none?host=/nowhere"})
	refuses(t, "cannot connect", member...)
	undo()
}

func settingsOf(t *testing.T, path string) config {
	t.Helper()
	c, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOldPassphraseIsAskedOnce(t *testing.T) {
	was, n := ask, 0
	defer func() { ask = was }()
	ask = func(string) ([]byte, error) { n++; return []byte(offlinePass), nil }
	if _, err := passphrase("", "a key", false); err != nil || n != 1 {
		t.Error(n, err)
	}
}

// The real server, with its real settings for connections.
func TestServerConnections(t *testing.T) {
	db, err := storetest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Remove)
	dir, orgs, _ := install(t)
	config := filepath.Join(dir, "server", "server.json")
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	settings(t, config, map[string]any{"database": db.Server, "listen": address})
	offline := filepath.Join(dir, "offline", "my-organisation")
	for _, args := range [][]string{
		{"migrate", "-config", config, "-owner", db.Owner},
		{"policy", "sign", "-policy", filepath.Join(offline, "policy.json"), "-key", filepath.Join(offline, "policy-signing.key"), "-organisation", "my-organisation", "-out", filepath.Join(orgs, "my-organisation", "policy.signed.json")},
	} {
		if err := run(args); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- run([]string{"run", "-config", config}) }()

	pool, err := pki.Pool(filepath.Join(dir, "server", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	get := func(c *tls.Config) (int, error) {
		c.RootCAs = pool
		web := &http.Client{Transport: &http.Transport{TLSClientConfig: c, DisableKeepAlives: true}, Timeout: 5 * time.Second}
		res, err := web.Get("https://" + address + "/api/v1/gateways/gateway-1/ledger")
		if err != nil {
			return 0, err
		}
		return res.StatusCode, res.Body.Close()
	}
	pair := func(cert, key []byte, err error) *tls.Config {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil }}
	}
	for try := 0; ; try++ {
		if code, err := get(&tls.Config{}); code == 403 {
			break // a gateway without a certificate
		} else if try == 100 {
			t.Fatal(code, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	gateway := func() *tls.Config {
		cert, err1 := os.ReadFile(filepath.Join(dir, "gateway", "gateway.crt"))
		key, err2 := os.ReadFile(filepath.Join(dir, "gateway", "gateway.key"))
		return pair(cert, key, errors.Join(err1, err2))
	}
	if code, err := get(gateway()); code != 200 {
		t.Error("the real gateway:", code, err)
	}
	other, err := pki.NewCA("other")
	if err != nil {
		t.Fatal(err)
	}
	if code, err := get(pair(other.Gateway("my-organisation", "gateway-1"))); err == nil {
		t.Error("a certificate of another CA was let in:", code)
	}
	if code, err := get(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2:", code)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error("the server did not stop well:", err)
	}
}

// Two policies that trust another CI system, or trust it in another way, never look the same.
func TestSignShowsWhomThePolicyTrusts(t *testing.T) {
	dir, _, _ := install(t)
	offline := filepath.Join(dir, "offline", "my-organisation")
	sign := func(system string) string {
		t.Helper()
		write(t, filepath.Join(offline, "policy.json"), `{"environments":{"production":{"gateway":"gw","projects":[],"min_level":2,"mode":"enforce"}},"ci_systems":{"gitlab":{"issuer":"https://gitlab.example",`+system+`}}}`)
		text := shown(t, "policy", "sign", "-policy", filepath.Join(offline, "policy.json"), "-key", filepath.Join(offline, "policy-signing.key"), "-organisation", "my-organisation", "-out", filepath.Join(dir, "out"))
		return text[strings.Index(text, "\n"):] // without the date
	}
	const claims = `"claims":{"project":"a","branch":"b","pipeline_file":"c","run":"d"}`
	const audience = `"audience":"https://ucg.example/my-organisation",`
	keys := func(kid string) string {
		return `"keys":{"keys":[{"kty":"EC","crv":"P-256","kid":"` + kid + `","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]},`
	}
	seen := map[string]string{}
	for _, system := range []string{
		audience + claims, audience + claims + `,"require":{"protected":"true"}`, audience + claims + `,"require":{"protected":"false"}`,
		audience + strings.Replace(claims, `"d"`, `"d","starter":"e"`, 1), audience + strings.Replace(claims, `"c"`, `"x"`, 1), audience + strings.Replace(claims, `"d"`, `"d","commit":"e"`, 1),
		`"audience":"https://other.example/my-organisation",` + claims, audience + keys("one") + claims, audience + keys("two") + claims,
	} {
		text := sign(system)
		if before, there := seen[text]; there {
			t.Errorf("%s\nlooks like\n%s\n%s", system, before, text)
		}
		seen[text] = system
	}
}
