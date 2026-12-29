//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/pki"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

const offlinePass = "a passphrase for tests"

func init() { ask = func(string) ([]byte, error) { return []byte(offlinePass), nil } }

var (
	shared       string // TestMain deletes it
	installation = sync.OnceValues(func() (string, error) {
		parent, err := os.MkdirTemp("", "ucg-test-")
		if err != nil {
			return "", err
		}
		shared = parent
		return filepath.Join(parent, "data"), run([]string{"init", "-dir", filepath.Join(parent, "data")})
	})
)

func TestMain(m *testing.M) {
	code := m.Run()
	if shared != "" {
		os.RemoveAll(shared)
	}
	os.Exit(code)
}

// install makes an installation and returns a call of "organisation init" on it.
func install(t *testing.T) (dir, orgs string, add func(name, out, caKey string) error) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "data")
	// Encrypting its keys is slow on purpose, so all tests use copies of one installation.
	first, err := installation()
	if err == nil {
		err = os.CopyFS(dir, os.DirFS(first))
	}
	if err == nil {
		err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.IsDir() {
				return os.Chmod(p, 0o700)
			} else if err == nil {
				return os.Chmod(p, 0o600)
			}
			return err
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "server", "server.json")
	return dir, filepath.Join(dir, "server", "organisations"), func(name, out, caKey string) error {
		return run([]string{"organisation", "init", "-config", config, "-name", name, "-ca-key", caKey, "-out", out, "-server", "https://localhost:8443"})
	}
}

func absent(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Error("left behind:", p, err)
		}
	}
}

func TestOrganisationInitRefusals(t *testing.T) {
	dir, orgs, add := install(t)
	caKey, out := filepath.Join(dir, "offline", "ca.key"), filepath.Join(dir, "gateway-b")
	for _, name := range []string{"", ".", "..", "../x", "a/b", "A", "-a", "a\n"} {
		if add(name, out, caKey) == nil {
			t.Error("accepted name", name)
		}
	}
	other, err := pki.NewCA("other")
	if err != nil {
		t.Fatal(err)
	}
	pem, err := other.EncryptedKey([]byte(offlinePass))
	if err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(dir, "wrong.key")
	if err := os.WriteFile(wrong, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if add("client-b", out, wrong) == nil {
		t.Error("accepted the key of another CA")
	}
	if err := os.Chmod(caKey, 0o640); err != nil {
		t.Fatal(err)
	}
	if add("client-b", out, caKey) == nil {
		t.Error("accepted a CA key that others can read")
	}
	if err := os.Chmod(caKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if add("my-organisation", out, caKey) == nil {
		t.Error("made an existing organisation again")
	}
	absent(t, out, filepath.Join(orgs, "client-b"), filepath.Join(dir, "server", "x"))
	if add("client-b", filepath.Join(dir, "gateway"), caKey) == nil {
		t.Error("wrote into an existing gateway folder")
	}
	absent(t, filepath.Join(orgs, "client-b"))

	if err := add("client-b", out, caKey); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{out, filepath.Join(orgs, "client-b")} {
		err := filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			st, err := e.Info()
			if err == nil && st.Mode().Perm()&0o077 != 0 {
				t.Error(p, st.Mode())
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	}
}

// A refusal leaves nothing: no gateway key, and nothing that blocks the next try.
func TestOrganisationInitLeavesNothingWhenItCannotFinish(t *testing.T) {
	dir, orgs, add := install(t)
	caKey := filepath.Join(dir, "offline", "ca.key")

	// -out is the place of the organisation's own folder, or inside it.
	b := filepath.Join(orgs, "client-b")
	if add("client-b", b, caKey) == nil {
		t.Error("accepted -out as the organisation folder")
	}
	absent(t, b)
	c := filepath.Join(orgs, "client-c")
	if add("client-c", filepath.Join(c, "gateway"), caKey) == nil {
		t.Error("accepted -out inside the organisation folder")
	}
	absent(t, c)

	// The offline folder has a policy key for this name already. It stays.
	key := filepath.Join(dir, "offline", "client-e", "policy-signing.key")
	if err := os.Mkdir(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("old key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if add("client-e", filepath.Join(dir, "gateway-e"), caKey) == nil {
		t.Error("made files although there is a policy key")
	}
	absent(t, filepath.Join(dir, "gateway-e"), filepath.Join(orgs, "client-e"))
	if b, err := os.ReadFile(key); err != nil || string(b) != "old key" {
		t.Error("the old policy key is gone", err)
	}

	// The server's folder cannot be written to.
	if os.Geteuid() == 0 {
		t.Skip("root can write everywhere")
	}
	if err := os.Chmod(orgs, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(orgs, 0o700)
	out := filepath.Join(dir, "gateway-d")
	if add("client-d", out, caKey) == nil {
		t.Fatal("wrote into a read-only folder")
	}
	absent(t, out)
}

func TestOrganisationsInSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	for list, ok := range map[string]bool{
		`"organisations":["a","b"]`: true, `"organisations":[]`: false, `"organisations":["a","a"]`: false, `"organisations":["../a"]`: false, `"organisations":[""]`: false,
		`"organisation":"a"`: false, // before task 1.3
	} {
		doc := `{` + list + `,"organisation_dir":"o","listen":"x","cert":"c","key":"k","client_ca":"ca","state_dir":"s","passphrase_file":"p","database":"postgres:///x"}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := load(path); (err == nil) != ok {
			t.Error(list, err)
		}
	}
}

// A version from before task 1.3 reads pipeline-keys.json and ignores the organisation.
func TestOlderVersionDoesNotReadTheKeys(t *testing.T) {
	if name := filepath.Base(keyFile(config{StateDir: "s"}).Path); name == "pipeline-keys.json" {
		t.Fatal("after going back, the key of one client would work for another")
	}
}

func TestPrintable(t *testing.T) {
	if got := printable("a\x1b[2J\n\tb\u202ec é"); got != "a\uFFFD[2J\uFFFD\uFFFDb\uFFFDc é" {
		t.Errorf("%q", got)
	}
}

// The real command shows text of a gateway without control characters or new lines.
func TestAttackTimelineOutput(t *testing.T) {
	ctx := context.Background()
	db, err := storetest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Remove)
	dir, _, _ := install(t)
	config := filepath.Join(dir, "server", "server.json")
	b, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c["database"] = db.Server
	if b, err = json.Marshal(c); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, db.Owner, storetest.ServerUser, "my-organisation"); err != nil {
		t.Fatal(err)
	}
	p, err := store.Open(ctx, db.Server)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	o, err := p.Organisation(ctx, "my-organisation")
	if err != nil {
		t.Fatal(err)
	}
	evil := "x\n2026-01-01T00:00:00Z\tserver\tgrant issued\r\x1b[2J\u009b2J\u2028\u202e\x00\a"
	if err := o.AddRefusal(ctx, store.Refusal{Gateway: "gw-a", Release: "rel_x", GrantID: evil, Detail: evil}); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	err = run([]string{"audit", "timeline", "-config", config, "-id", "rel_x"})
	os.Stdout = old
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "\n") != 2 || strings.ContainsAny(string(out), "\r\t\x1b\u009b\u2028\u202e\x00\a") {
		t.Errorf("%q", out)
	}
}

func TestPolicySign(t *testing.T) {
	dir, orgs, _ := install(t)
	offline := filepath.Join(dir, "offline", "my-organisation")
	doc, key, out := filepath.Join(offline, "policy.json"), filepath.Join(offline, "policy-signing.key"), filepath.Join(orgs, "my-organisation", "policy.signed.json")
	absent(t, out, filepath.Join(orgs, "my-organisation", "policy-signing.key"), filepath.Join(orgs, "my-organisation", "policy.json"))
	sign := func(doc, key, org, out string, more ...string) error {
		return run(append([]string{"policy", "sign", "-policy", doc, "-key", key, "-organisation", org, "-out", out}, more...))
	}
	folder := filepath.Join(orgs, "my-organisation")
	if _, err := readPolicy(folder, "my-organisation"); err == nil {
		t.Error("a policy before it was signed")
	}
	for name, err := range map[string]error{
		"days 0": sign(doc, key, "my-organisation", out, "-days", "0"), "days 367": sign(doc, key, "my-organisation", out, "-days", "367"),
		"huge": sign(doc, key, "my-organisation", out, "-days", "213504"), "name": sign(doc, key, "../x", out), "missing": sign(doc, key, "my-organisation", ""),
	} {
		if err == nil {
			t.Error("accepted:", name)
		}
	}
	absent(t, out)
	// Never over another file, such as the policy or the key itself.
	for _, p := range []string{doc, key} {
		before, _ := os.ReadFile(p)
		if sign(doc, key, "my-organisation", p) == nil {
			t.Error("wrote over", p)
		}
		if after, _ := os.ReadFile(p); string(after) != string(before) {
			t.Error("changed", p)
		}
	}
	for range 2 {
		if err := sign(doc, key, "my-organisation", out); err != nil {
			t.Fatal(err)
		}
	}
	r, err := readPolicy(folder, "my-organisation")
	if err != nil || r.Expires.Sub(r.SignedAt) != 90*24*time.Hour {
		t.Fatal(r, err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if sign(doc, key, "my-organisation", out) == nil {
		t.Error("used a key that others can read")
	}
	if err := run([]string{"policy", "key", "-out", offline}); err == nil {
		t.Error("policy key wrote into an existing folder")
	}
	if err := run([]string{"policy", "key", "-out", filepath.Join(dir, "new")}); err != nil {
		t.Error(err)
	}
}

func TestMemberAddRefusals(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "server.json")
	doc := `{"organisations":["a"],"organisation_dir":"o","listen":"x","cert":"c","key":"k","client_ca":"ca","state_dir":"s","passphrase_file":"p","database":"postgres:///none?host=/nowhere"}`
	if err := os.WriteFile(config, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for want, args := range map[string][]string{
		"-owner must be": {}, "ID of a person": {"-owner", "a\nb"}, "must be one of": {"-owner", "x", "-organisation", "b"}, "no sign-in.json": {"-owner", "x"},
	} {
		if err := run(append([]string{"member", "add", "-config", config}, args...)); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(want, err)
		}
	}
}

// A signing key without encryption is refused, and "encrypt" repairs that.
func TestEncrypt(t *testing.T) {
	dir, orgs, _ := install(t)
	pass := filepath.Join(dir, "server-passphrase", "passphrase")
	key := filepath.Join(orgs, "my-organisation", "grant-signing.key")
	secret, err := pki.ReadPassphrase(pass)
	if err != nil {
		t.Fatal(err)
	}
	private, err := pki.ReadPrivate(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	// The three keys are encrypted, and the server's passphrase does not open the offline ones.
	for _, p := range []string{key, filepath.Join(dir, "offline", "ca.key"), filepath.Join(dir, "offline", "my-organisation", "policy-signing.key")} {
		b, err := os.ReadFile(p)
		if err != nil || !strings.HasPrefix(string(b), "-----BEGIN UCG ENCRYPTED PRIVATE KEY-----") {
			t.Error(p, err)
		}
		if _, err := pki.ReadPrivate(p, secret); (err == nil) != (p == key) {
			t.Error(p, err)
		}
	}
	plain, err := pki.PrivatePEM(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func() error { return run([]string{"run", "-config", filepath.Join(dir, "server", "server.json")}) }
	if err := serve(); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatal(err)
	}
	if err := run([]string{"encrypt", "-key", key, "-passphrase-file", pass}); err != nil {
		t.Fatal(err)
	}
	if again, err := pki.ReadPrivate(key, secret); err != nil || !again.Equal(private) {
		t.Fatal(err)
	}
	if st, err := os.Stat(key); err != nil || st.Mode().Perm() != 0o600 {
		t.Error(st.Mode(), err)
	}
	before, _ := os.ReadFile(key)
	for name, args := range map[string][]string{"encrypted already": {"-key", key, "-passphrase-file", pass}, "-key is required": {}, "only ca.key": {"-key", filepath.Join(dir, "server", "ca.crt")}} {
		if err := run(append([]string{"encrypt"}, args...)); err == nil || !strings.Contains(err.Error(), name) {
			t.Error(name, err)
		}
	}
	if after, _ := os.ReadFile(key); string(after) != string(before) {
		t.Error("a refused command changed the key")
	}
	// A wrong passphrase of the server is refused, and never shown.
	if err := os.WriteFile(pass, []byte("another passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := serve(); err == nil || !strings.Contains(err.Error(), "passphrase is wrong") || strings.Contains(err.Error(), "another") {
		t.Error(err)
	}
}

func TestPassphraseIsAskedTwice(t *testing.T) {
	old := ask
	defer func() { ask = old }()
	for name, answers := range map[string][]string{"differ": {offlinePass, offlinePass + "x"}, "characters": {"short", "short"}} {
		ask = func(string) ([]byte, error) {
			a := answers[0]
			answers = answers[1:]
			return []byte(a), nil
		}
		dir := filepath.Join(t.TempDir(), "data")
		if err := run([]string{"init", "-dir", dir}); err == nil || !strings.Contains(err.Error(), name) {
			t.Error(name, err)
		}
		absent(t, dir)
	}
}

// shown runs a command and returns what it prints.
func shown(t *testing.T, args ...string) string {
	t.Helper()
	old := os.Stdout
	path := filepath.Join(t.TempDir(), "out")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = f
	err = run(args)
	os.Stdout = old
	f.Close()
	b, _ := os.ReadFile(path)
	if err != nil {
		t.Fatal(args, err)
	}
	return string(b)
}

// FR-038: from the first policy to a second one, and back again, with the commands
// that an administrator uses.
func TestGoingBackToAPolicy(t *testing.T) {
	db, err := storetest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Remove)
	dir, orgs, _ := install(t)
	config := filepath.Join(dir, "server", "server.json")
	settings(t, config, map[string]any{"database": db.Server, "listen": "256.0.0.1:1"})
	offline, out := filepath.Join(dir, "offline", "my-organisation"), filepath.Join(orgs, "my-organisation", "policy.signed.json")
	doc, saved := filepath.Join(offline, "policy.json"), filepath.Join(offline, "old.signed.json")
	sign := func(from string, more ...string) []string {
		return append([]string{"policy", "sign", "-policy", from, "-key", filepath.Join(offline, "policy-signing.key"), "-organisation", "my-organisation", "-out", out}, more...)
	}
	use := func() { // the server records the policy, and then cannot listen at this address
		t.Helper()
		if err := run([]string{"run", "-config", config}); err == nil || !strings.Contains(err.Error(), "256.0.0.1") {
			t.Fatal(err)
		}
	}
	if err := run([]string{"migrate", "-config", config, "-owner", db.Owner}); err != nil {
		t.Fatal(err)
	}
	const first = `{"environments": {"production": {"gateway":"gw","projects":["pay","web"],"min_level":2,"mode":"canary","canary":["pay"]}}}`
	write(t, doc, first+"\n")
	if text := shown(t, sign(doc)...); !strings.Contains(text, "CANARY MODE: a lower level or a missing approval blocks only pay\n") {
		t.Error(text)
	}
	use()
	write(t, doc, strings.Replace(first, `"mode":"canary","canary":["pay"]`, `"mode":"warn"`, 1))
	if text := shown(t, sign(doc)...); !strings.Contains(text, "WARN MODE") {
		t.Error(text)
	}
	use()

	history := strings.Split(strings.TrimSpace(shown(t, "policy", "history", "-config", config)), "\n")
	if len(history) != 3 || strings.Contains(history[1], "newest") || !strings.Contains(history[2], "newest") {
		t.Fatal(history)
	}
	version := strings.Fields(history[1])[1]
	show := []string{"policy", "show", "-config", config, "-version", version}
	if text := shown(t, show...); text != first+"\n" {
		t.Errorf("%q", text)
	}
	refuses(t, "-version is required", show[:4]...)
	refuses(t, "no policy with this version", append(slices.Clone(show), "-version", "sha256:0")...)
	refuses(t, "exists", append(slices.Clone(show), "-out", doc)...)
	shown(t, append(show, "-out", saved)...)

	// The saved file alone does not bring it back.
	b, _ := os.ReadFile(saved)
	newer, _ := os.ReadFile(out)
	write(t, out, string(b))
	refuses(t, "", "run", "-config", config)
	write(t, out, string(newer))

	// Only what this key signed for this organisation can be signed again. The file comes
	// from the server, so what is in it never decides whether it is checked.
	again := func(more ...string) []string {
		return append(append([]string{"policy", "sign", "-again", saved}, sign("")[4:]...), more...)
	}
	write(t, saved, strings.Replace(string(b), `"signature": "`, `"signature": "AAAA`, 1))
	refuses(t, "the old policy", again()...)
	write(t, saved, first) // a good policy, but nobody signed it
	refuses(t, "the old policy", again()...)
	write(t, saved, string(b))
	refuses(t, "the old policy", again("-organisation", "client-b")...)
	refuses(t, "use -again", sign(saved)...)
	refuses(t, "one of -policy and -again", again("-policy", doc)...)
	refuses(t, "are required", again("-again", "")...)
	refuses(t, "-old-key belongs to -again", sign(doc, "-old-key", filepath.Join(offline, "policy-signing.pub"))...)
	if err := run([]string{"policy", "key", "-out", filepath.Join(dir, "new-key")}); err != nil {
		t.Fatal(err)
	}
	newKey := filepath.Join(dir, "new-key", "policy-signing.key")
	refuses(t, "the old policy", again("-key", newKey)...)
	refuses(t, "the old policy", again("-key", newKey, "-old-key", filepath.Join(dir, "new-key", "policy-signing.pub"))...)
	refuses(t, "no such file", again("-key", newKey, "-old-key", "gone")...)
	if after, _ := os.ReadFile(out); string(after) != string(newer) {
		t.Error("a refused command wrote the policy")
	}
	// After a change of the key, the old public key shows that the file is real.
	if text := shown(t, again("-key", newKey, "-old-key", filepath.Join(offline, "policy-signing.pub"), "-out", filepath.Join(dir, "with-new-key"))...); !strings.Contains(text, "CANARY MODE") {
		t.Error(text)
	}

	if text := shown(t, again()...); !strings.Contains(text, "Going back to the policy that was signed on 20") || !strings.Contains(text, "CANARY MODE") {
		t.Error(text)
	}
	use()
	history = strings.Split(strings.TrimSpace(shown(t, "policy", "history", "-config", config)), "\n")
	if len(history) != 4 || strings.Fields(history[3])[1] != version {
		t.Error(history)
	}
	if text := shown(t, show...); text != first+"\n" {
		t.Errorf("%q", text)
	}
}
