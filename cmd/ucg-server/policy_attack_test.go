//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// -out that is a link, a folder or another file is never changed through it.
func TestAttackPolicySignOut(t *testing.T) {
	dir, _, _ := install(t)
	offline := filepath.Join(dir, "offline", "my-organisation")
	doc, key := filepath.Join(offline, "policy.json"), filepath.Join(offline, "policy-signing.key")
	work := t.TempDir()
	sign := func(out string) error {
		return run([]string{"policy", "sign", "-policy", doc, "-key", key, "-organisation", "my-organisation", "-out", out})
	}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(work, "link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(work, "folder")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{link, folder, folder + "/", work + "/./link", filepath.Join(work, "no", "file")} {
		if sign(out) == nil {
			t.Error("wrote", out)
		}
	}
	// A link to nothing is replaced; its target is not created.
	target, dangling := filepath.Join(work, "target"), filepath.Join(work, "dangling")
	if err := os.Symlink(target, dangling); err != nil {
		t.Fatal(err)
	}
	if err := sign(dangling); err != nil {
		t.Fatal(err)
	}
	absent(t, target)
	if after, err := os.ReadFile(key); err != nil || string(after) != string(before) {
		t.Error("the key changed", err)
	}
	if left, _ := filepath.Glob(filepath.Join(work, ".new-*")); len(left) != 0 {
		t.Error("left behind", left)
	}
}

// init that cannot finish leaves nothing, and keeps what was there before.
func TestAttackInitLeavesNothing(t *testing.T) {
	for name, more := range map[string][]string{
		"address without port": {"-listen", "localhost"},
		"gateway name":         {"-gateway", "BAD"},
	} {
		dir := filepath.Join(t.TempDir(), "data")
		err := run(append([]string{"init", "-dir", dir}, more...))
		if err == nil {
			t.Fatal("accepted", name)
		}
		if name == "address without port" {
			absent(t, dir)
		}
	}
	dir := t.TempDir()
	if run([]string{"init", "-dir", dir}) == nil {
		t.Error("used an existing folder")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Error("removed a folder that was there", err)
	}
}

// The policy key is in no folder of the server or of a gateway.
func TestAttackPolicyKeyStaysOffline(t *testing.T) {
	dir, _, add := install(t)
	if err := add("client-b", filepath.Join(dir, "gateway-b"), filepath.Join(dir, "offline", "ca.key")); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, name := range []string{"my-organisation", "client-b"} {
		b, err := os.ReadFile(filepath.Join(dir, "offline", name, "policy-signing.key"))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, string(b))
	}
	for _, folder := range []string{"server", "gateway", "gateway-b"} {
		err := filepath.WalkDir(filepath.Join(dir, folder), func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			for _, k := range keys {
				if string(b) == k {
					t.Error("the policy key is in", p)
				}
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	}
}

// Names in a refused policy.json reach the terminal without control characters.
func TestAttackPolicyErrorsAreHarmless(t *testing.T) {
	dir, _, _ := install(t)
	key := filepath.Join(dir, "offline", "my-organisation", "policy-signing.key")
	doc := filepath.Join(t.TempDir(), "policy.json")
	const evil = `\u001b[2J\u009b\u202e\r\n`
	const env = `{"gateway":"g","projects":["a"],"min_level":1,"mode":"enforce"}`
	for _, d := range []string{
		`{"` + evil + `":1}`,
		`{"` + evil + `":1,"` + evil + `":2}`,
		`{"environments":{"` + evil + `":` + env + `}}`,
		`{"environments":{"p":{"gateway":"g","projects":["` + evil + `"],"min_level":1,"mode":"enforce"}}}`,
		`{"environments":{"p":{"gateway":"g","projects":[],"min_level":"` + evil + `","mode":"enforce"}}}`,
		"{\"environments\":\x1b}",
		"\u009b",
	} {
		if err := os.WriteFile(doc, []byte(d), 0o600); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"policy", "sign", "-policy", doc, "-key", key, "-organisation", "my-organisation", "-out", doc + ".signed"})
		if err == nil || strings.IndexFunc(err.Error(), func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			t.Errorf("%q: %q", d, err)
		}
	}
}
