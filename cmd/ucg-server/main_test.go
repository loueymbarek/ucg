//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"guardian/internal/pki"
)

// install makes an installation and returns a call of "organisation init" on it.
func install(t *testing.T) (dir, orgs string, add func(name, out, caKey string) error) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "data")
	if err := run([]string{"init", "-dir", dir}); err != nil {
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
	pem, err := other.KeyPEM()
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
		doc := `{` + list + `,"organisation_dir":"o","listen":"x","cert":"c","key":"k","client_ca":"ca","state_dir":"s","database":"postgres:///x"}`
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
