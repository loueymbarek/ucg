//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/pki"
)

// New installations have a key for tokens. A command makes it for the others, and
// never replaces one.
func TestConnectionKey(t *testing.T) {
	dir, orgs, _ := install(t)
	config := filepath.Join(dir, "server", "server.json")
	org := filepath.Join(orgs, "my-organisation")
	key := filepath.Join(org, tokenKeyFile)
	pass, err := pki.ReadPassphrase(settingsOf(t, config).PassphraseFile)
	if err != nil {
		t.Fatal(err)
	}
	if o, err := readOrganisation(org, "my-organisation", pass); err != nil || o.Tokens == nil {
		t.Fatal("a new installation has no key for tokens:", err)
	}
	command := []string{"connection", "key", "-config", config}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	refuses(t, "exists already", command...)
	if after, err := os.ReadFile(key); err != nil || string(after) != string(before) {
		t.Fatal("the key was changed", err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	// Releases do not need this key.
	if o, err := readOrganisation(org, "my-organisation", pass); err != nil || o.Tokens != nil || o.SigningKey == nil {
		t.Error(err)
	}
	refuses(t, "must be one of", append(command, "-organisation", "b")...)
	undo := settings(t, config, map[string]any{"passphrase_file": "gone"})
	refuses(t, "no such file", command...)
	undo()
	if _, err := os.Stat(key); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a refused command left a key")
	}
	if text := shown(t, command...); !strings.Contains(text, key) {
		t.Error(text)
	}
	if i, err := os.Stat(key); err != nil || i.Mode() != 0o600 {
		t.Error(i, err)
	}
	if o, err := readOrganisation(org, "my-organisation", pass); err != nil || o.Tokens == nil {
		t.Error(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if o, err := readOrganisation(org, "my-organisation", pass); err != nil || o.Tokens != nil {
		t.Error("used a key that others can read", err)
	}
}
