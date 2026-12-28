//go:build unix

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/pki"
)

// A crash left a password file. It goes away at the next start, also when that
// start fails because of a mistake in the connection to the server.
func TestStartRemovesPasswordFilesFirst(t *testing.T) {
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := pki.PublicPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	policyPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policyPEM, err := pki.PublicPEM(policyPub)
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{"id": "g", "organisation": "o", "server": "https://localhost:1", "ca": "missing", "cert": "missing", "key": "missing", "grant_keys": []string{"grant.pub"}, "policy_key": "policy.pub", "state_dir": "state",
		"commands": []any{map[string]any{"project": "p", "environment": "e", "artifact": "image", "repository": "r", "argv": []string{"/bin/true"}, "timeout_seconds": 1}}})
	if err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(dir, "state", "staging", "d-1", "credential")
	if err := os.MkdirAll(filepath.Dir(left), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string][]byte{left: []byte("password"), filepath.Join(dir, "grant.pub"): pem, filepath.Join(dir, "policy.pub"): policyPEM, filepath.Join(dir, "gateway.json"): config} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(filepath.Join(dir, "gateway.json"), "run", 1); err == nil {
		t.Fatal("started without a certificate")
	}
	if _, err := os.Lstat(left); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the password file is still there", err)
	}
}

// A configuration of an earlier version says what is missing.
func TestPolicyKeyIsRequired(t *testing.T) {
	dir := t.TempDir()
	config := `{"id":"g","organisation":"o","grant_keys":[],"state_dir":"state","commands":[{"project":"p","environment":"e","artifact":"image","repository":"r","argv":["/bin/true"],"timeout_seconds":1}]}`
	path := filepath.Join(dir, "gateway.json")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(path, "run", 1); err == nil || !strings.Contains(err.Error(), "policy_key") {
		t.Error(err)
	}
}

func TestGatewayDoesNotStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.json")
	refuses := func(action, want string) {
		t.Helper()
		if err := run(path, action, 1); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want ... %s", action, err, want)
		}
	}
	refuses("run", "no such file")
	write := func(keys, state string) {
		doc := `{"id":"g","organisation":"o","server":"https://localhost:1","ca":"c","cert":"c","key":"k","grant_keys":[` + keys + `],"policy_key":"policy.pub","state_dir":"` + state + `","commands":[{"project":"p","environment":"e","artifact":"image","repository":"r","argv":["/bin/true"],"timeout_seconds":1}]}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`"grant.pub"`, "state")
	refuses("run", "grant.pub")
	pub, _, _ := ed25519.GenerateKey(nil)
	pem, err := pki.PublicPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "grant.pub"), pem, 0o600); err != nil {
		t.Fatal(err)
	}
	refuses("run", "policy.pub")
	refuses("other", "unknown action")
	write(`"grant.pub"`, "gateway.json") // a file where the folder should be
	refuses("ledger", "not a directory")
	refuses("new-epoch", "not a directory")
}
