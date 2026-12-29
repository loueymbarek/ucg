//go:build unix

package main

import (
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"guardian/internal/pki"
)

func attackInstall(t *testing.T) (config, org, key string, pass []byte) {
	t.Helper()
	dir, orgs, _ := install(t)
	config = filepath.Join(dir, "server", "server.json")
	org = filepath.Join(orgs, "my-organisation")
	key = filepath.Join(org, tokenKeyFile)
	pass, err := pki.ReadPassphrase(settingsOf(t, config).PassphraseFile)
	if err != nil {
		t.Fatal(err)
	}
	return config, org, key, pass
}

// A full disk leaves no half key, commands at the same time make one key, and a
// link is not followed.
func TestAttackMakingTheTokenKey(t *testing.T) {
	config, _, key, pass := attackInstall(t)
	args := []string{"-config", config}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}

	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 20, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	err := connectionKey(args)
	if e := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); e != nil {
		t.Fatal(e)
	}
	if err == nil {
		t.Error("a full disk was not reported")
	}
	if _, err := os.Lstat(key); !os.IsNotExist(err) {
		t.Error("a half key stayed:", err)
	}

	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(target, key); err != nil {
		t.Fatal(err)
	}
	if err := connectionKey(args); err == nil {
		t.Error("wrote through a link")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Error("the target of the link was made")
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	good := 0
	for range 8 {
		wg.Go(func() {
			if connectionKey(args) == nil {
				mu.Lock()
				good++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if _, err := pki.ReadTokenKey(key, pass); err != nil || good != 1 {
		t.Error(good, err)
	}
}

// Whatever is wrong with the token key, the organisation still has what releases need.
func TestAttackBrokenTokenKey(t *testing.T) {
	_, org, key, pass := attackInstall(t)
	good, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := os.ReadFile(filepath.Join(org, "grant-signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := pki.NewTokenKey([]byte("another passphrase of enough length"))
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), good...)
	damaged[len(damaged)/2] ^= 3
	for name, content := range map[string][]byte{
		"empty": {}, "half": good[:len(good)/2], "damaged": damaged, "two keys": append(append([]byte(nil), good...), good...),
		"the signing key": signing, "another passphrase": other, "plain": []byte("0123456789abcdef0123456789abcdef"), "directory": nil,
	} {
		if err := os.RemoveAll(key); err != nil {
			t.Fatal(err)
		}
		if name == "directory" {
			err = os.Mkdir(key, 0o700)
		} else {
			err = os.WriteFile(key, content, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if o, err := readOrganisation(org, "my-organisation", pass); err != nil || o.Tokens != nil || o.SigningKey == nil || o.Rules == nil && o.Problem == nil {
			t.Error(name, err, o.Tokens != nil)
		}
	}
}
