//go:build unix

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"io/fs"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"guardian/internal/pki"
)

func plainKey(t *testing.T, dir string) (string, ed25519.PrivateKey, []byte) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pki.PrivatePEM(k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "policy-signing.key")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, k, b
}

// "is encrypted" must not be said while the key stays readable.
func TestAttackEncryptSymlink(t *testing.T) {
	real, _, plain := plainKey(t, t.TempDir())
	link := filepath.Join(t.TempDir(), "ca.key")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"encrypt", "-key", link})
	if b, _ := os.ReadFile(real); err == nil && string(b) == string(plain) {
		t.Error("encrypt reported success, but the key behind the link is still unencrypted")
	}
}

// Nothing in the file may be lost.
func TestAttackEncryptKeepsOtherBlocks(t *testing.T) {
	p, _, first := plainKey(t, t.TempDir())
	_, _, second := plainKey(t, t.TempDir())
	if err := os.WriteFile(p, append(append([]byte{}, first...), second...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"encrypt", "-key", p}); err == nil {
		t.Error("a file with two keys was accepted, and the second key is gone")
	}
}

// The TLS keys cannot be read encrypted, and nothing decrypts them again.
func TestAttackEncryptTLSKey(t *testing.T) {
	dir, _, _ := install(t)
	for _, k := range []string{"server/server.key", "gateway/gateway.key"} {
		if err := run([]string{"encrypt", "-key", filepath.Join(dir, k)}); err == nil {
			t.Error("encrypted a TLS key, which no program can read then:", k)
		}
	}
}

func TestAttackEncryptRefusals(t *testing.T) {
	dir := t.TempDir()
	p, _, plain := plainKey(t, dir)
	unchanged := func(why string) {
		t.Helper()
		if b, _ := os.ReadFile(p); string(b) != string(plain) {
			t.Error(why, "changed the key")
		}
		if list, _ := os.ReadDir(dir); len(list) != 1 {
			t.Error(why, "left files", list)
		}
	}
	for _, mode := range []fs.FileMode{0o640, 0o604, 0o660} {
		os.Chmod(p, mode)
		if run([]string{"encrypt", "-key", p}) == nil {
			t.Error("accepted mode", mode)
		}
		unchanged("mode")
	}
	os.Chmod(p, 0o600)
	bad := filepath.Join(t.TempDir(), "p")
	os.WriteFile(bad, []byte("short-secret"), 0o600)
	if err := run([]string{"encrypt", "-key", p, "-passphrase-file", bad}); err == nil || strings.Contains(err.Error(), "short-secret") {
		t.Error(err)
	}
	unchanged("short passphrase")
	if os.Getuid() != 0 {
		os.Chmod(dir, 0o500)
		if run([]string{"encrypt", "-key", p}) == nil {
			t.Error("succeeded in a read-only folder")
		}
		os.Chmod(dir, 0o700)
		unchanged("read-only folder")
	} else {
		t.Log("root: the read-only folder is not tested")
	}
	if err := run([]string{"encrypt", "-key", p}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	done, _ := os.ReadFile(p)
	if err := run([]string{"encrypt", "-key", p}); err == nil {
		t.Error("twice")
	}
	if b, _ := os.ReadFile(p); string(b) != string(done) {
		t.Error("the second run changed the file")
	}
}

func TestAttackHelper(t *testing.T) {
	if p := os.Getenv("UCG_ATTACK_KEY"); p != "" {
		if err := run([]string{"encrypt", "-key", p}); err != nil {
			t.Fatal(err)
		}
	}
}

// Killed at any moment, the key is the old file or the complete new one.
func TestAttackEncryptKilled(t *testing.T) {
	for i := range 16 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			p, key, plain := plainKey(t, dir)
			c := exec.Command(os.Args[0], "-test.run=^TestAttackHelper$")
			c.Env = append(os.Environ(), "UCG_ATTACK_KEY="+p)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Duration(i*180+mrand.IntN(180)) * time.Millisecond)
			c.Process.Kill()
			c.Wait()
			b, err := os.ReadFile(p)
			if string(b) != string(plain) {
				if got, err2 := pki.ReadPrivate(p, []byte(offlinePass)); err != nil || err2 != nil || !got.Equal(key) {
					t.Fatal("lost", err, err2)
				}
			}
			list, _ := os.ReadDir(dir)
			for _, e := range list {
				if x, _ := os.ReadFile(filepath.Join(dir, e.Name())); e.Name() != filepath.Base(p) && strings.Contains(string(x), "BEGIN PRIVATE KEY") {
					t.Fatal("an unencrypted copy is left")
				}
			}
		})
	}
}

// A second name on the disk would keep the old key.
func TestAttackEncryptHardLink(t *testing.T) {
	p, _, _ := plainKey(t, t.TempDir())
	if err := os.Link(p, filepath.Join(filepath.Dir(p), "copy")); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"encrypt", "-key", p}); err == nil || !strings.Contains(err.Error(), "hard link") {
		t.Error(err)
	}
}

// The server can still read its key after an administrator encrypted it.
func TestEncryptKeepsTheOwner(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("only root can give files to another user")
	}
	p, _, _ := plainKey(t, t.TempDir())
	if err := os.Chown(p, 1234, 1235); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"encrypt", "-key", p}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Sys().(*syscall.Stat_t); s.Uid != 1234 || s.Gid != 1235 {
		t.Error(s.Uid, s.Gid)
	}
}

// A refused passphrase leaves nothing, and no passphrase is in an error or in the
// wrong folder.
func TestAttackRefusedPassphraseLeavesNothing(t *testing.T) {
	work := t.TempDir()
	bad := filepath.Join(work, "bad")
	os.WriteFile(bad, []byte("tiny-secret\n"), 0o600)
	open := filepath.Join(work, "open")
	os.WriteFile(open, []byte("open-secret-passphrase\n"), 0o600)
	os.Chmod(open, 0o644)
	wrong := filepath.Join(work, "wrong")
	os.WriteFile(wrong, []byte("wrong-secret-passphrase\n"), 0o600)
	dir, _, _ := install(t)
	ca := filepath.Join(dir, "offline", "ca.key")
	config := filepath.Join(dir, "server", "server.json")
	policy := filepath.Join(dir, "offline", "my-organisation", "policy.json")
	pkey := filepath.Join(dir, "offline", "my-organisation", "policy-signing.key")
	out := filepath.Join(work, "out")
	for _, f := range []string{bad, open, wrong} {
		var cmds [][]string
		if f != wrong {
			cmds = append(cmds, []string{"init", "-dir", out, "-passphrase-file", f}, []string{"policy", "key", "-out", out, "-passphrase-file", f})
		}
		cmds = append(cmds, []string{"policy", "sign", "-policy", policy, "-key", pkey, "-organisation", "my-organisation", "-out", out, "-passphrase-file", f},
			[]string{"organisation", "init", "-config", config, "-name", "b", "-ca-key", ca, "-out", out, "-server", "https://localhost:8443", "-passphrase-file", f})
		for _, c := range cmds {
			err := run(c)
			if err == nil || strings.Contains(err.Error(), "secret") {
				t.Error(c[:2], err)
			}
			absent(t, out, filepath.Join(dir, "server", "organisations", "b"), filepath.Join(dir, "offline", "b"))
		}
	}
	secret, err := os.ReadFile(filepath.Join(dir, "server-passphrase", "passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		b, _ := os.ReadFile(p)
		if !d.IsDir() && !strings.Contains(p, "server-passphrase") && (strings.Contains(string(b), strings.TrimSpace(string(secret))) || strings.Contains(string(b), offlinePass) || strings.Contains(string(b), "BEGIN PRIVATE KEY") && !strings.HasSuffix(p, "server.key") && !strings.HasSuffix(p, "gateway.key")) {
			t.Error("secret in", p)
		}
		return nil
	})
	// The server with a wrong passphrase names no passphrase.
	os.WriteFile(filepath.Join(dir, "server-passphrase", "passphrase"), []byte("another-secret-passphrase\n"), 0o600)
	if err := run([]string{"run", "-config", config}); err == nil || strings.Contains(err.Error(), "secret-passphrase") {
		t.Error(err)
	} else {
		t.Log(err)
	}
}

// The server uses one passphrase for all its keys, so a typed one cannot work.
func TestAttackServerKeyNeedsTheFile(t *testing.T) {
	p, _, plain := plainKey(t, t.TempDir())
	key := filepath.Join(filepath.Dir(p), "grant-signing.key")
	if err := os.Rename(p, key); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"encrypt", "-key", key}); err == nil || !strings.Contains(err.Error(), "passphrase_file") {
		t.Error(err)
	}
	if b, _ := os.ReadFile(key); string(b) != string(plain) {
		t.Error("changed")
	}
}

// What does not fit is not cut off and lost.
func TestAttackEncryptLargeFile(t *testing.T) {
	p, _, plain := plainKey(t, t.TempDir())
	large := string(plain) + strings.Repeat("\n", 1<<20) + string(plain)
	if err := os.WriteFile(p, []byte(large), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"encrypt", "-key", p}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Error(err)
	}
	if b, _ := os.ReadFile(p); string(b) != large {
		t.Error("changed")
	}
}
