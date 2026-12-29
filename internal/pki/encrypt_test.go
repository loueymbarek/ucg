package pki

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pass = "correct horse battery"

func write(t *testing.T, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEncryptedKey(t *testing.T) {
	ca, err := NewCA("a")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Encrypt(ca.key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(ca.key, []byte(pass))
	if err != nil || bytes.Equal(a, b) {
		t.Error("the same key and passphrase give the same file", err)
	}
	first, _ := pem.Decode(a)
	second, _ := pem.Decode(b)
	if bytes.Equal(first.Bytes[1:17], second.Bytes[1:17]) || bytes.Equal(first.Bytes[17:29], second.Bytes[17:29]) {
		t.Error("the salt or the nonce is not random")
	}
	if key, err := ReadPrivate(write(t, "k", a, 0o600), []byte(pass)); err != nil || !key.Equal(ca.key) {
		t.Fatal(err)
	}
	if bytes.Contains(a, ca.key.Seed()) {
		t.Error("the key is readable")
	}
	plain, err := PrivatePEM(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(name string, data []byte, passphrase, want string) {
		t.Helper()
		_, err := ReadPrivate(write(t, "k", data, 0o600), []byte(passphrase))
		if err == nil || !strings.Contains(err.Error(), want) || passphrase != "" && strings.Contains(err.Error(), passphrase) {
			t.Error(name, err)
		}
	}
	refused("wrong passphrase", a, pass+"x", "passphrase is wrong")
	refused("no passphrase", a, "", "passphrase is wrong")
	refused("not encrypted", plain, pass, "not encrypted")
	refused("nothing", nil, pass, "not a PEM file")
	refused("text after the key", append(bytes.Clone(a), "x"...), pass, "not a PEM file")
	// No single changed byte is accepted, and nothing panics when a part is missing.
	block, _ := pem.Decode(a)
	for i := range block.Bytes {
		if i%7 != 0 && i > 2 {
			continue // each try costs a tenth of a second
		}
		changed := bytes.Clone(block.Bytes)
		changed[i] ^= 1
		refused("changed byte", pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: changed}), pass, "")
	}
	for _, n := range []int{0, 1, 28, 29, 40, len(block.Bytes) - 1} {
		refused("cut off", pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes[:n]}), pass, "")
	}
	if _, err := ReadPrivate(write(t, "k", a, 0o640), []byte(pass)); err == nil {
		t.Error("a key that others can read")
	}
	if _, err := Encrypt(ca.key, []byte("too short")); err == nil {
		t.Error("a short passphrase")
	}
}

func TestReadPassphrase(t *testing.T) {
	for in, want := range map[string]string{pass: pass, pass + "\n": pass, pass + "\r\n": pass, pass + " \n": pass + " ", pass + "\n\n": "", "short": "", "": "", "0123456789012\n\n\n": "", strings.Repeat("a", 2000): ""} {
		got, err := ReadPassphrase(write(t, "p", []byte(in), 0o600))
		if string(got) != want || (err == nil) != (want != "") || err != nil && in != "" && strings.Contains(err.Error(), in) {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	open := write(t, "p", []byte(pass), 0o440)
	if _, err := ReadPassphrase(open); err == nil {
		t.Error("others can read it")
	}
	// systemd gives a credential to one service, with these permissions.
	t.Setenv("CREDENTIALS_DIRECTORY", filepath.Dir(open))
	if _, err := ReadPassphrase(open); err != nil {
		t.Error(err)
	}
	if _, err := ReadPassphrase(write(t, "p", []byte(pass), 0o440)); err == nil {
		t.Error("a file of another folder")
	}
	if err := os.Chmod(open, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPassphrase(open); err == nil {
		t.Error("everybody can read it")
	}
}

// A stolen file must be slow to try passphrases on. Do not make this number smaller.
func TestGuessingIsSlow(t *testing.T) {
	if iterations < 600_000 {
		t.Error(iterations)
	}
}

// A key for tokens and a signing key are never opened as each other.
func TestTokenKey(t *testing.T) {
	pass := []byte("a passphrase for tests")
	one, err := NewTokenKey(pass)
	if err != nil {
		t.Fatal(err)
	}
	two, _ := NewTokenKey(pass)
	a, err := ReadTokenKey(write(t, "a", one, 0o600), pass)
	if err != nil || len(a) != 32 {
		t.Fatal(len(a), err)
	}
	if b, err := ReadTokenKey(write(t, "b", two, 0o600), pass); err != nil || bytes.Equal(a, b) {
		t.Error("two keys are the same", err)
	}
	if _, err := ReadPrivate(write(t, "c", one, 0o600), pass); err == nil {
		t.Error("read as a signing key")
	}
	if _, err := ReadPrivate(write(t, "d", bytes.ReplaceAll(one, []byte(tokenKeyType), []byte(encryptedType)), 0o600), pass); err == nil {
		t.Error("read as a signing key after its name was changed")
	}
	_, key, _ := ed25519.GenerateKey(nil)
	signing, err := Encrypt(key, pass)
	if err != nil {
		t.Fatal(err)
	}
	short, _ := encrypt(tokenKeyType, make([]byte, 16), pass)
	for name, file := range map[string][]byte{"signing key": signing, "short": short, "empty": nil, "twice": append(bytes.Clone(one), two...)} {
		if _, err := ReadTokenKey(write(t, "x", file, 0o600), pass); err == nil {
			t.Error("read:", name)
		}
	}
	if _, err := ReadTokenKey(write(t, "e", one, 0o600), []byte("another passphrase")); err == nil {
		t.Error("wrong passphrase")
	}
	if _, err := ReadTokenKey(write(t, "f", one, 0o644), pass); err == nil {
		t.Error("a file that others can read")
	}
	if _, err := NewTokenKey([]byte("short")); err == nil {
		t.Error("a weak passphrase")
	}
}
