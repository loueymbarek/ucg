package pki

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// Every odd file must be refused, without a panic.
func TestAttackOddKeyFiles(t *testing.T) {
	ca, err := NewCA("a")
	if err != nil {
		t.Fatal(err)
	}
	good, err := Encrypt(ca.key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := PrivatePEM(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(good)
	enc := func(typ string, h map[string]string, b []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: typ, Headers: h, Bytes: b})
	}
	version := bytes.Clone(blk.Bytes)
	version[0] = 2
	for name, data := range map[string][]byte{
		"header":                   enc(blk.Type, map[string]string{"Proc-Type": "4,ENCRYPTED"}, blk.Bytes),
		"twice":                    append(bytes.Clone(good), good...),
		"then plain":               append(bytes.Clone(good), plain...),
		"plain before":             append(bytes.Clone(plain), good...),
		"other type":               enc("PRIVATE KEY", nil, blk.Bytes),
		"other type 2":             enc("ENCRYPTED PRIVATE KEY", nil, blk.Bytes),
		"other version":            enc(blk.Type, nil, version),
		"extended":                 enc(blk.Type, nil, append(bytes.Clone(blk.Bytes), 0)),
		"empty block":              enc(blk.Type, nil, nil),
		"huge":                     enc(blk.Type, nil, append(bytes.Clone(blk.Bytes), make([]byte, 32<<20)...)),
		"huge tail":                append(bytes.Clone(good), bytes.Repeat([]byte("A"), 32<<20)...),
		"garbage before":           append([]byte("garbage\n"), good...),
		"plain seed line before":   append([]byte("MC4CAQAwBQYDK2VwBCIEIA\n"), good...),
		"damaged copy before":      append([]byte("-----BEGIN UCG ENCRYPTED PRIVATE KEY-----\n!!!!\n-----END UCG ENCRYPTED PRIVATE KEY-----\n"), good...),
		"unterminated copy before": append(bytes.Clone(good[:len(good)/2]), append([]byte("\n"), good...)...),
	} {
		p := write(t, "k", data, 0o600)
		if _, err := ReadPrivate(p, []byte(pass)); err == nil {
			t.Error("accepted:", name)
		} else if bytes.Contains([]byte(err.Error()), []byte(pass)) || len(err.Error()) > 500 {
			t.Error(name, err)
		}
	}
}

// The systemd exception must cover only files of the credential folder itself.
func TestAttackCredentialsDirectory(t *testing.T) {
	outside := write(t, "shared", []byte(pass), 0o440)
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPassphrase(filepath.Join(dir, "link")); err == nil {
		t.Error("a link from the credential folder to a group-readable file outside was read")
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(filepath.Dir(outside), "deeper")
	if err := os.Mkdir(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inner, filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPassphrase(dir + "/sub/../shared"); err == nil {
		t.Error("dir/sub/../shared left the credential folder and was read")
	}
}
