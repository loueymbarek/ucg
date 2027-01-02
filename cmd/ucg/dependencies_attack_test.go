package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A job writes -declared "$LIST". When the variable is empty, nothing is compared: that must not be "passed".
func TestAttackEmptyDeclared(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := filepath.Join(dir, "key.pem")
	attackKey(t, key)
	found := write("found.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"evil","version":"6.6.6","purl":"pkg:npm/evil@6.6.6"}]}`)
	var out, errw bytes.Buffer
	code := signEvidence([]string{"-key", key, "-check", "dependencies", "-tool", "syft", "-tool-version", "1", "-artifact",
		"file:app@sha256:" + strings.Repeat("a", 64), "-sbom", found, "-declared", "", "-out", filepath.Join(dir, "e.json")}, &out, &errw)
	if code == 0 && strings.Contains(out.String(), "passed") {
		t.Errorf("an empty -declared signs: %s", out.String())
	}
}

func attackKey(t *testing.T, path string) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(nil)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err == nil {
		err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}
