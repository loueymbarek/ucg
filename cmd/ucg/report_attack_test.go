package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The two output files must never become one, and a failed call must not replace a file that is there.
func TestAttackReportOutputFiles(t *testing.T) {
	key, _ := signing(t)
	dir := t.TempDir()
	t.Chdir(dir)
	os.WriteFile("sbom.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"}]}`), 0o600)
	os.WriteFile("old", []byte("old"), 0o600)
	if err := os.Symlink(filepath.Join(dir, "target"), "link"); err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string][2]string{
		"same":            {"a", "a"},
		"another path":    {"b", "./b"},
		"link":            {filepath.Join(dir, "target"), "link"},
		"existing list":   {"c", "old"},
		"existing out":    {"old", "d"},
		"over the report": {"e", "sbom.json"},
		"over the key":    {"f", key},
	} {
		var errw strings.Builder
		code := run([]string{"evidence", "sign", "-key", key, "-check", "secrets", "-tool", "npm", "-tool-version", "10", "-sbom", "sbom.json", "-artifact", aFile, "-out", files[0], "-parts-out", files[1]}, io.Discard, &errw)
		if code == 0 {
			t.Error(name, "was accepted")
		}
	}
	if b, _ := os.ReadFile("old"); string(b) != "old" {
		t.Errorf("an existing file was changed: %q", b)
	}
}
