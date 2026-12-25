//go:build unix

package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A process that opened the file before it was replaced must not use the old one.
func TestReplacedWhileOpening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.WriteFile(path+"2", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+"2", path); err != nil {
		t.Fatal(err)
	}
	if err := (&Journal{f: f}).load(path, func(Entry) error { return nil }); !errors.Is(err, ErrLocked) {
		t.Error(err)
	}
}
