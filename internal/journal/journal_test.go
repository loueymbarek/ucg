//go:build unix

package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestFollows(t *testing.T) {
	first := Next(0, "", time.Now(), []byte(`1`))
	second := Next(1, first.Hash, time.Now(), []byte(`2`))
	if !first.Follows(0, "") || !second.Follows(1, first.Hash) {
		t.Fatal("a good entry was refused")
	}
	edited := second
	edited.Data = []byte(`3`)
	if edited.Follows(1, first.Hash) || second.Follows(2, first.Hash) || second.Follows(1, "other") {
		t.Error("an entry that is edited, or in the wrong place, was accepted")
	}
}

// Each file is wrong in one way. A half line at the end is not: nobody relied on it.
func TestDamagedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j")
	read := func(Entry) error { return nil }
	j, err := Open(path, read)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := j.Append(i); err != nil {
			t.Fatal(err)
		}
	}
	j.Close()
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(good, []byte("\n"))
	for name, c := range map[string]struct {
		file []byte
		ok   bool
	}{
		"good":      {good, true},
		"half line": {append(bytes.Clone(good), `{"seq":4`...), true},
		"no JSON":   {append(bytes.Clone(good), "x\n"...), false},
		"edited":    {bytes.Replace(good, []byte(`"data":1`), []byte(`"data":7`), 1), false},
		"missing":   {append(bytes.Clone(lines[0]), lines[2]...), false},
		"twice":     {append(bytes.Clone(good), lines[2]...), false},
	} {
		if err := os.WriteFile(path, c.file, 0o600); err != nil {
			t.Fatal(err)
		}
		j, err := Open(path, read)
		if (err == nil) != c.ok || !c.ok && !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			if _, err := j.Append("next"); err != nil {
				t.Error(name, err)
			}
			j.Close()
			if j, err = Open(path, read); err != nil {
				t.Errorf("%s: it cannot be opened after the next entry: %v", name, err)
			} else {
				j.Close()
			}
		}
	}
	odd := errors.New("odd")
	os.WriteFile(path, good, 0o600)
	if _, err := Open(path, func(Entry) error { return odd }); !errors.Is(err, odd) {
		t.Error("an entry that the reader refuses:", err)
	}
	if _, err := Open(filepath.Join(path, "x"), read); err == nil {
		t.Error("a folder that does not exist")
	}
	// A file that cannot be read, and one with a half line that cannot be removed.
	for flag, file := range map[int][]byte{os.O_WRONLY: good, os.O_RDONLY: append(bytes.Clone(good), "half"...)} {
		os.WriteFile(path, file, 0o600)
		f, err := os.OpenFile(path, flag, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := (&Journal{f: f}).load(path, read); err == nil {
			t.Error("no error with flag", flag)
		}
		f.Close()
	}
}

// After one failed write nobody knows what is on disk, so the journal stops for good.
func TestAppendFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j")
	j, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if _, err := j.Append(func() {}); err == nil {
		t.Error("something that is not JSON")
	}
	good := j.f
	for name, flag := range map[string]int{path: os.O_RDONLY /* no write */, "/dev/null": os.O_RDWR /* no sync */} {
		if j.f, err = os.OpenFile(name, flag, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := j.Append(1); err == nil {
			t.Error("no error with", name)
		}
		j.f.Close()
		j.f = good
		if _, err := j.Append(1); err == nil {
			t.Error("it went on after a failed write to", name)
		}
		j.fail = nil
	}
	if _, err := j.Append(1); err != nil || j.seq != 1 {
		t.Error(j.seq, err)
	}
}
