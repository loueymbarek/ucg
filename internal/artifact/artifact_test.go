package artifact

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

const d = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestParse(t *testing.T) {
	for _, s := range []string{"file:app.tar@" + d, "file:team/app-1.2.jar@" + d, "app@" + d, "registry.example.tn/pay/app@" + d, "localhost:5000/app@" + d} {
		if r, err := Parse(s); err != nil || r.String() != s {
			t.Errorf("Parse(%q) = %v, %v", s, r, err)
		}
	}
	for _, s := range []string{"", "app", "app:latest", "app:1.0@" + d, "reg.tn/app:1@" + d, "app@sha256:abc", "app@" + strings.ToUpper(d), "app@" + d + "\n", "app@" + d + "@" + d,
		"file:../secret@" + d, "file:a/../b@" + d, "file:/etc/passwd@" + d, "file:-rf@" + d, "file:a b@" + d, "file:@" + d, "file:a//b@" + d, "-x@" + d, "a;b@" + d, "file:" + strings.Repeat("a", 500) + "@" + d, "$(id)@" + d, "@" + d} {
		if r, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) accepted %v", s, r)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("registry.example.tn/app@" + d)
	f.Add("file:a/b@" + d)
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if err != nil {
			return
		}
		if r.String() != s || strings.HasPrefix(r.Name, "-") || strings.Contains(r.Name, "..") && r.Kind == KindFile && strings.Contains("/"+r.Name+"/", "/../") || strings.ContainsAny(r.Name, " \t\n;$`|&<>'\"\\\x00") {
			t.Fatalf("unsafe reference accepted: %q", s)
		}
	})
}

func TestTagsAreExplained(t *testing.T) {
	for _, s := range []string{"app", "app:1.0@" + d, "reg.tn/app:1@" + d} {
		if _, err := Parse(s); !errors.Is(err, ErrNotPinned) {
			t.Errorf("Parse(%q): %v", s, err)
		}
	}
}

// The digest of a part of a file must never look like the digest of the file.
func TestReadErrorGivesNoDigest(t *testing.T) {
	broken := io.MultiReader(strings.NewReader("half"), iotest.ErrReader(errors.New("disk")))
	if got, err := CopyAndHash(io.Discard, broken); err == nil || got != "" {
		t.Error(got, err)
	}
	if got, err := HashFile(t.TempDir() + "/none"); err == nil || got != "" {
		t.Error(got, err)
	}
}
