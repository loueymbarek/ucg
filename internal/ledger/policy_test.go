//go:build unix

package ledger

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUsePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 25, 10, 0, 0, 1000, time.UTC)
	use := func(at time.Time, content string, want error) {
		t.Helper()
		if err := l.UsePolicy(at, content); !errors.Is(err, want) {
			t.Error(err, "want", want)
		}
	}
	use(at, "a", nil)
	n, _ := l.Position()
	use(at, "a", nil)
	if m, _ := l.Position(); m != n {
		t.Error("the same policy was written twice")
	}
	use(at.Add(-time.Microsecond), "b", ErrPolicyOld)
	use(at, "b", ErrPolicyOld)
	use(at.Add(time.Microsecond), "b", nil)
	if l.UsePolicy(time.Time{}, "c") == nil || l.UsePolicy(at.Add(time.Hour), "") == nil {
		t.Error("accepted a policy without a time or a content")
	}
	l.Close()
	if l, err = Open(path); err != nil {
		t.Fatal(err)
	}
	use(at, "a", ErrPolicyOld)
	l.Close()
	if _, _, _, err := NewEpoch(path); err != nil {
		t.Fatal(err)
	}
	if l, err = Open(path); err != nil {
		t.Fatal(err)
	}
	use(at, "a", ErrPolicyOld)
	use(at.Add(time.Microsecond), "b", nil)
	l.Close()
	// A damaged memory is refused, not forgotten.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), `"policy"`, `"polizy"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(path); err == nil {
		l.Close()
		t.Error("opened a damaged ledger")
	}
}

// A damaged entry is not believed: a wrong date could block every later policy.
func TestNewEpochIgnoresADamagedPolicy(t *testing.T) {
	path, _, newer := attackLedger(t)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	year := newer.Format(`"signed_at":"2006`)
	i := strings.LastIndex(string(b), year)
	if i < 0 {
		t.Fatal(string(b))
	}
	if err := os.WriteFile(path, []byte(string(b[:i])+`"signed_at":"2999`+string(b[i+len(year):])), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, damage, err := NewEpoch(path); damage == nil || err != nil {
		t.Fatal(damage, err)
	}
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.UsePolicy(newer, "new"); err != nil {
		t.Error(err)
	}
}

// Without an earlier policy there is a warning, and a ledger that appears
// meanwhile is never replaced.
func TestNewEpochWithoutPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	for _, name := range []string{"no ledger", "ledger without policy"} {
		if _, _, damage, err := NewEpoch(path); err != nil || !errors.Is(damage, ErrNoPolicy) {
			t.Error(name, damage, err)
		}
		if list, _ := filepath.Glob(path + ".new"); len(list) != 0 {
			t.Error(name, "left", list)
		}
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, damage, err := NewEpoch(path); err != nil || !errors.Is(damage, ErrNoPolicy) {
		t.Error("empty", damage, err)
	}
	l, err := Open(path)
	if err != nil || l.KnowsPolicy() || l.UsePolicy(time.Now().UTC(), "a") != nil || !l.KnowsPolicy() {
		t.Fatal(err)
	}
	l.Close()
	if _, _, damage, err := NewEpoch(path); err != nil || damage != nil {
		t.Error(damage, err)
	}
	if list, _ := filepath.Glob(path + ".new"); len(list) != 0 {
		t.Error("left", list)
	}
}
