//go:build unix

package ledger

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"guardian/internal/journal"
)

// attackLedger has one reservation, then an old and a newer policy.
func attackLedger(t *testing.T) (path string, old, newer time.Time) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	newer = time.Now().UTC().Truncate(time.Microsecond)
	old = newer.Add(-time.Hour)
	if err := errors.Join(l.Reserve("gr_1", "rel_1", "d"), l.UsePolicy(old, "old"), l.UsePolicy(newer, "new")); err != nil {
		t.Fatal(err)
	}
	return path, old, newer
}

func attackOldRefused(t *testing.T, path string, old time.Time) {
	t.Helper()
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.UsePolicy(old, "old"); !errors.Is(err, ErrPolicyOld) {
		t.Error("the older policy is accepted again:", err)
	}
}

// The disk is full while new-epoch writes the policy, and the operator runs it again.
func TestAttackNewEpochInterrupted(t *testing.T) {
	const child = "UCG_FULL_DISK"
	if path := os.Getenv(child); path != "" {
		signal.Ignore(syscall.SIGXFSZ)
		// Room for the epoch entry, but not for the policy entry.
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 300, Max: 300}); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := NewEpoch(path); !errors.Is(err, syscall.EFBIG) {
			t.Fatal("the write did not fail:", err)
		}
		return
	}
	path, old, _ := attackLedger(t)
	// In a process of its own, because the limit is also for the log of the tests.
	c := exec.Command(os.Args[0], "-test.run=^TestAttackNewEpochInterrupted$", "-test.v")
	c.Env = append(os.Environ(), child+"="+path)
	if out, err := c.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS")) {
		t.Fatalf("%v\n%s", err, out)
	}
	attackOldRefused(t, path, old) // the old ledger is still in place
	if _, _, _, err := NewEpoch(path); err != nil {
		t.Fatal(err)
	}
	attackOldRefused(t, path, old)
	if list, _ := filepath.Glob(path + ".new"); len(list) != 0 {
		t.Error("left", list)
	}
}

// One damaged entry before the policy entries: new-epoch must not forget them silently.
func TestAttackNewEpochDamagedLedger(t *testing.T) {
	path, old, _ := attackLedger(t)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(b, []byte("rel_1"), []byte("rel_X"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, archive, damage, err := NewEpoch(path); err != nil || !errors.Is(damage, journal.ErrCorrupt) || archive == "" {
		t.Fatal(archive, damage, err)
	}
	attackOldRefused(t, path, old)
}

func TestAttackPolicyRestartsAndTornWrite(t *testing.T) {
	path, old, newer := attackLedger(t)
	for range 3 {
		if _, _, _, err := NewEpoch(path); err != nil {
			t.Fatal(err)
		}
		attackOldRefused(t, path, old)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":3,"data":{"type":"policy"`)
	f.Close()
	attackOldRefused(t, path, old)
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.UsePolicy(newer, "twin"); !errors.Is(err, ErrPolicyOld) {
		t.Error("twin accepted", err)
	}
}

// Many concurrent, alternating policies write only strictly newer ones.
func TestAttackPolicyConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Microsecond)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				i := rand.IntN(5)
				err := l.UsePolicy(base.Add(time.Duration(i)*time.Second), string(rune('a'+i)))
				if err != nil && !errors.Is(err, ErrPolicyOld) {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if n, _ := l.Position(); n > 6 {
		t.Error("the ledger grew to", n)
	}
	l.Close()
	if l, err = Open(path); err != nil {
		t.Fatal(err)
	}
	l.Close()
}
