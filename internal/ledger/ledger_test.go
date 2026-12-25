//go:build unix

package ledger

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"guardian/internal/journal"
)

func open(t *testing.T, path string) *Ledger {
	t.Helper()
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// AT-018: many simultaneous attempts, one winner.
func TestOneWinner(t *testing.T) {
	l := open(t, filepath.Join(t.TempDir(), "l"))
	var won atomic.Int64
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			// Half reuse the grant, half use another grant for the same request.
			id := "gr_1"
			if i%2 == 1 {
				id = fmt.Sprint("gr_", i)
			}
			if err := l.Reserve(id, "rel_1", "d"); err == nil {
				won.Add(1)
			} else if !errors.Is(err, ErrUsed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d reservations succeeded", won.Load())
	}
}

func TestStateSurvivesRestartAndCrashBecomesUnknown(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	l := open(t, p)
	epoch := l.Epoch()
	for _, id := range []string{"a", "b", "c"} {
		if err := l.Reserve("gr_"+id, "rel_"+id, "d"); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Finish("gr_a", Succeeded, ""); err != nil {
		t.Fatal(err)
	}
	if err := l.Finish("gr_b", Failed, "x"); err != nil {
		t.Fatal(err)
	}
	if err := l.Finish("gr_b", Succeeded, ""); err == nil {
		t.Fatal("an outcome was changed")
	}
	l.Close() // gr_c is still reserved, as after a power cut

	l = open(t, p)
	if l.Epoch() != epoch {
		t.Fatal("epoch changed")
	}
	want := map[string]State{"gr_a": Succeeded, "gr_b": Failed, "gr_c": Unknown}
	for _, r := range l.Records() {
		if r.State != want[r.GrantID] {
			t.Errorf("%s is %s", r.GrantID, r.State)
		}
		if err := l.Reserve(r.GrantID, r.RequestID, "d"); !errors.Is(err, ErrUsed) {
			t.Errorf("%s could be used again: %v", r.GrantID, err)
		}
	}
}

func TestDamageIsDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	l := open(t, p)
	_ = l.Reserve("gr_1", "rel_1", "d")
	_ = l.Finish("gr_1", Failed, "bad")
	l.Close()
	good, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(good, []byte("\n"))
	bad := map[string][]byte{
		"edited":  bytes.Replace(good, []byte("FAILED"), []byte("SUCCEEDED"), 1),
		"removed": append(append([]byte{}, lines[0]...), lines[2]...),
		"swapped": append(append(append([]byte{}, lines[0]...), lines[2]...), lines[1]...),
	}
	for name, b := range bad {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if l, err := Open(p); !errors.Is(err, journal.ErrCorrupt) {
			if err == nil {
				l.Close()
			}
			t.Errorf("%s: %v", name, err)
		}
	}
	// A line cut short by a power failure was never confirmed, so it is dropped.
	cut := append(append([]byte{}, good...), []byte(`{"seq":4,"time":`)...)
	if err := os.WriteFile(p, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	l = open(t, p)
	if n, _ := l.Position(); n != 3 {
		t.Fatalf("position %d", n)
	}
	if err := l.Reserve("gr_2", "rel_2", "d"); err != nil {
		t.Fatal(err)
	}
}

func TestOneProcessAndNewEpoch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	l := open(t, p)
	if _, err := Open(p); !errors.Is(err, journal.ErrLocked) {
		t.Fatal("opened twice:", err)
	}
	if _, _, _, err := NewEpoch(p); !errors.Is(err, journal.ErrLocked) {
		t.Fatal("new epoch while running:", err)
	}
	old := l.Epoch()
	l.Close()
	epoch, archive, _, err := NewEpoch(p)
	if err != nil || epoch == old {
		t.Fatal(epoch, err)
	}
	if _, err := os.Stat(archive); err != nil {
		t.Fatal("old ledger was not kept:", err)
	}
}

// A copy that continued differently has the right length but the wrong history.
func TestContains(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	l := open(t, p)
	base, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Reserve("gr_1", "rel_1", "d")
	seq, head := l.Position()
	if !l.Contains(seq, head) || l.Contains(seq+1, head) || l.Contains(0, "") {
		t.Fatal("wrong answer for the real ledger")
	}
	l.Close()
	if err := os.WriteFile(p, base, 0o600); err != nil {
		t.Fatal(err)
	}
	l = open(t, p)
	_ = l.Reserve("gr_2", "rel_2", "d")
	if n, _ := l.Position(); n != seq || l.Contains(seq, head) {
		t.Fatal("a different history was accepted")
	}
}
