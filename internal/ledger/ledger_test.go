//go:build unix

package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// Entries with a good hash can still tell an impossible story.
func TestImpossibleHistory(t *testing.T) {
	now := time.Now()
	epoch := event{Type: "epoch", Epoch: "ep_1"}
	reserve := event{Type: "reserve", GrantID: "gr_1", RequestID: "rel_1"}
	policyAt := func(at *time.Time, content string) event {
		return event{Type: "policy", SignedAt: at, Content: content}
	}
	for name, list := range map[string][]any{
		"two epochs":            {epoch, event{Type: "epoch", Epoch: "ep_2"}},
		"epoch without a name":  {event{Type: "epoch"}},
		"no epoch":              {reserve, epoch},
		"grant twice":           {epoch, reserve, event{Type: "reserve", GrantID: "gr_1", RequestID: "rel_2"}},
		"request twice":         {epoch, reserve, event{Type: "reserve", GrantID: "gr_2", RequestID: "rel_1"}},
		"policy without time":   {epoch, policyAt(nil, "c")},
		"policy without text":   {epoch, policyAt(&now, "")},
		"older policy":          {epoch, policyAt(&now, "c"), policyAt(new(now.Add(-time.Second)), "d")},
		"outcome, no grant":     {epoch, event{Type: "outcome", GrantID: "gr_1", State: Failed}},
		"reported, no outcome":  {epoch, reserve, event{Type: "reported", GrantID: "gr_1"}},
		"something else":        {epoch, "text"},
		"outcome that is wrong": {epoch, reserve, event{Type: "outcome", GrantID: "gr_1", State: "ODD"}},
	} {
		p := filepath.Join(t.TempDir(), "l")
		j, err := journal.Open(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range list {
			if _, err := j.Append(ev); err != nil {
				t.Fatal(err)
			}
		}
		j.Close()
		if l, err := Open(p); err == nil {
			l.Close()
			t.Error("accepted:", name)
		}
	}
}

// A wrong call changes nothing, so the ledger can still be opened afterwards.
func TestWrongCalls(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	l := open(t, p)
	if err := l.Reserve("gr_1", "rel_1", "d"); err != nil {
		t.Fatal(err)
	}
	seq, _ := l.Position()
	for name, err := range map[string]error{
		"no grant":            l.Reserve("", "rel_2", "d"),
		"no request":          l.Reserve("gr_2", "", "d"),
		"used":                l.Reserve("gr_1", "rel_1", "d"),
		"finish nothing":      l.Finish("gr_2", Failed, ""),
		"finish as reserved":  l.Finish("gr_1", Reserved, ""),
		"report nothing":      l.MarkReported("gr_2"),
		"report too early":    l.MarkReported("gr_1"),
		"policy without time": l.UsePolicy(time.Time{}, "c"),
		"policy without text": l.UsePolicy(time.Now(), ""),
	} {
		if err == nil {
			t.Error("accepted:", name)
		}
	}
	if n, _ := l.Position(); n != seq {
		t.Error("a wrong call was written")
	}
	if err := errors.Join(l.Finish("gr_1", Failed, ""), l.MarkReported("gr_1"), l.MarkReported("gr_1")); err != nil {
		t.Error(err)
	}
	if n, _ := l.Position(); n != seq+2 {
		t.Error("the same report was written twice")
	}
	l.Close()
	for _, err := range []error{l.Reserve("gr_3", "rel_3", "d"), l.UsePolicy(time.Now(), "c")} {
		if err == nil {
			t.Error("accepted without a file")
		}
	}
	if l.Used("gr_3", "rel_3") || l.KnowsPolicy() {
		t.Error("something is known that is not on disk")
	}
	open(t, p)
}

func TestNoPlaceForTheLedger(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none", "l")
	if _, err := Open(missing); err == nil {
		t.Error("no folder")
	}
	if _, _, _, err := NewEpoch(missing); err == nil {
		t.Error("new epoch without a folder")
	}
	if l, err := Open("/dev/null"); err == nil { // nothing stays there
		l.Close()
		t.Error("a ledger that keeps nothing")
	}
}

func TestNewEpochRefuses(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if e, _, _, err := NewEpoch(filepath.Join(file, "ledger")); err == nil || e != "" {
		t.Error("nobody can tell whether there is a ledger:", e, err)
	}
	p := filepath.Join(dir, "ledger")
	if err := os.MkdirAll(filepath.Join(p+".new", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if e, _, _, err := NewEpoch(p); err == nil || e != "" {
		t.Error("the place of the new ledger is taken:", e, err)
	}
	// Damaged lines are left out, but never hide a newer policy.
	lines := []byte{}
	at := time.Now().UTC().Truncate(time.Second)
	add := func(ev any) {
		data, _ := json.Marshal(ev)
		b, _ := json.Marshal(journal.Next(0, "", at, data))
		lines = append(append(lines, b...), '\n')
	}
	lines = append(lines, "damage\n"...)
	add("text")
	later := at.Add(time.Hour)
	add(event{Type: "policy", SignedAt: &later, Content: "new"})
	add(event{Type: "policy", SignedAt: &at, Content: "old"})
	if err := os.WriteFile(p, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := newestPolicy(p); err != nil || got.content != "new" {
		t.Error(got, err)
	}
}
