package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// SetCopies has the lock of the organisation, the same that a release needs. The largest copy of one
// project that is allowed must not hold it for seconds.
func TestAttackLargeCopyHoldsTheLock(t *testing.T) {
	_, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	name := strings.Repeat("\U0001F600", 500)
	jobs := make([]string, 200)
	for i := range jobs {
		jobs[i] = fmt.Sprintf(`{"id":"%d","name":%q}`, i, name)
	}
	data := json.RawMessage("[" + strings.Join(jobs, ",") + "]")
	var list []Copy
	for i := range MaxCopies / len(data) {
		list = append(list, Copy{"jobs", fmt.Sprint(i + 1), data})
	}
	if err := o.SetCopies(ctx, "c1", exact(now), "1", append(list[:len(list):len(list)], list[0])); !errors.Is(err, ErrTooLarge) {
		t.Error("more than the limit:", err)
	}
	done := make(chan error)
	began := time.Now()
	go func() { done <- o.SetCopies(ctx, "c1", exact(now), "1", list) }()
	time.Sleep(100 * time.Millisecond)
	asked := time.Now()
	_, err := o.Connections(ctx)
	waited := time.Since(asked)
	saved := <-done
	t.Log("saving:", time.Since(began), "another operation waited:", waited, err, saved)
	if saved != nil || err != nil || waited > time.Second {
		t.Error("saved:", saved, "other operation:", err, "waited", waited)
	}
}
