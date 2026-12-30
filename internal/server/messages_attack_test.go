//go:build unix

package server

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/store"
)

type countingMessages struct {
	*brokenStore
	n atomic.Int64
}

func (c *countingMessages) ConnectionsWithMessages(context.Context, time.Time) (map[string]bool, error) {
	c.n.Add(1)
	return map[string]bool{messageConnection: true}, nil
}

// The signed policy names another address now (or the token does not open), but GitLab goes on sending.
// The loop must not spin.
func TestAttackMessagesThatCannotBeHandledDoNotSpin(t *testing.T) {
	x, o, send, _ := messageRig(t)
	x.store.connections[0].Address = "https://moved.example"
	if code, out := send("a", pipelineOf(1, 31)); code != 202 {
		t.Fatal(code, out)
	}
	counting := &countingMessages{brokenStore: x.store}
	o.Store = counting
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	x.s.Sync(ctx)
	if n := counting.n.Load(); n > 10 {
		t.Error("in half a second the loop asked the database this many times:", n)
	}
}

// A message that stops UCG (a panic) does not come back for ever.
func TestAttackMessageThatStopsUCGEnds(t *testing.T) {
	x, o, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	o.Store = panicCopies{x.store}
	now := time.Now()
	x.s.cfg.Now = func() time.Time { return now }
	for range 12 {
		x.s.onlyMessages(t.Context(), o, x.store.connections[0])
		now = now.Add(time.Hour)
	}
	if m := x.store.messages[0]; m.Status == store.MessageWaiting {
		t.Error("still waiting after tries:", m.Tries)
	}
}

// GitLab answers 500 for one run only. Messages about other runs are still handled.
func TestAttackOneBadRunDoesNotFailTheOthers(t *testing.T) {
	x, o, send, _ := messageRig(t)
	now := time.Now()
	send("a", pipelineOf(1, 31))
	send("b", pipelineOf(1, 32))
	x.s.cfg.Now = func() time.Time { return now }
	x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/pipelines/31") {
			w.WriteHeader(500)
			return true
		}
		return false
	}
	for range 6 {
		x.s.onlyMessages(t.Context(), o, x.store.connections[0])
		now = now.Add(time.Hour)
	}
	if got := x.statuses(); !strings.Contains(got, "b done") {
		t.Error("the run 32 was never asked:", got, x.gitlab.Asked("/pipelines/32"))
	}
}
