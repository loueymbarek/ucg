//go:build unix

package lab

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/server"
)

// One run with a strange date must not stop the copies of its project and of those after it.
func TestAttackStrangeDate(t *testing.T) {
	s := newCopying(t)
	s.gitlab.Run("1", 1, "failed", time.Now())
	s.gitlab.Run("2", 2, "failed", time.Now())
	s.gitlab.Runs["1"][0]["created_at"] = "9999-12-31T23:00:00-05:00"
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	s.until(t, c.ID, "checked", func(v server.Integration) bool { return !v.Checked.IsZero() })
	s.again(t, c.ID)
	v := s.owner.integrations()[0]
	var two runsAnswer
	s.read(t, c.ID+"/repositories/2/runs", &two)
	if v.Status != "working" || len(two.Runs) != 1 {
		t.Errorf("status %q, detail %q, runs of the other project: %d", v.Status, v.Detail, len(two.Runs))
	}
}

// After the answer to "replace the token" or "disconnect", the old token is never sent again, and late answers are not saved.
func TestAttackReplaceAndDisconnectRaces(t *testing.T) {
	s := newCopying(t)
	for n := range 30 {
		s.gitlab.Run("1", n+1, "failed", time.Now())
	}
	var replaced atomic.Bool
	var old atomic.Int64
	s.before(func(_ http.ResponseWriter, r *http.Request) bool {
		if replaced.Load() && r.Header.Get("PRIVATE-TOKEN") == readToken {
			old.Add(1)
		}
		time.Sleep(3 * time.Millisecond)
		return false
	})
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	time.Sleep(40 * time.Millisecond) // in the middle of the copy
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 20 {
			s.Server.DeleteOldConnections(t.Context())
		}
	})
	s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 200)
	time.Sleep(5 * time.Millisecond)
	replaced.Store(true)
	wg.Wait()
	s.until(t, c.ID, "copied with the new token", copied)
	if old.Load() != 0 {
		t.Error("requests with the old token:", old.Load())
	}
	s.gitlab.Lock()
	s.gitlab.Run("1", 99, "failed", time.Now())
	s.gitlab.Unlock()
	s.ahead.Add(int64(20 * time.Minute))
	s.owner.integration("POST", connectionsAPI+"/"+c.ID+"/sync", "", 202)
	time.Sleep(30 * time.Millisecond)
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	n := s.gitlab.Asked("")
	var at runsAnswer
	s.read(t, c.ID+"/repositories/1/runs?limit=100", &at)
	time.Sleep(300 * time.Millisecond)
	var later runsAnswer
	s.read(t, c.ID+"/repositories/1/runs?limit=100", &later)
	if got := s.gitlab.Asked(""); got > n+1 || !slices.EqualFunc(at.Runs, later.Runs, func(a, b struct {
		Run  connector.Run
		Jobs []connector.Job
	}) bool {
		return a.Run == b.Run
	}) {
		t.Error("after disconnect: requests", got-n, "runs", len(at.Runs), len(later.Runs))
	}
	if strings.Contains(s.log.String()+dump(t, s.Lab), "CANARY") {
		t.Error("a token is in the log or the database")
	}
}
