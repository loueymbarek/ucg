//go:build unix

package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A GitLab that says "there is a next page" forever must not be asked forever.
func TestAttackEndlessPages(t *testing.T) {
	x, o, _, _ := syncRig(t)
	var asked atomic.Int64
	x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/runners") {
			return false
		}
		asked.Add(1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
		_, _ = w.Write([]byte("[]"))
		return true
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	x.s.syncOne(ctx, o, x.store.connections[0])
	if n := asked.Load(); n > 1000 {
		t.Errorf("%d requests for one list of at most %d runners in 2 seconds, only the time limit stops it", n, maxRunners)
	}
}

// "An expired policy: no request at all", also when it expires while a copy runs.
func TestAttackPolicyExpiresDuringACopy(t *testing.T) {
	x, o, run, _ := syncRig(t)
	var after atomic.Int64
	var now atomic.Int64
	x.s.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(now.Load())) }
	o.Rules.Expires = time.Now().Add(time.Hour)
	x.gitlab.Before = func(_ http.ResponseWriter, r *http.Request) bool {
		if now.Load() != 0 {
			after.Add(1)
		}
		if strings.HasSuffix(r.URL.Path, "/self") {
			now.Store(int64(2 * time.Hour))
		}
		return false
	}
	run()
	if n := after.Load(); n != 0 {
		t.Errorf("%d requests with the token after the policy expired", n)
	}
}

// The jobs of one new run are refused: the old runs of the project must not be lost.
func TestAttackForbiddenJobsOfOneRun(t *testing.T) {
	x, _, run, _ := syncRig(t)
	old := time.Now().Add(-48 * time.Hour)
	x.gitlab.Run("1", 1, "success", old)
	x.gitlab.Run("1", 2, "success", old)
	count := func() (n int) {
		for _, c := range x.store.copies["1"] {
			if c.Kind == copyRun {
				n++
			}
		}
		return n
	}
	if run(); count() != 2 {
		t.Fatal("first copy", count())
	}
	x.gitlab.Run("1", 3, "success", old)
	x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/pipelines/3/jobs") {
			w.WriteHeader(403)
			return true
		}
		return false
	}
	if c := run(); count() < 2 {
		t.Errorf("one refused list of jobs deleted all %d copied runs; status %q, detail %q", 2, c.Status, c.Detail)
	}
}

// The status must not stay "working" when the last try stopped by a mistake.
func TestAttackStatusAfterAMistake(t *testing.T) {
	x, o, run, _ := syncRig(t)
	if c := run(); c.Status != working {
		t.Fatal(c)
	}
	before := x.store.check
	o.Store = panicStore{x.store} // Checks panics
	x.s.syncOne(t.Context(), o, x.store.connections[0])
	if x.store.check.Status == working && x.store.check.Checked.Equal(before.Checked) {
		t.Error("the copy stopped with a panic, and the saved status is still working from the try before")
	}
}

// Another website cannot trigger a copy, change or remove a connection.
func TestAttackSyncFromAnotherSite(t *testing.T) {
	x, _, _, _ := syncRig(t)
	for _, head := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "https://evil.example"}} {
		x.s.syncs.jobs["c1"] = &job{began: time.Now(), due: time.Now().Add(time.Hour)}
		code, out := x.do(asPerson, "POST", "/api/v1/integrations/c1/sync", "", head...)
		if code < 400 || time.Until(x.s.syncs.jobs["c1"].due) < 30*time.Minute {
			t.Error(head, code, out)
		}
	}
}
