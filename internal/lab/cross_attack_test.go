//go:build unix

package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/connector/gitlabtest"
)

// hasGrant asks the server as the gateway does, for a while, and says whether the release got a grant.
func (s *crossing) hasGrant(t *testing.T, id string, polls int) bool {
	t.Helper()
	for range polls {
		if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
			t.Fatal(err)
		}
		r, err := s.Stores["lab-org"].Release(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if r.Grant != nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func (s *crossing) logged(t *testing.T, text string) {
	t.Helper()
	for range 500 {
		if strings.Contains(s.text.String(), text) {
			time.Sleep(100 * time.Millisecond) // the answer is saved just after
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("not in the log:", text)
}

// A run that is being cancelled (GitLab: "canceling", while after_script runs) is cancelled.
// A run without a known state is no complete answer.
func TestAttackRunStateAtRecheck(t *testing.T) {
	for name, status := range map[string]any{"canceling": "canceling", "no state": nil, "an unknown word": "CANCELED"} {
		t.Run(name, func(t *testing.T) {
			s := newCrossing(t, typed).connect(t)
			id := s.approved(t)
			s.change(gitlabtest.Object{"status": status})
			if s.hasGrant(t, id, 40) {
				t.Errorf("a grant although GitLab says status %v", status)
			}
		})
	}
}

// The answer "cancelled" was received. A retry in GitLab, after the gateway was away for a minute, must not undo that.
func TestAttackCancelledIsForgotten(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	id := s.approved(t)
	s.change(gitlabtest.Object{"status": "canceled"})
	s.works(t, 0) // starts the question
	s.logged(t, "did not confirm a release again")
	s.ahead.Add(int64(time.Minute))
	s.change(gitlabtest.Object{"status": "running"})
	if s.hasGrant(t, id, 40) {
		t.Error("a grant after the answer \"cancelled\" was known")
	}
}

// An answer that took long must not remove the newer answers of other releases (the memory is one for all organisations).
func TestAttackSlowAnswerRemovesOthers(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	s.approved(t)
	var first atomic.Bool
	arrived, open := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(open) })
	defer free()
	s.before(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/v4/projects/1/pipelines/1001" || !first.CompareAndSwap(false, true) {
			return false
		}
		close(arrived)
		<-open
		w.Header().Set("Retry-After", "3600")
		http.Error(w, "busy", 429)
		return true
	})
	s.works(t, 0) // the question about the first release hangs
	arrives(t, arrived)
	id := s.approved(t)
	n := s.gitlab.Asked("/protected_branches")
	s.works(t, 0) // the question about the second one is answered at once
	for range 300 {
		if s.gitlab.Asked("/protected_branches") > n {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	free() // now the old question ends
	s.logged(t, "did not confirm a release again")
	asked := s.gitlab.Asked("/pipelines/1001")
	// The gateway has the real clock and does not deploy a grant from the future, so look at the record.
	if !s.hasGrant(t, id, 1) {
		time.Sleep(200 * time.Millisecond)
		t.Error("the fresh answer was removed; no grant, and UCG asks again:", s.gitlab.Asked("/pipelines/1001")-asked)
	}
}

// No L3 with an answer that is broken, has other types, is too big, never ends, or is somewhere else.
func TestAttackHostileRunAnswers(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	good := `{"id":1001,"project_id":1,"tag":false,"ref":"main","sha":"` + crossCommit + `","status":"running"}`
	with := func(old, new string) string { return strings.Replace(good, old, new, 1) }
	send := func(code int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { w.WriteHeader(code); _, _ = io.WriteString(w, body) }
	}
	for name, answer := range map[string]func(http.ResponseWriter){
		"id as text":            send(200, with(`"id":1001`, `"id":"1001"`)),
		"huge id":               send(200, with(`"id":1001`, `"id":99999999999999999999999`)),
		"id as float":           send(200, with(`"id":1001`, `"id":1001.0`)),
		"tag as text":           send(200, with(`false`, `"false"`)),
		"null":                  send(200, "null"),
		"a list":                send(200, "["+good+"]"),
		"two answers":           send(200, good+good),
		"cut off":               send(200, good[:len(good)-1]),
		"tag, then null":        send(200, with(`"tag":false`, `"tag":true,"tag":null`)),
		"false, then other TAG": send(200, with(`"tag":false`, `"tag":false,"TAG":true`)),
		"201":                   send(201, good),
		"too big":               send(200, with(`{`, `{"x":"`+strings.Repeat("a", 9<<20)+`",`)),
		"has the token":         send(200, with(`{`, `{"x":"`+readToken+`",`)),
		"redirect": func(w http.ResponseWriter) {
			w.Header().Set("Location", "/api/v4/projects/1/pipelines/1001?again")
			w.WriteHeader(302)
		},
		"endless": func(w http.ResponseWriter) {
			for b := bytes.Repeat([]byte(" "), 1<<16); ; {
				if _, err := w.Write(b); err != nil {
					return
				}
			}
		},
	} {
		s.before(func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v4/projects/1/pipelines/1001" || r.URL.RawQuery == "again" {
				return false
			}
			answer(w)
			return true
		})
		r, code := s.asks(t, "production")
		if r.Level == 3 || r.CrossCheck != nil && r.CrossCheck.Confirmed || code == 201 && r.Status != "denied" {
			t.Error(name, code, r.Level, r.Status, r.CrossCheck)
		}
	}
	if text := s.text.String(); strings.Contains(text, readToken) || len(text) > 1<<20 {
		t.Error("the log has the token, or is very big:", len(text))
	}
}

// Numbers of runs that are not exactly a number never reach a path, and never give L3.
func TestAttackOddRunNumbers(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	for _, run := range []string{"01001", "1001/../1001", "1001/jobs", "1001#", "+1001", "1001.0"} {
		c := s.i.Claims(labAudience, s.Now())
		c["iss"], c["project_id"], c["config"], c["sha"], c["pipeline_id"] = s.gitlab.URL, "1", "x", crossCommit, run
		q := request("production", s.art)
		q.Commit, q.RunID = "", ""
		if r, code := s.Lab.post(t, s.i.Token(c), q); r.Level == 3 || code == 201 && r.Status != "denied" {
			t.Error(run, code, r.Level, r.Status, r.CrossCheck)
		}
	}
}

// Observe mode lets much pass, but not a contradiction, before the request or before the grant.
func TestAttackObserveMode(t *testing.T) {
	s := newCrossing(t, typed)
	s.stop()
	s.Policies["lab-org"] = strings.ReplaceAll(s.Policies["lab-org"], `"enforce"`, `"observe"`)
	s.restart(t)
	s.start()
	s.connect(t)
	for _, ref := range []string{"main ", "Main", "refs/heads/main", "ma\u200bin"} {
		s.change(gitlabtest.Object{"ref": ref})
		if r, code := s.asks(t, "production"); code != 403 || r.Error.Code != "CI_SYSTEM_DISAGREES" || r.ID != "" {
			t.Errorf("%q: %d %+v", ref, code, r)
		}
	}
	s.change(gitlabtest.Object{"ref": "main"})
	r, _ := s.asks(t, "production")
	if r.Level != 3 || r.Status != "pending" {
		t.Fatal(r, r.CrossCheck)
	}
	s.ahead.Add(int64(time.Minute))
	s.change(gitlabtest.Object{"tag": true})
	if got := s.becomes(t, r.ID, "expired"); got.Grant != nil {
		t.Error("a grant")
	}
	s.works(t, 0)
}

// The same request many times at once is one release. The gateway asking many times at once gets one grant.
func TestAttackManyAtOnce(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	q := request("trial", s.art)
	q.Commit, q.RunID = "", ""
	body, _ := json.Marshal(q)
	token := s.token()
	var mu sync.Mutex
	var wg sync.WaitGroup
	ids, created := map[string]bool{}, 0
	for range 20 {
		wg.Go(func() {
			r, _ := http.NewRequest("POST", s.Web.URL+"/api/v1/release-requests", bytes.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Idempotency-Key", "once")
			res, err := s.Web.Client().Do(r)
			if err != nil {
				t.Error(err)
				return
			}
			defer res.Body.Close()
			var a answered
			_ = json.NewDecoder(res.Body).Decode(&a)
			mu.Lock()
			defer mu.Unlock()
			if res.StatusCode == 201 {
				created++
			}
			ids[a.ID] = true
		})
	}
	wg.Wait()
	if len(ids) != 1 || created != 1 {
		t.Fatal(created, ids)
	}
	var id string
	for id = range ids {
	}
	s.ahead.Add(int64(10 * time.Minute))
	if code, text := s.who["boss"].send("POST", api+"/"+id+"/approvals", `{"decision":"approve"}`); code != 200 {
		t.Fatal(code, text)
	}
	asked := s.gitlab.Asked("/pipelines/1001")
	arrived, release := s.waiting("/pipelines/1001")
	defer release()
	grants := map[string]bool{}
	poll := func() {
		for range 20 {
			wg.Go(func() {
				list, _, err := s.Client.Grants(context.Background(), s.Gateway.Ledger())
				mu.Lock()
				defer mu.Unlock()
				for _, e := range list {
					grants[string(e.Payload)] = true
				}
				if err != nil {
					t.Log(err)
				}
			})
		}
		wg.Wait()
	}
	poll()
	arrives(t, arrived)
	if len(grants) != 0 || s.gitlab.Asked("/pipelines/1001") != asked+1 {
		t.Fatal(len(grants), "grants before the answer, questions:", s.gitlab.Asked("/pipelines/1001")-asked)
	}
	release()
	time.Sleep(300 * time.Millisecond)
	poll()
	poll()
	if len(grants) != 1 {
		t.Error("grants:", len(grants))
	}
}

// The server forgets its answers at a restart, and asks again: an old "confirmed" does not survive.
func TestAttackRestartBeforeGrant(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	r, _ := s.asks(t, "production") // confirmed a moment ago
	if r.Level != 3 {
		t.Fatal(r, r.CrossCheck)
	}
	s.stop()
	s.restart(t)
	s.start()
	s.change(gitlabtest.Object{"status": "canceled"})
	if got := s.becomes(t, r.ID, "expired"); got.Grant != nil {
		t.Error("a grant")
	}
	s.works(t, 0)
}
