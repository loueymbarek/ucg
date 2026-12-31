//go:build unix

package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/connector/gitlabtest"
	"guardian/internal/server"
	"guardian/internal/store/storetest"
)

// copying is a lab whose server copies from the first GitLab. Its clock can go forward.
type copying struct {
	*gitlabs
	owner *browser
	ahead atomic.Int64
	stop  func()
}

func newCopying(t *testing.T) *copying {
	t.Helper()
	s := &copying{gitlabs: connected(t)}
	s.Now = func() time.Time { return time.Now().Add(time.Duration(s.ahead.Load())) }
	s.gitlab.Project(1, "group/pay")
	s.gitlab.Project(2, "group/shop")
	s.gitlab.Project(3, "group/secret")
	s.gitlab.Branches["release"] = false
	s.gitlab.Rules = []gitlabtest.Object{{"name": "main", "allow_force_push": false, "push_access_levels": []gitlabtest.Object{{"access_level": 0}}}}
	s.gitlab.Runners = []gitlabtest.Object{{"id": 7, "description": "r7", "runner_type": "project_type", "status": "online"}}
	s.restart(t)
	s.owner = s.who["all tenant-owner"]
	s.owner.t = t
	s.start()
	t.Cleanup(func() {
		s.stop()
		if t.Failed() {
			t.Log(s.log)
		}
	})
	return s
}

func (s *copying) start() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Server.Sync(ctx); close(done) }()
	s.stop = sync.OnceFunc(func() { cancel(); <-done })
}

// until waits for a connection to be as a test wants it.
func (s *copying) until(t *testing.T, id, what string, ok func(server.Integration) bool) (v server.Integration) {
	t.Helper()
	for range 500 {
		for _, v = range s.owner.integrations() {
			if v.ID == id && ok(v) {
				return v
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not %s: %+v", what, v)
	return v
}

// again copies once more, and waits for the end.
func (s *copying) again(t *testing.T, id string) server.Integration {
	t.Helper()
	s.ahead.Add(int64(2 * time.Minute))
	began := s.Now().Truncate(time.Microsecond)
	s.owner.integration("POST", connectionsAPI+"/"+id+"/sync", "", 202)
	return s.until(t, id, "checked again", func(v server.Integration) bool { return !v.Checked.Before(began) })
}

func (s *copying) read(t *testing.T, path string, into any) {
	t.Helper()
	code, text := s.owner.get(connectionsAPI + "/" + path)
	if code != 200 || json.Unmarshal([]byte(text), into) != nil {
		t.Fatal(path, code, text)
	}
}

type runsAnswer struct {
	Runs []struct {
		Run  connector.Run
		Jobs []connector.Job
	}
}

func (s *copying) runs(t *testing.T, id, project string) (list []string) {
	t.Helper()
	for before := ""; ; {
		var v runsAnswer
		s.read(t, id+"/repositories/"+project+"/runs?limit=2&before="+before, &v)
		for _, r := range v.Runs {
			if len(r.Jobs) != 1 || r.Jobs[0].Run != r.Run.ID || r.Jobs[0].State != r.Run.State {
				t.Errorf("run %+v with jobs %+v", r.Run, r.Jobs)
			}
			list = append(list, r.Run.ID+" "+string(r.Run.State))
			before = r.Run.ID
		}
		if len(v.Runs) < 2 {
			return list
		}
	}
}

func copied(v server.Integration) bool { return !v.Copied.IsZero() }

// AT-029: pages, changes and doubles. AT-003: the common words.
func TestCopyFromGitLab(t *testing.T) {
	s := newCopying(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for n := range 205 {
		s.gitlab.Project(n+4, fmt.Sprint("group/p", n+4))
	}
	for n, state := range []string{"success", "failed", "canceled", "skipped", "strange"} {
		s.gitlab.Run("1", n+9, state, now.Add(-48*time.Hour))
	}
	s.gitlab.Run("1", 5, "success", now.Add(-31*24*time.Hour)) // too old
	s.gitlab.Run("3", 80, "success", now)                      // the policy does not name this project
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	v := s.until(t, c.ID, "copied", copied)
	if v.Status != "working" || v.Detail != "" {
		t.Error(v)
	}
	seen := map[string]bool{}
	for before := ""; ; {
		var list struct{ Repositories []connector.Repository }
		s.read(t, c.ID+"/repositories?limit=100&before="+before, &list)
		for _, r := range list.Repositories {
			if seen[r.ID] || !strings.HasPrefix(r.Name, "group/") {
				t.Error("twice or wrong:", r)
			}
			seen[r.ID], before = true, r.ID
		}
		if len(list.Repositories) < 100 {
			break
		}
	}
	if len(seen) != 208 {
		t.Error(len(seen), "repositories")
	}
	want := []string{"13 unknown", "12 skipped", "11 cancelled", "10 failed", "9 succeeded"}
	if got := s.runs(t, c.ID, "1"); !slices.Equal(got, want) {
		t.Error(got)
	}
	var one struct {
		Workflows []connector.Workflow
		Branches  []connector.Protection
		Runners   []connector.Runner
	}
	s.read(t, c.ID+"/repositories/1", &one)
	if len(one.Workflows) != 1 || one.Workflows[0].Path != ".gitlab-ci.yml" || len(one.Runners) != 1 || len(one.Branches) != 2 {
		t.Errorf("%+v", one)
	}
	for _, b := range one.Branches {
		if b.Protected != (b.Branch == "main") || b.DirectPushers != (b.Branch == "release") || b.Branch != "main" && b.Branch != "release" {
			t.Errorf("%+v", b)
		}
	}
	// Of a project that the policy does not name, UCG has only the name.
	if n := s.gitlab.Asked("/projects/3/"); n != 0 || len(s.runs(t, c.ID, "3")) != 0 {
		t.Error("asked about another project", n)
	}
	// Again: no doubles, and jobs only of what changed.
	jobs := s.gitlab.Asked("/jobs")
	s.again(t, c.ID)
	if n := s.gitlab.Asked("/jobs"); n != jobs || !slices.Equal(s.runs(t, c.ID, "1"), want) {
		t.Error("asked for jobs again:", n-jobs, s.runs(t, c.ID, "1"))
	}
	s.gitlab.Lock()
	s.gitlab.Run("1", 12, "success", now)
	s.gitlab.Run("1", 14, "running", now)
	s.gitlab.Runs["1"] = slices.DeleteFunc(s.gitlab.Runs["1"], func(o gitlabtest.Object) bool { return o["id"] == 10 })
	s.gitlab.Unlock()
	s.again(t, c.ID)
	want = []string{"14 running", "13 unknown", "12 succeeded", "11 cancelled", "9 succeeded"}
	if n := s.gitlab.Asked("/jobs"); n != jobs+2 || !slices.Equal(s.runs(t, c.ID, "1"), want) {
		t.Error("after changes:", n-jobs, s.runs(t, c.ID, "1"))
	}
	s.gitlab.Lock()
	s.gitlab.Jobs["14"][0]["name"] = "changed while it runs"
	s.gitlab.Unlock()
	s.again(t, c.ID)
	var v14 runsAnswer
	if s.read(t, c.ID+"/repositories/1/runs?limit=1", &v14); v14.Runs[0].Jobs[0].Name != "changed while it runs" {
		t.Error(v14)
	}
	// The token does not see a project any more.
	s.gitlab.Lock()
	s.gitlab.Projects = s.gitlab.Projects[1:]
	s.gitlab.Unlock()
	if v := s.again(t, c.ID); v.Status != "working" || !strings.Contains(v.Detail, "project 1 of the policy") || len(s.runs(t, c.ID, "1")) != 0 {
		t.Error(v, s.runs(t, c.ID, "1"))
	}
	if strings.Contains(dump(t, s.Lab)+s.log.String(), "CANARY") {
		t.Error("a token is in the log or the database")
	}
}

func answer(part string, code int) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, part) {
			w.Header().Set("Retry-After", "3600")
			http.Error(w, "EVIL", code)
			return true
		}
		return false
	}
}

func (s *copying) before(f func(http.ResponseWriter, *http.Request) bool) {
	s.gitlab.Lock()
	s.gitlab.Before = f
	s.gitlab.Unlock()
}

// A copy that stops in the middle leaves the old one, and says so.
func TestStoppedCopy(t *testing.T) {
	s := newCopying(t)
	now := time.Now()
	s.gitlab.Run("1", 1, "success", now)
	s.gitlab.Run("1", 2, "success", now)
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	first := s.until(t, c.ID, "copied", copied)
	s.gitlab.Lock()
	s.gitlab.Run("1", 1, "failed", now.Add(time.Second))
	s.gitlab.Run("1", 2, "failed", now.Add(time.Second))
	s.gitlab.Unlock()
	old := []string{"2 succeeded", "1 succeeded"}
	for _, x := range []struct {
		part, status string
		code         int
	}{{"/pipelines/1/jobs", "not_reachable", 429}, {"/pipelines/1/jobs", "token_refused", 401}, {"/repository/branches/main", "not_reachable", 429}, {"/api/v4/projects", "not_reachable", 302}, {"/self", "token_refused", 401}, {"/self", "not_reachable", 429}} {
		s.before(answer(x.part, x.code))
		v := s.again(t, c.ID)
		if v.Status != x.status || v.Detail == "" || strings.Contains(v.Detail, "EVIL") || !v.Copied.Equal(first.Copied) || !slices.Equal(s.runs(t, c.ID, "1"), old) {
			t.Error(x, v, s.runs(t, c.ID, "1"))
		}
	}
	// What the token may not read is a gap, not an error.
	s.before(answer("/runners", 403))
	if v := s.again(t, c.ID); v.Status != "working" || !strings.Contains(v.Detail, "may not read the runners") || v.Copied.Equal(first.Copied) || !slices.Equal(s.runs(t, c.ID, "1"), []string{"2 failed", "1 failed"}) {
		t.Error(v, s.runs(t, c.ID, "1"))
	}
	s.before(answer("/jobs", 404)) // a run was deleted meanwhile
	s.gitlab.Lock()
	s.gitlab.Run("1", 3, "failed", now)
	s.gitlab.Unlock()
	if v := s.again(t, c.ID); v.Status != "working" || !slices.Equal(s.runs(t, c.ID, "1"), []string{"2 failed", "1 failed"}) {
		t.Error(v, s.runs(t, c.ID, "1"))
	}
}

// A new token is tried before it is saved.
func TestTokenThatCanWrite(t *testing.T) {
	s := newCopying(t)
	try := func(method, path, body, why string) {
		t.Helper()
		if code, text := s.owner.send(method, path, body); code != 400 || !strings.Contains(text, "TOKEN_REFUSED") || !strings.Contains(text, why) || strings.Contains(text, "CANARY") {
			t.Error(code, text)
		}
	}
	scopes := func(list ...string) { s.gitlab.Lock(); s.gitlab.Scopes = list; s.gitlab.Unlock() }
	scopes("api")
	try("POST", connectionsAPI, addGitLab, "only read")
	if list := s.owner.integrations(); len(list) != 0 {
		t.Error("saved:", list)
	}
	scopes("read_api")
	try("POST", connectionsAPI, strings.Replace(addGitLab, "aaaa-CANARY", "cccc-CANARY", 1), "refuses the token")
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	s.until(t, c.ID, "copied", copied)
	scopes("read_api", "write_repository")
	try("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, "only read")
	// GitLab does not answer: the token is saved, and tried again.
	scopes("read_api")
	s.before(answer("/", 429))
	if v := s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 200); v.Status != "not_reachable" || copied(v) {
		t.Error(v)
	}
	s.before(nil)
	if v := s.again(t, c.ID); v.Status != "working" {
		t.Error(v)
	}
	// Later, somebody gives the token more rights. No copy that began before runs any more.
	s.stop()
	scopes("api")
	n := s.gitlab.Asked("membership")
	s.start()
	if v := s.again(t, c.ID); v.Status != "token_refused" || !strings.Contains(v.Detail, "only read") || s.gitlab.Asked("membership") != n {
		t.Error(v)
	}
}

// waiting answers nothing until release is called, and says when somebody waits.
func (s *copying) waiting(part string) (arrived chan struct{}, release func()) {
	arrived, open := make(chan struct{}, 100), make(chan struct{})
	s.before(func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, part) {
			arrived <- struct{}{}
			select {
			case <-open:
			case <-r.Context().Done():
				return true
			}
		}
		return false
	})
	return arrived, sync.OnceFunc(func() { close(open) })
}

func arrives(t *testing.T, c chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(10 * time.Second):
		t.Fatal("nobody asked")
	}
}

// Disconnecting stops the requests at once, and nothing late is saved.
func TestDisconnectStopsRequests(t *testing.T) {
	s := newCopying(t)
	arrived, release := s.waiting("/api/v4/projects")
	defer release()
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	arrives(t, arrived)
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	s.stop() // would wait for a copy that goes on
	n := s.gitlab.Asked("")
	s.start()
	release()
	time.Sleep(200 * time.Millisecond)
	if got := s.gitlab.Asked(""); got != n {
		t.Error("asked after the end:", s.gitlab.Requests[n:])
	}
	v := s.owner.integrations()[0]
	var list struct{ Repositories []connector.Repository }
	if s.read(t, c.ID+"/repositories", &list); v.Status != "removed" || copied(v) || len(list.Repositories) != 0 {
		t.Error(v, list)
	}
	s.owner.integration("POST", connectionsAPI+"/"+c.ID+"/sync", "", 404)
}

// Releases never wait for GitLab.
func TestReleaseWhileGitLabHangs(t *testing.T) {
	s := newCopying(t)
	arrived, release := s.waiting("/api/v4/projects")
	defer release()
	s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	arrives(t, arrived)
	art, err := s.Build("while it hangs")
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	r, err := s.Release("production", art)
	if err != nil || r.Status != "succeeded" || time.Since(began) > 5*time.Second {
		t.Error(r.Status, err, time.Since(began))
	}
}

// Nothing is asked when the policy, the key or the token is not good any more.
func TestNoRequestsWithoutAValidPolicy(t *testing.T) {
	s := newCopying(t)
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	s.until(t, c.ID, "copied", copied)
	s.stop()
	n := s.gitlab.Asked("")
	quiet := func(why string) {
		t.Helper()
		s.start()
		time.Sleep(200 * time.Millisecond)
		s.stop()
		if got := s.gitlab.Asked("") + s.other.Asked(""); got != n {
			t.Error(why, "asked", got-n)
		}
	}
	s.ahead.Store(int64(25 * time.Hour)) // the policy of the lab is valid for one day
	quiet("expired policy:")
	s.ahead.Store(0)
	key := s.TokenKeys["lab-org"]
	s.TokenKeys["lab-org"] = s.TokenKeys["client-b"]
	s.restart(t)
	quiet("another key:")
	s.TokenKeys["lab-org"] = key
	for org, doc := range s.Policies {
		s.Policies[org] = strings.ReplaceAll(doc, s.gitlab.URL, s.other.URL)
	}
	s.restart(t)
	quiet("another address:")
}

// Who may read copies and ask for them, and which questions are understood.
func TestReadingCopies(t *testing.T) {
	s := newCopying(t)
	s.gitlab.Run("1", 1, "success", time.Now())
	c := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	s.until(t, c.ID, "copied", copied)
	base := connectionsAPI + "/" + c.ID
	for name, b := range s.who {
		b.t = t
		for _, path := range []string{"/repositories", "/repositories/1", "/repositories/1/runs"} {
			want := 403
			switch name {
			case "all tenant-owner", "all security-admin":
				want = 200
			case "client-b":
				want = 404
			}
			if code, text := b.get(base + path); code != want {
				t.Error(name, path, code, text)
			}
		}
		if name != "all tenant-owner" {
			want := 403
			if name == "client-b" {
				want = 404
			}
			if code, _ := b.send("POST", base+"/sync", ""); code != want {
				t.Error(name, "sync", code)
			}
		}
	}
	for _, path := range []string{"/repositories?limit=0", "/repositories?limit=101", "/repositories?before=x", "/repositories?before=1&before=2", "/repositories/x", "/repositories/0", "/repositories/1%27/runs", "/repositories/1/runs?before=-1", "/repositories/1/runs?limit=x"} {
		if code, _ := s.owner.get(base + path); code != 400 {
			t.Error(path, code)
		}
	}
	nobody := newBrowser(t, s.Lab)
	for _, r := range [][2]string{{"POST", "/sync"}, {"GET", "/repositories"}, {"GET", "/repositories/1"}, {"GET", "/repositories/1/runs"}} {
		if code, _ := nobody.send(r[0], base+r[1], ""); code != 401 {
			t.Error(r, code)
		}
	}
	// A changed row about the connection stops reading, too.
	s.stop()
	if err := damage(s); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{{"POST", "/sync"}, {"GET", "/repositories"}, {"GET", "/repositories/1"}, {"GET", "/repositories/1/runs"}} {
		if code, _ := s.owner.send(r[0], base+r[1], ""); code != 503 {
			t.Error(r, code)
		}
	}
}

func damage(s *copying) error {
	return storetest.Exec(s.Database.Admin, "update ucg.connections set name = 'x'")
}
