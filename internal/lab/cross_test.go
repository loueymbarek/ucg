//go:build unix

package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/citoken/citokentest"
	"guardian/internal/connector/gitlabtest"
	"guardian/internal/roles"
	"guardian/internal/server"
)

const crossCommit = "4f2a9c14f2a9c14f2a9c14f2a9c14f2a9c14f2a9"

// crossing is a lab where one GitLab gives the tokens and answers the questions. "production" needs L3,
// "trial" L3 and one person, and "sensitive" L2.
type crossing struct {
	*copying
	i    *citokentest.Issuer
	id   string // of the connection
	art  string
	text lockedBuffer // the log, for reading while the server writes
}

func newCrossing(t *testing.T, kind string) *crossing {
	t.Helper()
	s := &crossing{copying: newCopying(t), i: citokentest.New()}
	t.Cleanup(s.i.Web.Close)
	ca, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.CA.Cert.Raw})))
	env := func(level, approvals int) string {
		return fmt.Sprintf(`{"gateway":"gw-a","projects":["payments"],"min_level":%d,"approvals":%d,"mode":"enforce"}`, level, approvals)
	}
	s.stop()
	s.Log = slog.New(slog.NewTextHandler(io.MultiWriter(&lockedWriter{w: s.log}, &s.text), nil))
	s.Policies["lab-org"] = fmt.Sprintf(`{"environments":{"production":%s,"trial":%s,"sensitive":%s},
 "ci_systems":{"gitlab":{%s"issuer":%q,"audience":%q,"ca":%s,"keys":%s,"claims":{"project":"project_id","branch":"ref_path","pipeline_file":"config","run":"pipeline_id","commit":"sha","starter":"user_id"}}},
 "pipelines":{"main":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"1","branch":"refs/heads/main","pipeline_file":"x"}}}}`,
		env(3, 0), env(3, 1), env(2, 0), kind, s.gitlab.URL, labAudience, ca, s.i.Keys())
	s.restart(t)
	s.start()
	s.give(t, "lab-org", s.a, "boss", roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"trial"}, Accounts: map[string]string{s.gitlab.URL: "user_id:9"}})
	s.who["boss"] = s.enter(t, "lab-org", "boss")
	s.gitlab.Lock()
	s.gitlab.Run("1", 1001, "running", time.Now())
	s.gitlab.Unlock()
	s.change(gitlabtest.Object{"sha": crossCommit})
	var err error
	if s.art, err = s.Build("version 1"); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *crossing) connect(t *testing.T) *crossing {
	t.Helper()
	s.id = s.owner.integration("POST", connectionsAPI, addGitLab, 201).ID
	s.until(t, s.id, "copied", copied)
	return s
}

// change changes what GitLab says about the run.
func (s *crossing) change(o gitlabtest.Object) {
	s.gitlab.Lock()
	defer s.gitlab.Unlock()
	for k, v := range o {
		s.gitlab.Runs["1"][0][k] = v
	}
}

func (s *crossing) token() string {
	c := s.i.Claims(labAudience, s.Now())
	c["iss"], c["project_id"], c["config"], c["sha"] = s.gitlab.URL, "1", "x", crossCommit
	return s.i.Token(c)
}

// asks is like post, but waits longer than UCG waits for GitLab.
func (s *crossing) asks(t *testing.T, env string) (a answered, code int) {
	t.Helper()
	q := request(env, s.art)
	q.Commit, q.RunID = "", ""
	b, _ := json.Marshal(q)
	r, _ := http.NewRequest("POST", s.Web.URL+"/api/v1/release-requests", bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+s.token())
	c := s.Web.Client()
	c.Timeout = 25 * time.Second
	res, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	text, _ := io.ReadAll(res.Body)
	if err := json.Unmarshal(text, &a); err != nil {
		t.Fatal(err, string(text))
	}
	return a, res.StatusCode
}

func (s *crossing) works(t *testing.T, want int) {
	t.Helper()
	if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
		t.Fatal(err)
	}
	if _, n := s.Deployed(); n != want {
		t.Fatalf("%d deployments, want %d\n%s", n, want, s.text.String())
	}
}

func (s *crossing) becomes(t *testing.T, id, status string) server.Release {
	t.Helper()
	for range 300 {
		if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
			t.Fatal(err)
		}
		if r, err := s.Stores["lab-org"].Release(context.Background(), id); err != nil {
			t.Fatal(err)
		} else if r.Status == status {
			return *r
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("release %s did not become %s\n%s", id, status, s.text.String())
	return server.Release{}
}

// getsGrant waits for the grant. The gateway has the real clock, so it does not use one from the future.
func (s *crossing) getsGrant(t *testing.T, id string) {
	t.Helper()
	for range 300 {
		if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
			t.Fatal(err)
		}
		if r, err := s.Stores["lab-org"].Release(context.Background(), id); err != nil {
			t.Fatal(err)
		} else if r.Grant != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no grant for %s\n%s", id, s.text.String())
}

const typed = `"type":"gitlab",`

// FR-137, level L3: UCG asks GitLab itself, and only then a release goes to production.
func TestCrossCheck(t *testing.T) {
	s := newCrossing(t, typed)
	r, code := s.asks(t, "production")
	if code != 201 || r.Status != "denied" || r.Level != 2 || r.CrossCheck == nil || r.CrossCheck.Confirmed || !strings.Contains(r.CrossCheck.Detail, "no connection") {
		t.Fatalf("without a connection: %d %+v %+v", code, r, r.CrossCheck)
	}
	s.connect(t)
	r, code = s.asks(t, "production")
	if code != 201 || r.Status != "pending" || r.Level != 3 || r.CrossCheck == nil || !r.CrossCheck.Confirmed || r.CrossCheck.Commit != crossCommit || r.CrossCheck.Connection != s.id {
		t.Fatalf("with one: %d %+v %+v", code, r, r.CrossCheck)
	}
	// GitLab CE does not say how many people review. The person who approves must see that.
	if !slices.ContainsFunc(r.CrossCheck.Warnings, func(w string) bool { return strings.Contains(w, "how many people") }) {
		t.Error(r.CrossCheck.Warnings)
	}
	s.works(t, 1)
	events, _, err := s.Stores["lab-org"].Events(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"assurance level L3", "the CI system confirmed the run", "not confirmed by the CI system: ", "confirmed last at"} {
		if !strings.Contains(fmt.Sprintf("%+v", events), want) {
			t.Error("the audit record does not have:", want)
		}
	}
	// The records still fit together after a restart.
	s.stop()
	s.restart(t)
	s.start()
	if s.Stores["lab-org"] == nil {
		t.Fatal("the records do not verify")
	}
	if got, err := s.Stores["lab-org"].Release(context.Background(), r.ID); err != nil || got.Level != 3 || got.CrossCheck == nil || !got.CrossCheck.Confirmed {
		t.Error(got, err)
	}
}

// What GitLab says differently is refused at every level, and is on record.
func TestGitLabDisagrees(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	for name, x := range map[string]gitlabtest.Object{
		"another commit":  {"sha": strings.Repeat("0", 40)},
		"no commit":       {"sha": ""},
		"another branch":  {"ref": "dev"},
		"a tag":           {"tag": true},
		"a merge request": {"ref": "refs/merge-requests/1/head", "source": "merge_request_event"},
	} {
		s.change(x)
		for _, env := range []string{"production", "sensitive"} {
			if r, code := s.asks(t, env); code != 403 || r.Error.Code != "CI_SYSTEM_DISAGREES" || r.ID != "" {
				t.Errorf("%s, %s: %d %+v", name, env, code, r)
			}
		}
		s.change(gitlabtest.Object{"sha": crossCommit, "ref": "main", "tag": false, "source": "push"})
	}
	events, _, _ := s.Stores["lab-org"].Events(context.Background(), 0, 100)
	if n := strings.Count(fmt.Sprintf("%+v", events), "CI_SYSTEM_DISAGREES"); n != 10 {
		t.Error("refusals in the audit record:", n)
	}
	s.works(t, 0)
}

// Without a complete answer there is no L3. What needs only L2 goes on.
func TestNoCompleteAnswer(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	good := func() {
		s.before(nil)
		s.change(gitlabtest.Object{"tag": false, "project_id": 1})
		s.gitlab.Lock()
		s.gitlab.Scopes, s.gitlab.Branches["main"], s.gitlab.Jobs["1001"][0]["status"] = []string{"read_api"}, true, "running"
		s.gitlab.Unlock()
	}
	locked := func(f func()) func() { return func() { s.gitlab.Lock(); defer s.gitlab.Unlock(); f() } }
	for name, x := range map[string]struct {
		break_ func()
		detail string
	}{
		"the token was revoked":  {func() { s.before(answer("/self", 401)) }, "refuses the token"},
		"the token can write":    {locked(func() { s.gitlab.Scopes = []string{"api"} }), "more than read"},
		"no such run":            {func() { s.before(answer("/pipelines/1001", 404)) }, "does not have this"},
		"too many requests":      {func() { s.before(answer("/pipelines/1001", 429)) }, "too many requests"},
		"no jobs":                {func() { s.before(answer("/jobs", 403)) }, "may not read"},
		"no branch":              {func() { s.before(answer("/repository/branches/main", 404)) }, "does not have this"},
		"branch not protected":   {locked(func() { s.gitlab.Branches["main"] = false }), "not protected"},
		"the job ended":          {locked(func() { s.gitlab.Jobs["1001"][0]["status"] = "success" }), "no job"},
		"a tag or not?":          {func() { s.change(gitlabtest.Object{"tag": nil}) }, "not understood"},
		"a run of another place": {func() { s.change(gitlabtest.Object{"project_id": 2}) }, "not understood"},
	} {
		x.break_()
		r, code := s.asks(t, "production")
		if code != 201 || r.Status != "denied" || r.Level != 2 || !slices.Equal(r.Decision.ReasonCodes, []string{"LEVEL_TOO_LOW"}) || r.CrossCheck == nil || r.CrossCheck.Confirmed || !strings.Contains(r.CrossCheck.Detail, x.detail) || strings.Contains(r.CrossCheck.Detail, "EVIL") {
			t.Errorf("%s: %d %+v %+v", name, code, r.Decision, r.CrossCheck)
		}
		if r, code := s.asks(t, "sensitive"); code != 201 || r.Status != "pending" || r.Level != 2 {
			t.Errorf("%s, L2: %d %+v", name, code, r)
		}
		good()
	}
	if r, _ := s.asks(t, "production"); r.Level != 3 {
		t.Error("good again:", r.Level, r.CrossCheck)
	}
	// A connection that was removed is not asked.
	s.owner.integration("DELETE", connectionsAPI+"/"+s.id, "", 200)
	n := s.gitlab.Asked("/pipelines/1001")
	if r, _ := s.asks(t, "production"); r.Level != 2 || s.gitlab.Asked("/pipelines/1001") != n {
		t.Error("removed:", r.Level)
	}
}

// Only a CI system whose type the signed policy says, and that was tested, can reach L3.
func TestOnlyTestedSystems(t *testing.T) {
	s := newCrossing(t, "")
	if r, code := s.asks(t, "production"); code != 201 || r.Level != 2 || r.Status != "denied" || r.CrossCheck == nil || r.CrossCheck.Confirmed {
		t.Error(code, r)
	}
}

// A GitLab that does not answer costs only its own request some seconds.
func TestSlowGitLab(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	arrived, release := s.waiting("/pipelines/1001")
	defer release()
	done := make(chan answered, 1)
	began := time.Now()
	go func() {
		r, _ := s.asks(t, "production")
		done <- r
	}()
	arrives(t, arrived)
	r, code := s.Lab.post(t, s.Key, request("sensitive", s.art))
	if took := time.Since(began); code != 201 || r.Status != "denied" || took > 5*time.Second {
		t.Error("another request:", code, r.Status, took)
	}
	if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
		t.Error(err)
	}
	if r := <-done; r.Level != 2 || r.Status != "denied" || !strings.Contains(r.CrossCheck.Detail, "too long") || time.Since(began) > 15*time.Second {
		t.Error(r.Level, r.Status, r.CrossCheck, time.Since(began))
	}
}

func (s *crossing) approved(t *testing.T) string {
	t.Helper()
	r, code := s.asks(t, "trial")
	if code != 201 || r.Status != "waiting_approval" || r.Level != 3 {
		t.Fatal(code, r, r.CrossCheck)
	}
	s.ahead.Add(int64(10 * time.Minute))
	code, text := s.who["boss"].send("POST", api+"/"+r.ID+"/approvals", `{"decision":"approve"}`)
	if code != 200 || !strings.Contains(text, "how many people") {
		t.Fatal(code, text)
	}
	return r.ID
}

// Between the request and the grant, people can need an hour. UCG asks again.
func TestCrossCheckAgain(t *testing.T) {
	for name, x := range map[string]struct {
		change func(s *crossing)
		reason string
	}{
		"cancelled":     {func(s *crossing) { s.change(gitlabtest.Object{"status": "canceled"}) }, "cancelled"},
		"commit":        {func(s *crossing) { s.change(gitlabtest.Object{"sha": strings.Repeat("0", 40)}) }, "commit"},
		"not protected": {func(s *crossing) { s.gitlab.Lock(); s.gitlab.Branches["main"] = false; s.gitlab.Unlock() }, "not protected"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newCrossing(t, typed).connect(t)
			id := s.approved(t)
			x.change(s)
			if r := s.becomes(t, id, "expired"); !strings.Contains(r.Reason, x.reason) || !strings.Contains(r.Reason, "nothing was deployed") {
				t.Error(r.Reason)
			}
			s.works(t, 0)
		})
	}
}

// AT-004: a cancelled run releases nothing, also where L2 is enough. Only a clear answer stops it.
func TestCancelledRunAtEveryLevel(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	level2 := func() string { // GitLab does not answer now
		s.before(answer("/pipelines/1001", 429))
		defer s.before(nil)
		r, code := s.asks(t, "sensitive")
		if code != 201 || r.Status != "pending" || r.Level != 2 {
			t.Fatal(code, r)
		}
		return r.ID
	}
	first := level2()
	s.change(gitlabtest.Object{"status": "canceled"})
	for _, env := range []string{"production", "trial", "sensitive"} {
		if r, code := s.asks(t, env); code != 403 || r.Error.Code != "CI_SYSTEM_DISAGREES" || !strings.Contains(r.Error.Message, "cancelled") {
			t.Error(env, code, r)
		}
	}
	// Cancelled after the request.
	s.ahead.Add(int64(time.Minute))
	if r := s.becomes(t, first, "expired"); !strings.Contains(r.Reason, "cancelled") {
		t.Error(r.Reason)
	}
	// GitLab calls it "failed" when another job had failed before.
	s.change(gitlabtest.Object{"status": "failed"})
	s.gitlab.Lock()
	job := s.gitlab.Jobs["1001"][0]
	job["status"] = "canceled"
	s.gitlab.Unlock()
	if r, code := s.asks(t, "sensitive"); code != 403 || !strings.Contains(r.Error.Message, "cancelled") {
		t.Error(code, r)
	}
	s.works(t, 0)
	s.gitlab.Lock()
	job["status"] = "running"
	s.gitlab.Unlock()
	// Without an answer, L2 goes on, also later.
	s.change(gitlabtest.Object{"status": "running"})
	second := level2()
	s.before(answer("/pipelines/1001", 429))
	s.ahead.Add(int64(time.Minute))
	s.getsGrant(t, second)
}

// The job may have ended while people looked at the release. That is no reason to stop.
func TestJobEndedBeforeApproval(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	id := s.approved(t)
	s.change(gitlabtest.Object{"status": "failed"})
	s.gitlab.Lock()
	s.gitlab.Jobs["1001"][0]["status"] = "failed"
	s.gitlab.Unlock()
	s.getsGrant(t, id)
}

// While GitLab does not answer, there is no grant. Others get theirs.
func TestNoGrantWithoutAnswer(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	id := s.approved(t)
	s.before(answer("/pipelines/1001", 429))
	s.works(t, 0)
	r, _ := s.asks(t, "sensitive")
	if r.Status != "pending" {
		t.Fatal(r)
	}
	s.works(t, 0)
	if got, err := s.Stores["lab-org"].Release(context.Background(), r.ID); err != nil || got.Grant == nil {
		t.Error("the one with L2 got no grant:", got, err)
	}
	time.Sleep(300 * time.Millisecond)
	s.works(t, 0)
	if r, err := s.Stores["lab-org"].Release(context.Background(), id); err != nil || r.Status != "pending" {
		t.Fatal(r, err)
	}
	s.before(nil)
	s.ahead.Add(int64(15 * time.Second)) // the pause between two questions
	s.getsGrant(t, id)
	// And when it never answers, the release ends.
	id = s.approved(t)
	s.before(answer("/pipelines/1001", 429))
	s.works(t, 0)
	s.ahead.Add(int64(11 * time.Minute))
	if r := s.becomes(t, id, "expired"); !strings.Contains(r.Reason, "CI system") {
		t.Error(r.Reason)
	}
}

// Many releases that wait for GitLab do not stop the ones that do not need it.
func TestManyWaitForGitLab(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	r, _ := s.asks(t, "production")
	if r.Level != 3 {
		t.Fatal(r)
	}
	s.before(answer("/pipelines/1001", 429))
	add := func(n int, env string, level int) string {
		x := r.Release
		x.ID, x.IdempotencyKey, x.BodyHash, x.Level, x.Created, x.Request.Environment = fmt.Sprintf("rel_%032x", n), fmt.Sprint(n), "h", level, x.Created.Add(time.Millisecond), env
		if err := s.Stores["lab-org"].AddRelease(context.Background(), &x); err != nil {
			t.Fatal(err)
		}
		return x.ID
	}
	for n := range 120 {
		add(n+1, "production", 3)
	}
	id := add(200, "sensitive", 2)
	s.ahead.Add(int64(time.Minute))
	s.getsGrant(t, id)
}

// An owner disconnects GitLab while UCG asks it. The answer comes, but does not count.
func TestDisconnectedWhileUCGAsks(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	arrived, release := s.waiting("/pipelines/1001")
	done := make(chan answered, 1)
	go func() {
		r, _ := s.asks(t, "production")
		done <- r
	}()
	arrives(t, arrived)
	if code, text := s.owner.send("DELETE", connectionsAPI+"/"+s.id, ""); code != 200 {
		t.Fatal(code, text)
	}
	release()
	if r := <-done; r.Level != 2 || r.Status != "denied" || !strings.Contains(r.CrossCheck.Detail, "removed") {
		t.Error(r.Level, r.Status, r.CrossCheck)
	}
}
