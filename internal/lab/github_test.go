//go:build unix

package lab

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/connector/githubtest"
	"guardian/internal/server"
	"guardian/internal/store"
)

func gitHubApp(installation, key string) string {
	b, _ := json.Marshal(map[string]string{"app_id": githubtest.App, "installation_id": installation, "private_key": key})
	return `"app":` + string(b)
}

func addGitHub(name string) string {
	return `{"name":"` + name + `","ci_system":"github",` + gitHubApp(githubtest.Installation, githubtest.Key()) + `}`
}

// hubs is a lab whose server copied from GitHub.
func hubs(t *testing.T) (s *copying, c server.Integration) {
	t.Helper()
	s = newCopying(t)
	s.hub.Lock()
	s.hub.Project(1, "acme/pay")
	s.hub.Project(2, "acme/secret")
	s.hub.Workflows["1"] = append(s.hub.Workflows["1"], githubtest.Object{"id": 101, "path": ".github/workflows/test.yml", "state": "active"})
	s.hub.Runners = []githubtest.Object{{"id": 7, "name": "r7", "status": "online"}}
	s.hub.Rules["main"] = []githubtest.Object{{"type": "pull_request", "parameters": githubtest.Object{"required_approving_review_count": 2}}}
	s.hub.Run("1", 11, "in_progress", time.Now())
	s.hub.Run("1", 12, "failure", time.Now())
	s.hub.Runs["1"][0]["head_repository"] = githubtest.Object{"id": 666}
	s.hub.Unlock()
	c = s.owner.integration("POST", connectionsAPI, addGitHub("hub"), 201)
	if c.Status != "working" || c.Kind != connector.GitHub {
		t.Fatal(c)
	}
	s.until(t, c.ID, "copied", copied)
	return s, c
}

// FR-021, AT-003: the same answers as for GitLab, with the words of GitHub beside them.
func TestCopyFromGitHub(t *testing.T) {
	s, c := hubs(t)
	if v := s.owner.integrations()[0]; v.Status != "working" || v.Detail != "" {
		t.Error(v)
	}
	var runs runsAnswer
	if s.read(t, c.ID+"/repositories/1/runs", &runs); len(runs.Runs) != 2 || !runs.Runs[0].Run.Fork || runs.Runs[1].Run.Fork || runs.Runs[0].Run.State != connector.Failed || runs.Runs[0].Run.Native != "failure" || len(runs.Runs[0].Jobs) != 1 {
		t.Errorf("%+v", runs)
	}
	var one struct {
		Workflows []connector.Workflow
		Branches  []connector.Protection
		Runners   []connector.Runner
	}
	s.read(t, c.ID+"/repositories/1", &one)
	if len(one.Workflows) != 2 || len(one.Runners) != 1 || len(one.Branches) != 1 || one.Branches[0] != (connector.Protection{Branch: "main", Protected: true, ReviewsKnown: true, Reviews: 2}) {
		t.Errorf("%+v", one)
	}
	if n := s.hub.Asked("/repositories/2/"); n != 0 {
		t.Error("asked about a project that is not in the policy:", n)
	}
	jobs := s.hub.Asked("/runs/12/jobs")
	s.again(t, c.ID)
	if got := s.runs(t, c.ID, "1"); len(got) != 2 || s.hub.Asked("/runs/12/jobs") != jobs {
		t.Error("asked again about a run that did not change:", got)
	}
	// Disconnecting ends all requests (AT-029).
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	n := s.hub.Asked("")
	s.ahead.Add(int64(time.Hour))
	time.Sleep(200 * time.Millisecond)
	if s.hub.Asked("") != n {
		t.Error("asks after the end")
	}
	everything := dump(t, s.Lab) + s.log.String()
	key := strings.Split(githubtest.Key(), "\n")[5]
	if strings.Contains(everything, key) || strings.Contains(everything, "CANARY") {
		t.Error("the key or a pass is in the log or the database")
	}
}

func TestAppsThatAreRefused(t *testing.T) {
	s := newCopying(t)
	key := githubtest.Key()
	for name, c := range map[string]struct{ body, code string }{
		"a token for GitHub":   {`{"name":"a","ci_system":"github","token":"` + readToken + `"}`, "INVALID_REQUEST"},
		"both":                 {`{"name":"a","ci_system":"github","token":"` + readToken + `",` + gitHubApp("5001", key) + `}`, "INVALID_REQUEST"},
		"an App for GitLab":    {`{"name":"a","ci_system":"gitlab",` + gitHubApp("5001", key) + `}`, "INVALID_REQUEST"},
		"both for GitLab":      {`{"name":"a","ci_system":"gitlab","token":"` + readToken + `",` + gitHubApp("5001", key) + `}`, "INVALID_REQUEST"},
		"an empty token, too":  {`{"name":"a","ci_system":"github","token":"",` + gitHubApp("5001", key) + `}`, "INVALID_REQUEST"},
		"two keys":             {`{"name":"a","ci_system":"github","app":{"app_id":"1","app_id":"4001","installation_id":"5001","private_key":"CANARY"}}`, "INVALID_REQUEST"},
		"nothing":              {`{"name":"a","ci_system":"github"}`, "INVALID_REQUEST"},
		"no key":               {`{"name":"a","ci_system":"github",` + gitHubApp("5001", "CANARY") + `}`, "INVALID_REQUEST"},
		"another field":        {`{"name":"a","ci_system":"github","app":{"app_id":"4001","installation_id":"5001","CANARY":"x"}}`, "INVALID_REQUEST"},
		"another installation": {`{"name":"a","ci_system":"github",` + gitHubApp("5002", key) + `}`, "TOKEN_REFUSED"},
	} {
		if code, text := s.owner.send("POST", connectionsAPI, c.body); code != 400 || !strings.Contains(text, c.code) || strings.Contains(text, "CANARY") {
			t.Error(name, code, text)
		}
	}
	s.hub.Lock()
	s.hub.AppRights = githubtest.Object{"actions": "read", "metadata": "read", "contents": "write"}
	s.hub.Unlock()
	if code, text := s.owner.send("POST", connectionsAPI, addGitHub("a")); code != 400 || !strings.Contains(text, "only read") {
		t.Error("an App that can write:", code, text)
	}
	if n := len(s.owner.integrations()); n != 0 {
		t.Error("saved:", n)
	}
	s.hub.Lock()
	s.hub.AppRights = githubtest.Object{"actions": "read", "metadata": "read"}
	s.hub.Unlock()
	c := s.owner.integration("POST", connectionsAPI, addGitHub("a"), 201)
	for _, body := range []string{`{"token":"` + readToken + `"}`, `{` + gitHubApp("5001", "x") + `}`, `{}`} {
		s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", body, 400)
	}
	s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{`+gitHubApp("5001", key)+`}`, 200)
	// Later the App gets more rights: UCG stops using it.
	s.until(t, c.ID, "copied", copied)
	s.hub.Lock()
	s.hub.Rights["checks"] = "write"
	s.hub.Unlock()
	s.ahead.Add(int64(2 * time.Minute))
	s.owner.integration("POST", connectionsAPI+"/"+c.ID+"/sync", "", 202)
	s.until(t, c.ID, "refused", func(v server.Integration) bool { return v.Status == "token_refused" })
}

func (s *copying) fromGitHub(t *testing.T, id, secret, body string) *http.Request {
	t.Helper()
	r, err := http.NewRequest("POST", s.Web.URL+"/api/v1/webhooks/github/"+id, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(body))
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	r.Header.Set("X-GitHub-Event", "workflow_run")
	r.Header.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
	return r
}

// AT-002, SEC-003 for GitHub: only signed messages, each once, and only as a hint.
func TestMessageFromGitHub(t *testing.T) {
	s, c := hubs(t)
	code, text := s.owner.send("POST", connectionsAPI+"/"+c.ID+"/webhook", "")
	var h hooked
	if code != 201 || json.Unmarshal([]byte(text), &h) != nil || !strings.HasSuffix(h.Address, "/api/v1/webhooks/github/"+c.ID) || !strings.Contains(h.Note, "GitHub App") {
		t.Fatal(code, text)
	}
	s.hub.Lock()
	s.hub.Run("1", 11, "success", time.Now())
	s.hub.Unlock()
	body := `{"action":"completed","workflow_run":{"id":11,"conclusion":"failure"},"repository":{"id":1}}`
	if code, text := s.post(t, s.fromGitHub(t, c.ID, h.Secret, body)); code != 202 || !strings.Contains(text, "accepted") {
		t.Fatal(code, text)
	}
	list := s.handled(t, c.ID)
	if len(list) != 1 || list[0].Status != store.MessageDone || list[0].Kind != "workflow_run" || !list[0].Sent.Equal(list[0].Received) {
		t.Errorf("%+v", list)
	}
	var runs runsAnswer
	if s.read(t, c.ID+"/repositories/1/runs", &runs); runs.Runs[1].Run.State != connector.Succeeded { // GitHub says success, only the message says failure
		t.Errorf("%+v", runs)
	}
	again := s.fromGitHub(t, c.ID, h.Secret, body)
	again.Header.Set("X-GitHub-Delivery", "another")
	if code, text := s.post(t, again); code != 202 || !strings.Contains(text, "known") {
		t.Error(code, text)
	}
	ping := `{"zen":"Keep it simple.","hook_id":1}`
	if code, text := s.post(t, s.fromGitHub(t, c.ID, h.Secret, ping)); code != 202 {
		t.Error(code, text)
	}
	if list := s.messages(t, c.ID); len(list) != 2 || !slices.ContainsFunc(list, func(m store.Message) bool { return m.Status == store.MessageIgnored }) {
		t.Errorf("%+v", list)
	}
	other := s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	gitlab := s.webhook(t, other.ID)
	for name, r := range map[string]*http.Request{
		"another secret":           s.fromGitHub(t, c.ID, gitlab.Secret, body+" "),
		"another connection":       s.fromGitHub(t, other.ID, h.Secret, body+" "),
		"for GitLab with its own":  s.fromGitHub(t, other.ID, gitlab.Secret, body+" "),
		"no secret":                s.fromGitHub(t, c.ID, "", body+" "),
		"GitLab message to GitHub": s.signed(t, c.ID, h.Secret, "m-9", pipelineMessage(11, "running"), time.Now()),
	} {
		if code, text := s.post(t, r); code != 401 || !strings.Contains(text, "MESSAGE_REFUSED") {
			t.Error(name, code, text)
		}
	}
	if n := len(s.messages(t, c.ID)) + len(s.messages(t, other.ID)); n != 2 {
		t.Error("saved a false message:", n)
	}
}

// The rare answers, as the contract has them.
func TestRareAnswersAboutGitHubMessages(t *testing.T) {
	s, c := hubs(t)
	code, text := s.owner.send("POST", connectionsAPI+"/"+c.ID+"/webhook", "")
	var h hooked
	if code != 201 || json.Unmarshal([]byte(text), &h) != nil {
		t.Fatal(code, text)
	}
	if code, text := s.post(t, s.fromGitHub(t, c.ID, h.Secret, `{"x":"`+strings.Repeat("x", 1<<20)+`"}`)); code != 413 {
		t.Error(code, text)
	}
	limited := 0
	for i := range 310 { // the limit is 300 in a minute
		if code, text := s.post(t, s.fromGitHub(t, c.ID, h.Secret, fmt.Sprintf(`{"zen":"%d"}`, i))); code == 429 {
			limited++
		} else if code != 202 {
			t.Fatal(i, code, text)
		}
	}
	if limited != 10 {
		t.Error("limited:", limited)
	}
	s.stop()
	s.TokenKeys = nil
	s.restart(t)
	if code, text := s.post(t, s.fromGitHub(t, c.ID, h.Secret, "{}")); code != 503 {
		t.Error("without the key:", code, text)
	}
}

// GitHub says "too many" for an hour: UCG says so, and releases go on.
func TestBusyGitHub(t *testing.T) {
	s, c := hubs(t)
	s.hub.Lock()
	s.hub.Before = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprint(time.Now().Add(time.Hour).Unix()))
		w.WriteHeader(403)
		return true
	}
	s.hub.Unlock()
	n := s.hub.Asked("")
	s.ahead.Add(int64(2 * time.Minute))
	s.owner.integration("POST", connectionsAPI+"/"+c.ID+"/sync", "", 202)
	v := s.until(t, c.ID, "busy", func(v server.Integration) bool { return v.Status == "not_reachable" })
	if !strings.Contains(v.Detail, "too many") || s.hub.Asked("") != n+1 {
		t.Error(v, s.hub.Asked("")-n)
	}
	if len(s.runs(t, c.ID, "1")) != 2 {
		t.Error("the old copy is lost")
	}
}
