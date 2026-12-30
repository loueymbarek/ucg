//go:build unix

package lab

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/githubtest"
)

// noKey fails when a part of the private key, a pass or a signed statement is in a text.
func noKey(t *testing.T, where, text string) {
	t.Helper()
	for _, secret := range []string{strings.Split(githubtest.Key(), "\n")[5][:20], "CANARY", "eyJhbGciOiJSUzI1NiIs"} {
		if strings.Contains(text, secret) {
			t.Error(where, "shows", secret)
		}
	}
}

// An owner puts the key into a wrong place: no answer, log or table repeats it.
func TestAttackKeyInAWrongPlace(t *testing.T) {
	s := newCopying(t)
	line := strings.Split(githubtest.Key(), "\n")[5]
	app := gitHubApp(githubtest.Installation, githubtest.Key())
	quoted := `"` + line + `"`
	bodies := []string{
		`{"name":` + quoted + `,"ci_system":"github",` + app + `}`,
		`{"name":"a","ci_system":` + quoted + `,` + app + `}`,
		`{"name":"a","ci_system":"github","token":` + quoted + `}`,
		`{"name":"a","ci_system":"github","app":` + quoted + `}`,
		`{"name":"a","ci_system":"github","app":[` + quoted + `]}`,
		`{"name":"a","ci_system":"github","app":{"app_id":` + quoted + `,"installation_id":"5001","private_key":` + quoted + `}}`,
		`{"name":"a","ci_system":"github","app":{"app_id":"4001","installation_id":` + quoted + `,"private_key":` + quoted + `}}`,
		`{"name":"a","ci_system":"github",` + quoted + `:1}`,
		`{"name":"a","ci_system":"github",` + quoted + `:1,` + quoted + `:2}`,
		`{"name":"a","ci_system":"github","app":{` + quoted + `:{` + quoted + `:1}}}`,
		`{"name":"a","ci_system":"github",` + app + `}` + quoted,
	}
	for _, body := range bodies {
		code, text := s.owner.send("POST", connectionsAPI, body)
		if code != 400 {
			t.Error(code, text)
		}
		noKey(t, "answer", text)
	}
	key := url.PathEscape(githubtest.Key())
	for _, path := range []string{"/" + key, "/con_x/" + key, "?x=" + url.QueryEscape(line)} {
		_, text := s.owner.send("POST", connectionsAPI+path, "{}")
		noKey(t, "answer", text)
	}
	_, text := s.owner.send("POST", "/api/v1/webhooks/github/"+url.PathEscape(line), "{}")
	noKey(t, "answer", text)
	noKey(t, "log", s.log.String())
	noKey(t, "database", dump(t, s.Lab))
}

// GitHub repeats what it got, in errors and in broken answers.
func TestAttackGitHubRepeatsWhatItGot(t *testing.T) {
	s, c := hubs(t)
	for _, code := range []int{200, 401, 403, 404, 422, 500} {
		s.hub.Lock()
		s.hub.Before = func(w http.ResponseWriter, r *http.Request) bool {
			got := r.Header.Get("Authorization")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"message":"` + got + `","x":` + got))
			return true
		}
		s.hub.Unlock()
		s.again(t, c.ID)
		status, text := s.owner.send("PUT", connectionsAPI+"/"+c.ID+"/token", `{`+gitHubApp(githubtest.Installation, githubtest.Key())+`}`)
		if status == 200 && code != 500 {
			t.Error(code, "saved:", text)
		}
		noKey(t, "answer", text)
		_, list := s.owner.get(connectionsAPI)
		noKey(t, "list", list)
	}
	noKey(t, "log", s.log.String())
	noKey(t, "database", dump(t, s.Lab))
}

// Disconnecting, or a new App, stops a request that waits, and its answer is not saved.
func TestAttackGitHubStopsDuringARequest(t *testing.T) {
	for _, how := range []string{"disconnect", "new App"} {
		s, c := hubs(t)
		arrived, stopped := make(chan struct{}, 10), make(chan bool, 10)
		open := make(chan struct{})
		s.hub.Lock()
		s.hub.Run("1", 99, "success", time.Now())
		s.hub.Before = func(_ http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/runs/99/jobs") {
				return false
			}
			select {
			case arrived <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				stopped <- true
				return true
			case <-open:
				return false
			}
		}
		s.hub.Unlock()
		s.ahead.Add(int64(20 * time.Minute))
		s.owner.integration("POST", connectionsAPI+"/"+c.ID+"/sync", "", 202)
		arrives(t, arrived)
		if how == "disconnect" {
			s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
		} else {
			s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{`+gitHubApp(githubtest.Installation, githubtest.Key())+`}`, 200)
		}
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error(how, "the request goes on")
		}
		if how == "disconnect" {
			close(open)
			time.Sleep(200 * time.Millisecond)
			if got := s.runs(t, c.ID, "1"); len(got) != 2 {
				t.Error("saved after the end:", got)
			}
		} else {
			close(open)
		}
	}
}

// A signed message about another repository asks GitHub nothing about it and changes nothing.
// While GitHub is busy, messages do not make many questions.
func TestAttackGitHubMessagesStayHints(t *testing.T) {
	s, c := hubs(t)
	code, text := s.owner.send("POST", connectionsAPI+"/"+c.ID+"/webhook", "")
	var h hooked
	if code != 201 || json.Unmarshal([]byte(text), &h) != nil {
		t.Fatal(code, text)
	}
	send := func(body string) {
		if code, text := s.post(t, s.fromGitHub(t, c.ID, h.Secret, body)); code != 202 {
			t.Error(code, text)
		}
	}
	send(`{"workflow_run":{"id":11,"conclusion":"success"},"repository":{"id":2}}`)
	send(`{"workflow_run":{"id":999},"repository":{"id":1}}`)
	for i := 0; i < 500 && s.hub.Asked("/runs/999") == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if n := s.hub.Asked("/repositories/2/"); n != 0 {
		t.Error("asked about another project:", n)
	}
	if got := s.runs(t, c.ID, "1"); len(got) != 2 {
		t.Error("a message changed the runs:", got)
	}
	s.hub.Lock()
	s.hub.Before = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "99999")
		w.WriteHeader(429)
		return true
	}
	s.hub.Unlock()
	n := s.hub.Asked("")
	for i := range 20 {
		send(`{"workflow_run":{"id":11},"repository":{"id":1},"n":` + strings.Repeat("1", i+1) + `}`)
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(time.Second)
	if asked := s.hub.Asked("") - n; asked > 3 {
		t.Error("questions while GitHub is busy:", asked)
	}
}
