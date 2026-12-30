//go:build unix

package lab

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/store"
)

// scripts/pipelines-e2e.sh runs this with a real GitLab. UCG_REAL_GITLAB is a file with its address, its CA, a token
// that can only read, one that can write, a project, and the runs and jobs that GitLab itself shows.
func TestRealGitLab(t *testing.T) {
	file := os.Getenv("UCG_REAL_GITLAB")
	if file == "" {
		t.Skip("only for scripts/pipelines-e2e.sh")
	}
	var real struct {
		Address, CA, Reads, Writes, Project, Path string
		Runs                                      []struct {
			ID, Status string
			Jobs       []struct{ ID, Name, Status string }
		}
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &real); err != nil || len(real.Runs) == 0 {
		t.Fatal(err, len(real.Runs))
	}
	s := newCopying(t)
	s.stop()
	policy, err := json.Marshal(map[string]any{
		"environments": map[string]any{"production": map[string]any{"gateway": "gw-a", "projects": []string{"payments"}, "min_level": 1, "mode": "enforce"}},
		"ci_systems":   map[string]any{"gitlab": map[string]any{"type": "gitlab", "issuer": real.Address, "ca": real.CA, "audience": "https://ucg.example/lab-org", "claims": map[string]string{"project": "project_id", "branch": "ref_path", "pipeline_file": "ci_config_ref_uri", "run": "pipeline_id"}}},
		"pipelines":    map[string]any{"main": map[string]any{"ci_system": "gitlab", "projects": []string{"payments"}, "from": map[string]string{"project": real.Project, "branch": "refs/heads/main", "pipeline_file": "x"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Policies["lab-org"] = string(policy)
	s.restart(t)
	s.start()
	add := func(token string) string { return `{"name":"real","ci_system":"gitlab","token":"` + token + `"}` }
	if code, text := s.owner.send("POST", connectionsAPI, add(real.Writes)); code != 400 || !strings.Contains(text, "only read") {
		t.Fatal("a token that can write:", code, text)
	}
	if code, text := s.owner.send("POST", connectionsAPI, add("aaaa-CANARY-aaaa-aaaa")); code != 400 || !strings.Contains(text, "TOKEN_REFUSED") {
		t.Fatal("an invented token:", code, text)
	}
	c := s.owner.integration("POST", connectionsAPI, add(real.Reads), 201)
	if v := s.until(t, c.ID, "copied", copied); v.Status != "working" || v.Detail != "" {
		t.Error(v)
	}
	for range 2 {
		var got runsAnswer
		s.read(t, c.ID+"/repositories/"+real.Project+"/runs?limit=100", &got)
		if len(got.Runs) != len(real.Runs) {
			t.Fatal("runs:", len(got.Runs), "GitLab has", len(real.Runs))
		}
		for i, r := range got.Runs {
			want := real.Runs[i]
			if r.Run.ID != want.ID || r.Run.Native != want.Status || (r.Run.State == connector.Succeeded) != (want.Status == "success") || len(r.Jobs) != len(want.Jobs) {
				t.Errorf("%+v, GitLab says %+v", r, want)
				continue
			}
			slices.SortFunc(r.Jobs, func(a, b connector.Job) int { return cmp.Or(len(a.ID)-len(b.ID), strings.Compare(a.ID, b.ID)) })
			for n, j := range r.Jobs {
				if w := want.Jobs[n]; j.ID != w.ID || j.Name != w.Name || j.Native != w.Status {
					t.Errorf("%+v, GitLab says %+v", j, w)
				}
			}
		}
		s.again(t, c.ID) // no doubles
	}
	var one struct{ Branches []connector.Protection }
	if s.read(t, c.ID+"/repositories/"+real.Project, &one); len(one.Branches) != 1 || !one.Branches[0].Protected || !one.Branches[0].RulesKnown || !one.Branches[0].DirectPushers {
		t.Errorf("%+v", one)
	}
	var list struct{ Repositories []connector.Repository }
	if s.read(t, c.ID+"/repositories", &list); !slices.ContainsFunc(list.Repositories, func(r connector.Repository) bool { return r.ID == real.Project && r.Name == real.Path }) {
		t.Error(list)
	}
	secret := realMessages(t, s, c.ID, real.Address, real.CA, real.Writes, real.Project)
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	time.Sleep(time.Second)
	if everything := dump(t, s.Lab) + s.log.String(); strings.Contains(everything, real.Reads) || strings.Contains(everything, real.Writes) || strings.Contains(everything, secret[6:]) {
		t.Error("a token or a secret is in the log or the database")
	}
}

// realMessages lets GitLab send signed messages about a new pipeline, and one of them again.
func realMessages(t *testing.T, s *copying, id, address, ca, token, project string) (secret string) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(ca))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	gitlab := func(method, path string, body, into any) {
		t.Helper()
		b, _ := json.Marshal(body)
		r, err := http.NewRequest(method, address+"/api/v4/"+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("PRIVATE-TOKEN", token)
		r.Header.Set("Content-Type", "application/json")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		text, _ := io.ReadAll(res.Body)
		if res.StatusCode >= 300 || into != nil && json.Unmarshal(text, into) != nil {
			t.Fatalf("%s %s: %d %.500s", method, path, res.StatusCode, text)
		}
	}
	gitlab("PUT", "application/settings", map[string]any{"allow_local_requests_from_web_hooks_and_services": true}, nil)
	h := s.webhook(t, id)
	where := s.Web.URL + "/api/v1/webhooks/gitlab/" + id // the lab has no address of its own
	var hook struct {
		ID     int
		Signed bool `json:"signing_token_present"`
	}
	// GitLab does not know the CA of the lab, so it does not check the certificate here.
	gitlab("POST", "projects/"+project+"/hooks", map[string]any{"url": where, "signing_token": h.Secret, "pipeline_events": true, "job_events": true, "log_successful_deliveries": true, "push_events": false, "enable_ssl_verification": false}, &hook)
	hooks := fmt.Sprint("projects/", project, "/hooks/", hook.ID)
	defer gitlab("DELETE", hooks, nil, nil)
	if !hook.Signed {
		t.Fatal("GitLab did not take the signing token")
	}
	var run struct{ ID int }
	gitlab("POST", "projects/"+project+"/pipeline", map[string]any{"ref": "main"}, &run)
	defer gitlab("DELETE", fmt.Sprint("projects/", project, "/pipelines/", run.ID), nil, nil)
	gitlab("POST", fmt.Sprint("projects/", project, "/pipelines/", run.ID, "/cancel"), nil, nil)
	state := ""
	for range 60 {
		var got runsAnswer
		s.read(t, id+"/repositories/"+project+"/runs?limit=1", &got)
		if state = fmt.Sprint(got.Runs[0].Run.ID, " ", got.Runs[0].Run.State); state == fmt.Sprint(run.ID, " cancelled") {
			break
		}
		time.Sleep(time.Second)
	}
	if state != fmt.Sprint(run.ID, " cancelled") {
		t.Fatalf("UCG has %s, GitLab has %d; %+v", state, run.ID, s.messages(t, id))
	}
	list := s.messages(t, id)
	for range 60 { // GitLab sends those about the pipeline after those about its jobs
		if list = s.handled(t, id); slices.ContainsFunc(list, func(m store.Message) bool { return m.Kind == "pipeline" }) {
			break
		}
		time.Sleep(time.Second)
	}
	t.Logf("%d messages: %+v", len(list), list)
	kinds := map[string]bool{}
	for _, m := range list {
		if kinds[m.Kind] = true; m.Run != fmt.Sprint(run.ID) || m.Status == "failed" || m.Status == "not_understood" {
			t.Errorf("%+v", m)
		}
	}
	if !kinds["pipeline"] || !kinds["build"] {
		t.Error("kinds:", kinds)
	}
	var sent []struct {
		ID     int
		Status string `json:"response_status"`
	}
	for range 90 { // GitLab writes its own list a little later
		if gitlab("GET", hooks+"/events", nil, &sent); len(sent) > 0 {
			break
		}
		time.Sleep(time.Second)
	}
	if len(sent) == 0 || sent[0].Status != "202" {
		t.Fatalf("GitLab says %+v", sent)
	}
	time.Sleep(2 * time.Second)
	before := len(s.messages(t, id))
	gitlab("POST", fmt.Sprint(hooks, "/events/", sent[0].ID, "/resend"), nil, nil)
	time.Sleep(2 * time.Second)
	if after := len(s.messages(t, id)); after != before {
		t.Error("a message that GitLab sent again counts twice:", before, after)
	}
	return h.Secret
}
