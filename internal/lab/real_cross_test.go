//go:build unix

package lab

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"guardian/internal/roles"
	"guardian/internal/store"
)

// scripts/pipelines-e2e.sh runs this with a real GitLab and a runner that has ucg. A real job asks for a release
// with its own token, and UCG asks that GitLab about it (level L3).
func TestRealCrossCheck(t *testing.T) {
	file := os.Getenv("UCG_REAL_GITLAB")
	if file == "" {
		t.Skip("only for scripts/pipelines-e2e.sh")
	}
	var real struct{ Address, CA, Reads, Writes, Project, Path string }
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &real); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(real.CA))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	gitlab := func(method, path string, body, into any) string {
		t.Helper()
		b, _ := json.Marshal(body)
		r, _ := http.NewRequest(method, real.Address+"/api/v4/projects/"+real.Project+"/"+path, bytes.NewReader(b))
		r.Header.Set("PRIVATE-TOKEN", real.Writes)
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
		return string(text)
	}
	s := newCopying(t)
	s.stop()
	env := func(approvals int) map[string]any {
		return map[string]any{"gateway": "gw-a", "projects": []string{"payments"}, "min_level": 3, "approvals": approvals, "mode": "enforce"}
	}
	policy, _ := json.Marshal(map[string]any{
		"environments": map[string]any{"production": env(0), "trial": env(1)},
		"ci_systems": map[string]any{"gitlab": map[string]any{"type": "gitlab", "issuer": real.Address, "ca": real.CA, "audience": labAudience, "require": map[string]string{"ref_protected": "true"},
			"claims": map[string]string{"project": "project_id", "branch": "ref_path", "pipeline_file": "ci_config_ref_uri", "run": "pipeline_id", "commit": "sha", "starter": "user_id"}}},
		"pipelines": map[string]any{"main": map[string]any{"ci_system": "gitlab", "projects": []string{"payments"},
			"from": map[string]string{"project": real.Project, "branch": "refs/heads/main", "pipeline_file": strings.TrimPrefix(real.Address, "https://") + "/" + real.Path + "//.gitlab-ci.yml@refs/heads/main"}}},
	})
	s.Policies["lab-org"] = string(policy)
	s.restart(t)
	s.start()
	s.owner.integration("POST", connectionsAPI, `{"name":"real","ci_system":"gitlab","token":"`+real.Reads+`"}`, 201)
	s.give(t, "lab-org", s.a, "boss", roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"trial"}, Accounts: map[string]string{real.Address: "user_id:999999"}})
	s.who["boss"] = s.enter(t, "lab-org", "boss")
	art, err := s.Build("from a real job")
	if err != nil {
		t.Fatal(err)
	}
	// A new commit starts a pipeline whose job asks UCG.
	start := func(env string) (commit string) {
		ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.CA.Cert.Raw}))
		job := ""
		if env == "trial" { // GitLab calls a run with a failed job "failed", also after somebody cancelled it
			job = "lint:\n  stage: build\n  script:\n    - exit 1\n"
		}
		job += fmt.Sprintf("release:\n  stage: deploy\n  needs: []\n  id_tokens:\n    UCG_TOKEN:\n      aud: %s\n  script:\n    - echo %s | base64 -d > lab.crt\n    - unset UCG_CA\n    - ucg release request -server %s -ca lab.crt -project payments -environment %s -artifact %s -param replicas=2\n", labAudience, ca, s.Web.URL, env, art)
		var c struct{ ID string }
		gitlab("POST", "repository/commits", map[string]any{"branch": "main", "commit_message": env, "actions": []any{map[string]string{"action": "update", "file_path": ".gitlab-ci.yml", "content": job}}}, &c)
		return c.ID
	}
	type run struct {
		ID     int
		Status string
	}
	last := func(commit string) (list []run) {
		gitlab("GET", "pipelines?sha="+commit, nil, &list)
		return list
	}
	trace := func(commit string) string {
		var jobs []struct{ ID int }
		if list := last(commit); len(list) > 0 {
			gitlab("GET", fmt.Sprint("pipelines/", list[0].ID, "/jobs"), nil, &jobs)
		}
		if len(jobs) == 0 {
			return "no job"
		}
		return gitlab("GET", fmt.Sprint("jobs/", jobs[0].ID, "/trace"), nil, nil)
	}
	release := func(commit string, ok func(*store.Release) bool) *store.Release {
		t.Helper()
		for range 120 {
			if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
				t.Fatal(err)
			}
			list, err := s.Stores["lab-org"].Open(context.Background(), "gw-a", s.Now().Add(-time.Hour))
			if err == nil {
				var waiting []*store.Release
				waiting, err = s.Stores["lab-org"].Waiting(context.Background(), "gw-a")
				list = append(list, waiting...)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range list {
				if r.Request.Commit == commit && ok(r) {
					return r
				}
			}
			time.Sleep(time.Second)
		}
		t.Fatalf("no such release\n%s\n%s", trace(commit), s.log)
		return nil
	}

	commit := start("production")
	for range 120 {
		if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
			t.Fatal(err)
		}
		if list := last(commit); len(list) > 0 && (list[0].Status == "success" || list[0].Status == "failed") {
			break
		}
		time.Sleep(time.Second)
	}
	if log := trace(commit); !strings.Contains(log, "assurance level L3") || !strings.Contains(log, "deployed") {
		t.Fatalf("%s\n%s", log, s.log)
	}
	if got, n := s.Deployed(); got != "from a real job" || n != 1 {
		t.Fatal(got, n)
	}
	// Somebody cancels the pipeline while a release waits for people. Their approval comes too late.
	commit = start("trial")
	r := release(commit, func(r *store.Release) bool { return r.Status == store.StatusWaiting })
	if r.Level != 3 || !r.CrossCheck.Confirmed || r.CrossCheck.Commit != commit {
		t.Fatal(r, r.CrossCheck)
	}
	t.Log(r.CrossCheck)
	id := last(commit)[0].ID
	jobs := func() (all string) {
		var list []struct{ Name, Status string }
		gitlab("GET", fmt.Sprint("pipelines/", id, "/jobs?include_retried=true"), nil, &list)
		for _, j := range list {
			all += j.Name + " " + j.Status + "; "
		}
		return all
	}
	for range 60 {
		if strings.Contains(jobs(), "lint failed") {
			break
		}
		time.Sleep(time.Second)
	}
	gitlab("POST", fmt.Sprint("pipelines/", id, "/cancel"), nil, nil)
	for range 60 {
		if strings.Contains(jobs(), "release canceled") {
			break
		}
		time.Sleep(time.Second)
	}
	time.Sleep(3 * time.Second) // GitLab changes the state of the run a little later
	t.Logf("after cancelling, GitLab says: run %s; %s", last(commit)[0].Status, jobs())
	gitlab("POST", fmt.Sprint("pipelines/", id, "/retry"), nil, nil)
	time.Sleep(3 * time.Second)
	t.Logf("started again: run %s; %s", last(commit)[0].Status, jobs())
	s.ahead.Add(int64(time.Minute)) // the first answer is too old now
	if code, text := s.who["boss"].send("POST", api+"/"+r.ID+"/approvals", `{"decision":"approve"}`); code != 200 {
		t.Fatal(code, text)
	}
	if got := (&crossing{copying: s}).becomes(t, r.ID, "expired"); !strings.Contains(got.Reason, "cancelled") {
		t.Error(got.Reason)
	}
	if _, n := s.Deployed(); n != 1 {
		t.Error("deployed after the pipeline was cancelled")
	}
}
