//go:build unix

package lab

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
)

// The job "github" of .github/workflows/check.yml runs this with the real GitHub: an App that can only read, in one
// small public repository. UCG_REAL_GITHUB_KEY is its private key. The public API says what must come out.
func TestRealGitHub(t *testing.T) {
	key, app, installation, name := os.Getenv("UCG_REAL_GITHUB_KEY"), os.Getenv("UCG_REAL_GITHUB_APP"), os.Getenv("UCG_REAL_GITHUB_INSTALLATION"), os.Getenv("UCG_REAL_GITHUB_REPOSITORY")
	if key == "" {
		t.Skip("only for the job github")
	}
	public := func(path string, into any) {
		t.Helper()
		r, err := http.NewRequest("GET", "https://api.github.com/repos/"+name+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token := os.Getenv("GITHUB_TOKEN"); token != "" { // only against the low limit for strangers
			r.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if b, err := io.ReadAll(res.Body); err != nil || res.StatusCode != 200 || json.Unmarshal(b, into) != nil {
			t.Fatal(path, res.StatusCode, err)
		}
	}
	type thing struct {
		ID         int64
		Status     string
		Conclusion string
		SHA        string `json:"head_sha"`
		Name       string
	}
	var repository thing
	public("", &repository)
	var want struct {
		Runs []thing `json:"workflow_runs"`
	}
	public("/actions/runs?per_page=20&status=completed", &want)
	if len(want.Runs) == 0 {
		t.Fatal("the test repository has no run")
	}
	s := newCopying(t)
	s.stop()
	s.Connector = nil // the real address
	id := fmt.Sprint(repository.ID)
	policy, err := json.Marshal(map[string]any{
		"environments": map[string]any{"production": map[string]any{"gateway": "gw-a", "projects": []string{"payments"}, "min_level": 1, "mode": "enforce"}},
		"ci_systems": map[string]any{"github": map[string]any{"type": "github", "issuer": "https://token.actions.githubusercontent.com", "audience": "https://ucg.example/lab-org",
			"claims": map[string]string{"project": "repository_id", "branch": "ref", "pipeline_file": "workflow_ref", "run": "run_id"}}},
		"pipelines": map[string]any{"main": map[string]any{"ci_system": "github", "projects": []string{"payments"}, "from": map[string]string{"project": id, "branch": "refs/heads/main", "pipeline_file": "x"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Policies["lab-org"] = string(policy)
	s.restart(t)
	s.start()
	body := func(app, installation string) string {
		b, _ := json.Marshal(map[string]any{"name": "real", "ci_system": "github", "app": map[string]string{"app_id": app, "installation_id": installation, "private_key": key}})
		return string(b)
	}
	if code, text := s.owner.send("POST", connectionsAPI, body(app, "1")); code != 400 || !strings.Contains(text, "TOKEN_REFUSED") {
		t.Fatal("the installation of somebody else:", code, text)
	}
	c := s.owner.integration("POST", connectionsAPI, body(app, installation), 201)
	if v := s.until(t, c.ID, "copied", copied); v.Status != "working" || v.Detail != "" {
		t.Fatal(v)
	}
	for range 2 {
		var got runsAnswer
		s.read(t, c.ID+"/repositories/"+id+"/runs?limit=100", &got)
		of := map[string]connector.Run{}
		for _, r := range got.Runs {
			if of[r.Run.ID].ID != "" || len(r.Jobs) == 0 {
				t.Error("twice, or without jobs:", r)
			}
			of[r.Run.ID] = r.Run
		}
		for _, w := range want.Runs {
			r := of[fmt.Sprint(w.ID)]
			if r.Native != w.Conclusion || (r.State == connector.Succeeded) != (w.Conclusion == "success") || r.Commit != w.SHA || r.Fork {
				t.Errorf("%+v, GitHub says %+v", r, w)
			}
		}
		s.again(t, c.ID)
	}
	var one struct {
		Workflows []connector.Workflow
		Branches  []connector.Protection
	}
	s.read(t, c.ID+"/repositories/"+id, &one)
	t.Logf("%+v", one)
	if len(one.Workflows) == 0 || len(one.Branches) != 1 || !one.Branches[0].Protected || !one.Branches[0].ReviewsKnown || one.Branches[0].Reviews < 1 {
		t.Error("the test repository needs a rule for the branch main with one review")
	}
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	time.Sleep(time.Second)
	everything := dump(t, s.Lab) + s.log.String()
	for _, line := range strings.Split(strings.TrimSpace(key), "\n") {
		if line = strings.TrimSpace(line); len(line) > 40 && strings.Contains(everything, line) {
			t.Fatal("a part of the key is in the log or the database")
		}
	}
	if strings.Contains(everything, "ghs_") {
		t.Error("a pass is in the log or the database")
	}
}
