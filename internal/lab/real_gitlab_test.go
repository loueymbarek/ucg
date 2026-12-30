//go:build unix

package lab

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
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
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	time.Sleep(time.Second)
	if everything := dump(t, s.Lab) + s.log.String(); strings.Contains(everything, real.Reads) || strings.Contains(everything, real.Writes) {
		t.Error("a token is in the log or the database")
	}
}
