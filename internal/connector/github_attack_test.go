package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/githubtest"
)

// An answer that repeats the pass is refused, also when JSON writes a letter of it in another way.
func TestAttackGitHubRepeatsThePassEscaped(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	escaped := strings.Replace(githubtest.Pass, "_", `\u005f`, 1)
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
		fmt.Fprintf(w, `{"repositories":[{"id":1,"full_name":"%s"}]}`, escaped)
		return true
	}
	p, err := g.Repositories(t.Context(), "")
	if b, _ := json.Marshal(p); strings.Contains(string(b), githubtest.Pass) {
		t.Error("the pass is in the answer of the connector, and so goes to the database:", err)
	}
}

// Nothing that GitHub sends about an error comes into the error of UCG.
func TestAttackGitHubErrorsRepeatTheSecrets(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	for _, code := range []int{200, 201, 301, 401, 403, 404, 422, 429, 500} {
		var sent string
		f.Before = func(w http.ResponseWriter, r *http.Request) bool {
			sent = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			w.Header().Set("Location", "https://evil.example/"+sent)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(code)
			fmt.Fprintf(w, `{"message":"%s","id":"%s","permissions":"%s"}`, sent, sent, sent)
			return true
		}
		if err := g.Check(t.Context()); err == nil || strings.Contains(err.Error(), sent) {
			t.Error(code, err)
		}
	}
}

// Rights in odd forms never count as "only read".
func TestAttackGitHubOddRights(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	read := `"actions":"read","metadata":"read"`
	for name, rights := range map[string]string{
		"null":            `{` + read + `,"contents":null}`,
		"empty":           `{` + read + `,"contents":""}`,
		"capital":         `{` + read + `,"contents":"Read"}`,
		"a list":          `{` + read + `,"contents":["read"]}`,
		"an object":       `{` + read + `,"contents":{}}`,
		"twice":           `{` + read + `,"contents":"write"},"permissions":{` + read + `}`,
		"another letter":  `{` + read + `,"contents":"write"},"Permissions":{` + read + `}`,
		"then null":       `{` + read + `},"permissions":null`,
		"no object":       `"read"`,
		"nothing at all":  `null`,
		"name with space": `{` + read + `," actions ":"write"}`,
	} {
		for _, where := range []string{"/app", "/installations/" + githubtest.Installation, "/access_tokens"} {
			g.token = Token{}
			f.Before = func(w http.ResponseWriter, r *http.Request) bool {
				if !strings.HasSuffix(r.URL.Path, where) {
					return false
				}
				if r.Method == "POST" {
					w.WriteHeader(201)
				}
				fmt.Fprintf(w, `{"id":%s,"app_id":4001,"token":"%s","permissions":%s}`, map[bool]string{true: "4001", false: "5001"}[where == "/app"], githubtest.Pass, rights)
				return true
			}
			if err := g.Check(t.Context()); err == nil || g.token.Reveal() != "" {
				t.Error(name, where, "accepted")
			}
		}
	}
}

// Strange numbers in "too many" give no wait under a second or over a minute.
func TestAttackGitHubStrangeWaits(t *testing.T) {
	f, g, waits := fakeGitHub(t)
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	for _, v := range []string{"-1", "0", now, "9223372036854775807", "-9223372036854775808", "99999999999999999999", "1e9", " "} {
		for _, code := range []int{403, 429} {
			*waits = nil
			f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("Retry-After", v)
				w.Header().Set("X-RateLimit-Remaining", "0")
				w.Header().Set("X-RateLimit-Reset", v)
				w.WriteHeader(code)
				return true
			}
			if _, err := g.Repositories(t.Context(), ""); !errors.Is(err, ErrBusy) || len(*waits) > 2 {
				t.Error(v, code, err, *waits)
			}
			for _, d := range *waits {
				if d < time.Second || d > time.Minute {
					t.Error(v, code, d)
				}
			}
		}
	}
}

// A run is "succeeded" only when it ended and ended well; a job or run of another repository is refused.
func TestAttackGitHubRunIsNotBetter(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]State{
		`"status":"in_progress","conclusion":"success"`: Running,
		`"status":"Completed","conclusion":"success"`:   Unknown,
		`"status":null,"conclusion":"success"`:          Unknown,
		`"status":"completed","conclusion":"Success"`:   Unknown,
		`"status":"completed","conclusion":null`:        Unknown,
	} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			fmt.Fprintf(w, `{"id":5,%s,"repository":{"id":1}}`, body)
			return true
		}
		// without head_repository GitHub does not say from where, so it is a fork
		if r, err := g.Run(t.Context(), "1", "5"); err != nil || r.State != want || !r.Fork {
			t.Error(body, r.State, r.Fork, err)
		}
	}
	for head, fork := range map[string]bool{`null`: true, `{}`: true, `{"id":null}`: true, `{"id":2}`: true, `{"id":1}`: false} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			fmt.Fprintf(w, `{"id":5,"repository":{"id":1},"head_repository":%s}`, head)
			return true
		}
		if r, err := g.Run(t.Context(), "1", "5"); err != nil || r.Fork != fork {
			t.Error(head, r.Fork, err)
		}
	}
	for _, body := range []string{`{"id":5,"repository":{"id":2}}`, `{"id":5}`, `{"id":6,"repository":{"id":1}}`} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
		if _, err := g.Run(t.Context(), "1", "5"); !errors.Is(err, ErrAnswer) {
			t.Error(body, err)
		}
	}
}

// Odd numbers and lists about a branch never say that fewer people can change it.
func TestAttackGitHubOddProtection(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	f.Project(1, "acme/pay")
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	admins := `"enforce_admins":{"enabled":true},"allow_force_pushes":{"enabled":false}`
	for name, classic := range map[string]string{
		"users as object": `{` + admins + `,"required_pull_request_reviews":{"bypass_pull_request_allowances":{"users":{}}}}`,
		"teams as word":   `{` + admins + `,"required_pull_request_reviews":{"bypass_pull_request_allowances":{"teams":"x"}}}`,
		"huge number":     `{` + admins + `,"required_pull_request_reviews":{"required_approving_review_count":1e30}}`,
		"number as word":  `{` + admins + `,"required_pull_request_reviews":{"required_approving_review_count":"6"}}`,
	} {
		f.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/protection") {
				return false
			}
			fmt.Fprint(w, classic)
			return true
		}
		if p, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrAnswer) {
			t.Error(name, p, err)
		}
	}
	f.Before = nil
	f.Rules["main"] = []githubtest.Object{{"type": "pull_request", "parameters": githubtest.Object{"required_approving_review_count": -5}}}
	if p, err := g.Protection(t.Context(), "1", "main"); err != nil || p.Reviews != 0 || p.RulesKnown {
		t.Error("negative:", p, err)
	}
	f.Classic["main"] = githubtest.Object{"enforce_admins": githubtest.Object{"enabled": true}, "allow_force_pushes": githubtest.Object{"enabled": false},
		"required_pull_request_reviews": githubtest.Object{"required_approving_review_count": 1, "bypass_pull_request_allowances": githubtest.Object{"apps": []any{githubtest.Object{}}}}}
	f.Rules["main"] = nil
	if p, err := g.Protection(t.Context(), "1", "main"); err != nil || !p.RulesKnown || !p.DirectPushers {
		t.Error("an app can go around:", p, err)
	}
}
