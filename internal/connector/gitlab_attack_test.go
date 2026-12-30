package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/connector/gitlabtest"
)

func TestAttackRedirectGetsNoToken(t *testing.T) {
	var got atomic.Int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { got.Add(1) }))
	defer other.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		f, g, _ := fakeGitLab(t)
		f.Before = func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, other.URL+r.URL.Path, code)
			return true
		}
		if err := g.Check(t.Context()); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Error(code, err)
		}
	}
	if got.Load() != 0 {
		t.Error("the other server was asked")
	}
}

func TestAttackOddScopes(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	for _, scopes := range []string{`null`, `[]`, `["read_api",null]`, `["read_api",""]`, `["read_api","READ_API"]`, `["read_api"," read_user"]`, `["read_api","self_rotate"]`,
		`["read_api","manage_runner"]`, `["read_api","k8s_proxy"]`, `["read_api","ｒead_user"]`, `"read_api"`, `[1]`, `{"read_api":true}`} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			fmt.Fprintf(w, `{"active":true,"revoked":false,"scopes":%s}`, scopes)
			return true
		}
		if g.Check(t.Context()) == nil {
			t.Error("accepted", scopes)
		}
	}
}

// Every list with hostile values: no panic, no "succeeded" for another word, no control characters.
func TestAttackHostileValues(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	for _, item := range []string{
		`{"id":1.5}`, `{"id":1e3}`, `{"id":-1}`, `{"id":0}`, `{"id":9223372036854775808}`, `{"id":"1"}`, `{"id":null}`, `[]`, `1`,
		`{"id":1,"status":"SUCCESS"}`, `{"id":1,"status":"success "}`, `{"id":1,"status":"success\u0000"}`, `{"id":1,"status":1}`,
		`{"id":1,"status":"passed","name":"a\u0000b\u001b[2J\ud800","ref":"\u202e"}`,
		`{"id":1,"created_at":"yesterday"}`, `{"id":1,"created_at":"10000-01-01T00:00:00Z"}`, `{"id":1,"name":{"a":{}}}`,
		`{"id":1,"status":"` + strings.Repeat("x", 100000) + `"}`, strings.Repeat(`{"a":`, 100000),
	} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprintf(w, "[%s]", item); return true }
		runs, _ := g.Runs(t.Context(), "1", time.Now(), "")
		jobs, _ := g.Jobs(t.Context(), "1", "1", "")
		runners, _ := g.Runners(t.Context(), "1", "")
		repos, _ := g.Repositories(t.Context(), "")
		b, err := json.Marshal([]any{runs, jobs, runners, repos})
		if err != nil {
			t.Error(item[:min(len(item), 60)], err)
		}
		if strings.Contains(string(b), `"succeeded"`) || strings.Contains(string(b), `\u0000`) || strings.Contains(string(b), `\u001b`) || len(b) > 5000 {
			t.Error(item[:min(len(item), 60)], string(b[:min(len(b), 300)]))
		}
	}
}

// Dates that are valid to read but cannot be written again must not come out of the connector.
func TestAttackDatesOutsideJSON(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	for _, date := range []string{"9999-12-31T23:00:00-05:00", "0000-01-01T00:00:00+05:00"} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			fmt.Fprintf(w, `[{"id":1,"status":"failed","created_at":%q,"started_at":%q}]`, date, date)
			return true
		}
		runs, _ := g.Runs(t.Context(), "1", time.Now(), "")
		jobs, _ := g.Jobs(t.Context(), "1", "1", "")
		for _, v := range []any{runs, jobs} {
			if _, err := json.Marshal(v); err != nil {
				t.Error(date, err)
			}
		}
	}
}

// Also an escaped token in an answer is found.
func TestAttackGitLabRepeatsTheTokenEscaped(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	escaped := `\u0061` + gitlabtest.Token[1:]
	for _, body := range []string{`[{"id":1,"path_with_namespace":"x ` + escaped + `"}]`, `[{"id":1,"` + escaped + `":2}]`} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
		if p, err := g.Repositories(t.Context(), ""); !errors.Is(err, ErrAnswer) {
			t.Error(p, err)
		}
	}
}
