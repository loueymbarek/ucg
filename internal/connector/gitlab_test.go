package connector

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/gitlabtest"
)

func anytime() error { return nil }

func fakeGitLab(t *testing.T) (*gitlabtest.GitLab, *gitLab, *[]time.Duration) {
	t.Helper()
	f := gitlabtest.New(nil)
	t.Cleanup(f.Close)
	token, err := NewToken(gitlabtest.Token)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.Certificate())
	g := NewGitLab(f.URL+"/", token, roots, anytime).(*gitLab)
	waits := &[]time.Duration{}
	g.pause = func(ctx context.Context, d time.Duration) error { *waits = append(*waits, d); return ctx.Err() }
	return f, g, waits
}

func TestGitLabToken(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	for _, c := range []struct {
		scopes []string
		want   error
	}{
		{[]string{"read_api"}, nil}, {[]string{"read_user", "read_api"}, nil}, {[]string{"api"}, ErrWrites}, {[]string{"read_api", "write_repository"}, ErrWrites},
		{[]string{"read_api", "sudo"}, ErrWrites}, {[]string{"read_api", "something_new"}, ErrWrites}, {[]string{"read_user"}, ErrForbidden}, {nil, ErrForbidden},
	} {
		f.Scopes = c.scopes
		if err := g.Check(t.Context()); !errors.Is(err, c.want) {
			t.Error(c.scopes, err)
		}
	}
	for _, body := range []string{`{"active":false,"scopes":["read_api"]}`, `{"active":true,"revoked":true,"scopes":["read_api"]}`, `{"scopes":["read_api"]}`, `{}`} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
		if err := g.Check(t.Context()); !errors.Is(err, ErrToken) {
			t.Error(body, err)
		}
	}
}

// Each kind of bad answer is an error, and none is told in the words of the CI system.
func TestGitLabBadAnswers(t *testing.T) {
	status := func(code int, head ...string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			for i := 0; i < len(head); i += 2 {
				w.Header().Set(head[i], head[i+1])
			}
			http.Error(w, "EVIL "+gitlabtest.Token, code)
			return true
		}
	}
	body := func(s string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, s); return true }
	}
	for name, c := range map[string]struct {
		answer func(http.ResponseWriter, *http.Request) bool
		want   error
		asked  int
		waits  []time.Duration
	}{
		"401":            {status(401), ErrToken, 1, nil},
		"403":            {status(403), ErrForbidden, 1, nil},
		"404":            {status(404), ErrNotFound, 1, nil},
		"400":            {status(400), ErrAnswer, 1, nil},
		"201":            {status(201), ErrAnswer, 1, nil},
		"500":            {status(500), ErrUnreachable, 3, []time.Duration{time.Second, time.Second}},
		"busy":           {status(429, "Retry-After", "7"), ErrBusy, 3, []time.Duration{7 * time.Second, 7 * time.Second}},
		"busy, no time":  {status(429), ErrBusy, 3, []time.Duration{10 * time.Second, 10 * time.Second}},
		"busy, odd time": {status(429, "Retry-After", "-5"), ErrBusy, 3, []time.Duration{10 * time.Second, 10 * time.Second}},
		"busy, long":     {status(429, "Retry-After", "3600"), ErrBusy, 1, nil},
		"no JSON":        {body("<html>EVIL"), ErrAnswer, 1, nil},
		"other JSON":     {body(`{"message":"EVIL"}`), ErrAnswer, 1, nil},
		"text as ID":     {body(`[{"id":"EVIL"}]`), ErrAnswer, 1, nil},
		"no ID":          {body(`[{"ref":"main"}]`), ErrAnswer, 1, nil},
		"null":           {body(" null\n"), ErrAnswer, 1, nil},
		"the token":      {body(`[{"id":1,"ref":"` + gitlabtest.Token + `"}]`), ErrAnswer, 1, nil},
		"an object":      {body(`{}`), ErrAnswer, 1, nil},
		"negative ID":    {body(`[{"id":-1}]`), ErrAnswer, 1, nil},
		"too large":      {body(`[]` + strings.Repeat(" ", maxAnswer)), ErrAnswer, 1, nil},
	} {
		f, g, waits := fakeGitLab(t)
		f.Before = c.answer
		_, err := g.Runs(t.Context(), "1", time.Now(), "")
		if !errors.Is(err, c.want) || len(f.Requests) != c.asked || !reflect.DeepEqual(append([]time.Duration(nil), *waits...), c.waits) {
			t.Error(name, err, len(f.Requests), *waits)
		}
		if err != nil && (strings.Contains(err.Error(), "EVIL") || strings.Contains(err.Error(), gitlabtest.Token)) {
			t.Error(name, "repeats the answer:", err)
		}
	}
}

// The token goes to one address only.
func TestGitLabFollowsNothing(t *testing.T) {
	other, _, _ := fakeGitLab(t)
	for _, code := range []int{301, 302, 303, 307, 308} {
		f, g, _ := fakeGitLab(t)
		f.Before = func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, other.URL+r.URL.Path, code)
			return true
		}
		if err := g.Check(t.Context()); !errors.Is(err, ErrAnswer) {
			t.Error(code, err)
		}
	}
	f, _, _ := fakeGitLab(t)
	token, _ := NewToken(gitlabtest.Token)
	if err := NewGitLab(f.URL, token, x509.NewCertPool(), anytime).Check(t.Context()); !errors.Is(err, ErrCertificate) {
		t.Error("a certificate of another CA:", err)
	}
	if len(other.Requests)+len(f.Requests) != 0 {
		t.Error("asked:", other.Requests, f.Requests)
	}
}

func all[T any](t *testing.T, read func(string) (Page[T], error)) (list []T) {
	t.Helper()
	for page := ""; ; {
		p, err := read(page)
		if err != nil {
			t.Fatal(err)
		}
		if list = append(list, p.List...); p.Next == "" {
			return list
		}
		page = p.Next
	}
}

// AT-029: every page, once.
func TestGitLabPages(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for n := range 250 {
		f.Project(n+1, fmt.Sprint("group/p", n+1))
		f.Run("1", n+1, "success", now)
		f.Runners = append(f.Runners, gitlabtest.Object{"id": n + 1, "description": "r", "runner_type": "instance_type", "status": "online"})
	}
	f.Jobs["5"] = nil
	for n := range 201 {
		f.Jobs["5"] = append(f.Jobs["5"], gitlabtest.Object{"id": n + 1, "name": "j", "status": "failed"})
	}
	ctx := t.Context()
	if list := all(t, func(p string) (Page[Repository], error) { return g.Repositories(ctx, p) }); len(list) != 250 || list[249].ID != "250" || list[0].Name != "group/p1" || !list[0].Private {
		t.Error(len(list))
	}
	if list := all(t, func(p string) (Page[Run], error) { return g.Runs(ctx, "1", now.Add(-time.Hour), p) }); len(list) != 250 || list[0].ID != "250" || list[249].ID != "1" {
		t.Error(len(list))
	}
	if list := all(t, func(p string) (Page[Job], error) { return g.Jobs(ctx, "1", "5", p) }); len(list) != 201 || list[0].State != Failed {
		t.Error(len(list))
	}
	if list := all(t, func(p string) (Page[Runner], error) { return g.Runners(ctx, "1", p) }); len(list) != 250 || !list[0].Shared || !list[0].Online {
		t.Error(len(list))
	}
	// A page that does not go forward would never end.
	for _, next := range []string{"1", "0", "-3", "x", "https://evil.example"} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("X-Next-Page", next)
			fmt.Fprint(w, "[]")
			return true
		}
		if _, err := g.Runs(ctx, "1", now, ""); !errors.Is(err, ErrAnswer) {
			t.Error(next, err)
		}
	}
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, `[{"id":3},{"id":2}]`); return true }
	if _, err := g.Repositories(ctx, ""); !errors.Is(err, ErrAnswer) {
		t.Error("projects in a wrong order:", err)
	}
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, `[{"id":3}]`); return true }
	if _, err := g.Repositories(ctx, "3"); !errors.Is(err, ErrAnswer) {
		t.Error("the same project again:", err)
	}
	for _, page := range []string{"x", "0", "-1", "1&page=2"} {
		if _, err := g.Runs(ctx, "1", now, page); !errors.Is(err, ErrAnswer) {
			t.Error(page, err)
		}
	}
	if _, err := g.Repositories(ctx, "x"); !errors.Is(err, ErrAnswer) {
		t.Error(err)
	}
}

// AT-003: the words of GitLab in the common ones. A new word is never a success.
func TestGitLabRun(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	f.Project(1, "group/pay")
	now := time.Date(2026, 12, 29, 10, 0, 0, 5e6, time.UTC)
	for word, want := range map[string]State{
		"created": Waiting, "waiting_for_resource": Waiting, "preparing": Waiting, "pending": Waiting, "manual": Waiting, "scheduled": Waiting, "waiting_for_callback": Waiting,
		"running": Running, "canceling": Cancelled, "success": Succeeded, "failed": Failed, "canceled": Cancelled, "skipped": Skipped, "": Unknown, "SUCCESS": Unknown, "succeeded": Unknown, "new\nword": Unknown,
	} {
		f.Run("1", 9, word, now)
		run, err := g.Run(t.Context(), "1", "9")
		if err != nil || run.State != want || strings.Contains(run.Native, "\n") {
			t.Error(word, run, err)
		}
		if jobs, err := g.Jobs(t.Context(), "1", "9", ""); err != nil || len(jobs.List) != 1 || jobs.List[0].State != want || jobs.List[0].Runner != "7" || !jobs.List[0].Finished.IsZero() {
			t.Error(word, jobs, err)
		}
	}
	f.Run("1", 9, "success", now)
	f.Runs["1"][0]["user"] = gitlabtest.Object{"id": 42}
	f.Runs["1"][0]["finished_at"] = now
	want := Run{ID: "9", Repository: "1", Workflow: "1", Branch: "main", Commit: fmt.Sprintf("%040x", 9), Starter: "42", Trigger: "push", State: Succeeded, Native: "success", Created: now.Add(-time.Hour), Updated: now, Finished: now}
	if run, err := g.Run(t.Context(), "1", "9"); err != nil || run != want {
		t.Errorf("%+v %v", run, err)
	}
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
		fmt.Fprint(w, `{"id":10,"status":"success"}`)
		return true
	}
	if _, err := g.Run(t.Context(), "1", "9"); !errors.Is(err, ErrAnswer) {
		t.Error("another run:", err)
	}
	f.Before = nil
	n := len(f.Requests)
	for _, id := range []string{"", "0", "-1", "1/../2", "x", "1?a=b", strings.Repeat("9", 20)} {
		_, a := g.Run(t.Context(), id, "9")
		_, b := g.Run(t.Context(), "1", id)
		_, c := g.Jobs(t.Context(), "1", id, "")
		_, d := g.Runners(t.Context(), id, "")
		_, e := g.Workflows(t.Context(), id, "")
		_, h := g.Protection(t.Context(), id, "main")
		for _, err := range []error{a, b, c, d, e, h} {
			if !errors.Is(err, ErrNotFound) {
				t.Error(id, err)
			}
		}
	}
	if len(f.Requests) != n {
		t.Error("asked for an odd ID:", f.Requests[n:])
	}
}

func TestGitLabWorkflow(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	f.Project(1, "group/pay")
	for config, want := range map[any]string{nil: ".gitlab-ci.yml", "": ".gitlab-ci.yml", "ci/main.yml": "ci/main.yml"} {
		f.Projects[0]["ci_config_path"] = config
		if p, err := g.Workflows(t.Context(), "1", ""); err != nil || len(p.List) != 1 || p.List[0].Path != want || p.Next != "" {
			t.Error(config, p, err)
		}
	}
}

func TestGitLabProtection(t *testing.T) {
	rule := func(name string, force bool, levels ...int) gitlabtest.Object {
		push := []gitlabtest.Object{}
		for _, l := range levels {
			push = append(push, gitlabtest.Object{"access_level": l})
		}
		return gitlabtest.Object{"name": name, "allow_force_push": force, "push_access_levels": push}
	}
	for name, c := range map[string]struct {
		protected bool
		rules     []gitlabtest.Object
		want      Protection
	}{
		"nobody pushes":        {true, []gitlabtest.Object{rule("main", false, 0)}, Protection{Protected: true, RulesKnown: true}},
		"maintainers push":     {true, []gitlabtest.Object{rule("main", false, 40)}, Protection{Protected: true, RulesKnown: true, DirectPushers: true}},
		"force":                {true, []gitlabtest.Object{rule("main", true, 0)}, Protection{Protected: true, RulesKnown: true, ForcePush: true}},
		"another branch":       {true, []gitlabtest.Object{rule("main", false, 0), rule("other", true, 40)}, Protection{Protected: true, RulesKnown: true}},
		"a weaker pattern too": {true, []gitlabtest.Object{rule("main", false, 0), rule("m*n", true, 30)}, Protection{Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true}},
		"no rule fits":         {true, []gitlabtest.Object{rule("other", false, 0)}, Protection{Protected: true}},
		"a rule without words": {true, []gitlabtest.Object{rule("main", true)}, Protection{Protected: true}},
		"not protected":        {false, nil, Protection{RulesKnown: true, ForcePush: true, DirectPushers: true}},
	} {
		f, g, _ := fakeGitLab(t)
		f.Project(1, "group/pay")
		f.Branches["main"], f.Rules = c.protected, c.rules
		c.want.Branch = "main"
		if p, err := g.Protection(t.Context(), "1", "main"); err != nil || p != c.want {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	f, g, _ := fakeGitLab(t)
	f.Project(1, "group/pay")
	f.Branches["release/1"] = true
	for range 100 {
		f.Rules = append(f.Rules, rule("x", false, 0))
	}
	f.Rules = append(f.Rules, rule("release/*", true, 0)) // on the second page
	if p, err := g.Protection(t.Context(), "1", "release/1"); err != nil || !p.ForcePush || p.Branch != "release/1" {
		t.Error(p, err)
	}
	for _, branch := range []string{"", ".", "..", "gone"} {
		if _, err := g.Protection(t.Context(), "1", branch); !errors.Is(err, ErrNotFound) {
			t.Error(branch, err)
		}
	}
	for _, level := range []gitlabtest.Object{{"access_level": 0, "deploy_key_id": 3}, {"access_level": nil, "user_id": 7}, {"access_level": 0, "group_id": 7}, {"access_level": 0, "member_role_id": 7}, {"access_level": nil}, {}} {
		f.Rules[100]["push_access_levels"] = []gitlabtest.Object{level}
		if p, err := g.Protection(t.Context(), "1", "release/1"); err != nil || !p.DirectPushers || !p.RulesKnown {
			t.Error("somebody can push:", level, p, err)
		}
	}
	// Not everybody sees the rules.
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/protected_branches") {
			http.Error(w, "{}", 403)
			return true
		}
		return false
	}
	if p, err := g.Protection(t.Context(), "1", "main"); err != nil || p != (Protection{Branch: "main", Protected: true}) {
		t.Error(p, err)
	}
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/protected_branches") {
			http.Error(w, "{}", 500)
			return true
		}
		return false
	}
	if p, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrUnreachable) || p != (Protection{}) {
		t.Error(p, err)
	}
	for _, body := range []string{`{"name":"other","protected":true}`, `{"name":"main"}`} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
		if _, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrAnswer) {
			t.Error(body, err)
		}
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		rule, branch string
		want         bool
	}{{"main", "main", true}, {"main", "main2", false}, {"*", "x/y", true}, {"m*n", "main", true}, {"m*n", "mn", true}, {"ma*ain", "main", false}, {"release/*", "release/", true}, {"release/*", "releas", false},
		{"*-stable", "a-stable", true}, {"*-stable", "a-stable2", false}, {"a*b*c", "a1b2c", true}, {"a*b*c", "a1c", false}, {"a*b*b", "ab", false}, {"release/*", "feature/x", false}, {"m*n", "xn", false}, {"", "", true}, {"a.c", "abc", false}} {
		if matches(c.rule, c.branch) != c.want {
			t.Error(c)
		}
	}
}

func TestGitLabStops(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.Before = func(http.ResponseWriter, *http.Request) bool { cancel(); return false }
	if err := g.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if n := len(f.Requests); n != 1 {
		t.Error("asked again after it was stopped:", n)
	}
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if err := pause(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if err := pause(t.Context(), time.Millisecond); err != nil {
		t.Error(err)
	}
	f.Close()
	if err := g.Check(t.Context()); !errors.Is(err, ErrUnreachable) {
		t.Error("nobody there:", err)
	}
}

func TestCleanText(t *testing.T) {
	if got := clean("a\x00b\x1b[2J\xff" + strings.Repeat("é", 600)); strings.ContainsAny(got, "\x00\x1b") || strings.Contains(got, "\xff") || len([]rune(got)) != maxText+3 {
		t.Errorf("%q", got)
	}
	if fmt.Sprintf("%v %+v", NewGitLab("https://a.example", hide(gitlabtest.Token), nil, nil), &gitLab{api{token: hide(gitlabtest.Token)}}) == "" || strings.Contains(fmt.Sprintf("%+v", &gitLab{api{token: hide(gitlabtest.Token)}}), "CANARY") {
		t.Error("a connector shows its token")
	}
}

// A stop is told as a stop, also at the last try, and nothing is asked after it.
func TestGitLabStopsAtAnyMoment(t *testing.T) {
	for _, half := range []bool{false, true} {
		f, g, _ := fakeGitLab(t)
		ctx, cancel := context.WithCancel(t.Context())
		n := 0
		f.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if n++; n < tries {
				w.WriteHeader(500)
				return true
			}
			if half {
				fmt.Fprint(w, "{")
				w.(http.Flusher).Flush()
			}
			time.AfterFunc(50*time.Millisecond, cancel)
			<-r.Context().Done()
			return true
		}
		if err := g.Check(ctx); !errors.Is(err, context.Canceled) {
			t.Error("half an answer:", half, err)
		}
	}
	f, g, _ := fakeGitLab(t)
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true }
	g.pause = func(context.Context, time.Duration) error { return context.Canceled }
	if err := g.Check(t.Context()); !errors.Is(err, context.Canceled) || len(f.Requests) != 1 {
		t.Error("while it waited:", err, len(f.Requests))
	}
}

func TestGitLabOddLists(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	f.Project(1, "a/b")
	for _, body := range []string{`[{"name":"x"}]`, `[{"id":-1}]`} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
		_, err1 := g.Jobs(t.Context(), "1", "1", "")
		_, err2 := g.Runners(t.Context(), "1", "")
		_, err3 := g.Repositories(t.Context(), "")
		if !errors.Is(err1, ErrAnswer) || !errors.Is(err2, ErrAnswer) || !errors.Is(err3, ErrAnswer) {
			t.Error(body, err1, err2, err3)
		}
	}
	if text(0) != "" || text(-1) != "" || text(5) != "5" {
		t.Error("an ID that is none")
	}
	f.Requests = nil
	for _, branch := range []string{"", ".", ".."} {
		if _, err := g.Protection(t.Context(), "1", branch); !errors.Is(err, ErrNotFound) || len(f.Requests) != 0 {
			t.Error(branch, err, f.Requests)
		}
	}
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/branches/main") {
			return false
		}
		fmt.Fprint(w, `{"name":"other","protected":true}`)
		return true
	}
	if _, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrAnswer) {
		t.Error("another branch:", err)
	}
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/protected_branches") {
			return false
		}
		w.WriteHeader(404)
		return true
	}
	if p, err := g.Protection(t.Context(), "1", "main"); err != nil || !p.Protected || p.RulesKnown {
		t.Error(p, err)
	}
}

func TestGitLabAsksBeforeEachRequest(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	no := errors.New("no")
	g.may = func() error {
		if len(f.Requests) == 1 {
			return no
		}
		return nil
	}
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true }
	if err := g.Check(t.Context()); !errors.Is(err, no) || len(f.Requests) != 1 {
		t.Error(err, len(f.Requests))
	}
}

func TestGitLabEndlessRules(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	f.Project(1, "a/b")
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/protected_branches") {
			return false
		}
		var n int
		_, _ = fmt.Sscan(r.URL.Query().Get("page"), &n)
		w.Header().Set("X-Next-Page", fmt.Sprint(n+1))
		fmt.Fprint(w, "[]")
		return true
	}
	if _, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrAnswer) || len(f.Requests) != MaxPages+1 {
		t.Error(err, len(f.Requests))
	}
}

// A short page is not the end, and millions of empty things need no memory.
func TestGitLabSizeOfLists(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	f.Project(1, "a/b")
	if p, err := g.Repositories(t.Context(), ""); err != nil || p.Next != "1" {
		t.Error(p, err)
	}
	if p, err := g.Repositories(t.Context(), "1"); err != nil || p.Next != "" || len(p.List) != 0 {
		t.Error(p, err)
	}
	many := "[" + strings.Repeat("{},", maxAnswer/4) + "{}]"
	for name, body := range map[string]string{"list": many, "scopes": `{"active":true,"scopes":` + strings.ReplaceAll(many, "{}", `""`) + `}`, "levels": `[{"name":"x","push_access_levels":` + many + `}]`} {
		f.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/branches/main") {
				return false
			}
			fmt.Fprint(w, body)
			return true
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		var err error
		switch name {
		case "list":
			_, err = g.Runs(t.Context(), "1", time.Now(), "")
		case "scopes":
			err = g.Check(t.Context())
		case "levels":
			_, err = g.Protection(t.Context(), "1", "main")
		}
		runtime.ReadMemStats(&after)
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; !errors.Is(err, ErrAnswer) || used > 100 {
			t.Error(name, err, used, "MB")
		}
	}
}
