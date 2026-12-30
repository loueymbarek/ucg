package connector

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/githubtest"
)

func fakeGitHub(t *testing.T) (*githubtest.GitHub, *gitHub, *[]time.Duration) {
	t.Helper()
	f := githubtest.New(nil)
	t.Cleanup(f.Close)
	token, err := NewApp(githubtest.App, githubtest.Installation, githubtest.Key())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.Certificate())
	g := NewGitHub(f.URL, token, roots, anytime).(*gitHub)
	waits := &[]time.Duration{}
	g.pause = func(ctx context.Context, d time.Duration) error { *waits = append(*waits, d); return ctx.Err() }
	g.asApp.pause = g.pause
	return f, g, waits
}

func TestFormOfAnApp(t *testing.T) {
	pemOf := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	large, _ := rsa.GenerateKey(rand.Reader, 4096)
	good, _ := pem.Decode([]byte(githubtest.Key()))
	k, _ := x509.ParsePKCS1PrivateKey(good.Bytes)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(k)
	for name, c := range map[string]struct {
		app, installation, key string
		ok                     bool
	}{
		"good":            {"1", "2", githubtest.Key(), true},
		"spaces around":   {"1", "2", "\n" + strings.ReplaceAll(githubtest.Key(), "\n", "\r\n") + " \n", true},
		"other form":      {"1", "2", pemOf("PRIVATE KEY", pkcs8), true},
		"4096 bits":       {"1", "2", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(large)), true},
		"small key":       {"1", "2", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(small)), false},
		"public key":      {"1", "2", pemOf("PUBLIC KEY", x509.MarshalPKCS1PublicKey(&k.PublicKey)), false},
		"no PEM":          {"1", "2", "CANARY-key", false},
		"only the start":  {"1", "2", "-----BEGIN CANARY", false},
		"two keys":        {"1", "2", githubtest.Key() + githubtest.Key(), false},
		"text before":     {"1", "2", "CANARY\n" + githubtest.Key(), false},
		"app ID":          {"x", "2", githubtest.Key(), false},
		"app ID is empty": {"", "2", githubtest.Key(), false},
		"installation":    {"1", "../2", githubtest.Key(), false},
		"not positive":    {"1", "0", githubtest.Key(), false},
	} {
		token, err := NewApp(c.app, c.installation, c.key)
		if (err == nil) != c.ok || err != nil && strings.Contains(err.Error(), "CANARY") {
			t.Error(name, err)
		}
		if err != nil {
			continue
		}
		if _, err := NewToken(token.Reveal()); err != nil { // it is kept like each other token
			t.Error(name, err)
		}
		if got := NewGitHub("https://a.example", token, nil, anytime); got == nil || got.(*gitHub).app.id != c.app || got.(*gitHub).app.installation != c.installation {
			t.Error(name, got)
		}
	}
	der := base64.StdEncoding.EncodeToString(good.Bytes)
	for _, s := range []string{`{"app_id":"x","installation_id":"2","key":"` + der + `"}`, `{"app_id":"1","installation_id":"../2","key":"` + der + `"}`, `{"app_id":"1","installation_id":"2","key":"` + der + `","app_id":7}`, "ghp_aaaaaaaaaaaaaaaaaaaa", `{"app_id":"1"}`, `{"app_id":"1","installation_id":"2","key":"!"}`, `{"app_id":"1","installation_id":"2","key":"AAAA"}`, "null"} {
		if NewGitHub("https://a.example", hide(s), nil, anytime) != nil {
			t.Error(s)
		}
	}
}

// UCG takes only an App that cannot write, and asks only for passes that can read.
func TestRightsOfAnApp(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	type o = githubtest.Object
	good := o{"actions": "read", "metadata": "read", "administration": "read"}
	for name, c := range map[string]struct {
		app, installation o
		want              error
		asked             o
	}{
		"good":                      {good, good, nil, good},
		"without administration":    {good, o{"actions": "read", "metadata": "read"}, nil, o{"actions": "read", "metadata": "read"}},
		"can also read other parts": {good, o{"actions": "read", "metadata": "read", "contents": "read"}, nil, o{"actions": "read", "metadata": "read"}},
		"the App can write":         {o{"actions": "read", "metadata": "read", "checks": "write"}, good, ErrWrites, nil},
		"the installation can":      {good, o{"actions": "write", "metadata": "read"}, ErrWrites, nil},
		"admin":                     {good, o{"actions": "read", "metadata": "read", "repository_projects": "admin"}, ErrWrites, nil},
		"a new word":                {good, o{"actions": "read", "metadata": "read", "new": "something"}, ErrWrites, nil},
		"not a word":                {good, o{"actions": "read", "metadata": "read", "new": 7}, ErrAnswer, nil},
		"no runs":                   {good, o{"metadata": "read"}, ErrForbidden, nil},
		"no list":                   {good, o{"actions": "read"}, ErrForbidden, nil},
		"nothing about the App":     {nil, good, ErrAnswer, nil},
	} {
		f.AppRights, f.Rights, f.Asks, g.token = c.app, c.installation, nil, Token{}
		if err := g.Check(t.Context()); !errors.Is(err, c.want) {
			t.Error(name, err)
		}
		if c.asked == nil && len(f.Asks) != 0 || c.asked != nil && (len(f.Asks) != 1 || !reflect.DeepEqual(f.Asks[0], c.asked)) {
			t.Error(name, f.Asks)
		}
	}
	f.AppRights, f.Rights, g.token = good, good, Token{}
	f.Everything = true
	if err := g.Check(t.Context()); !errors.Is(err, ErrWrites) || g.token.Reveal() != "" {
		t.Error("a pass that can write:", err)
	}
	f.Everything = false
	f.Suspended = "2026-01-01T00:00:00Z"
	if err := g.Check(t.Context()); !errors.Is(err, ErrToken) {
		t.Error("suspended:", err)
	}
	f.Suspended = nil
	for name, wrong := range map[string]func(*gitHub){"another App": func(g *gitHub) { g.app.id = "4002" }, "another installation": func(g *gitHub) { g.app.installation = "5002" }} {
		other := *g
		if wrong(&other); !errors.Is(other.Check(t.Context()), ErrToken) {
			t.Error(name)
		}
	}
	// Without Check, a question brings its pass, and only the first one.
	f.Asks = nil
	f.Project(1, "acme/pay")
	for range 2 {
		if p, err := g.Repositories(t.Context(), ""); err != nil || len(p.List) != 1 {
			t.Error(p, err)
		}
	}
	if len(f.Asks) != 1 {
		t.Error(f.Asks)
	}
}

func TestOddPasses(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	rights := `"permissions":{"actions":"read","metadata":"read"}`
	for part, bodies := range map[string][]string{
		"/access_tokens": {`{}`, `null`, `[]`, `{"token":"short",` + rights + `}`, `{"token":"aaaaaaaaaaaaaaaaaaaa"}`, `{"token":"aaaaaaaaaaaaaaaa aaaa",` + rights + `}`},
		"/installations/" + githubtest.Installation: {`{}`, `{"id":5001,"app_id":7,` + rights + `}`, `{"id":7,"app_id":4001,` + rights + `}`, `{"id":5001,"app_id":4001}`},
		"/app": {`{}`, `{"id":7,` + rights + `}`},
	} {
		for _, body := range bodies {
			f.Before = func(w http.ResponseWriter, r *http.Request) bool {
				if !strings.HasSuffix(r.URL.Path, part) {
					return false
				}
				if r.Method == "POST" {
					w.WriteHeader(201)
				}
				fmt.Fprint(w, body)
				return true
			}
			if err := g.Check(t.Context()); !errors.Is(err, ErrAnswer) || g.token.Reveal() != "" {
				t.Error(part, body, err)
			}
		}
	}
}

func TestGitHubLists(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	for i := range 250 {
		f.Project(i+1, fmt.Sprintf("acme/p%d", i+1))
	}
	f.Projects[0]["private"] = false
	list := all(t, func(p string) (Page[Repository], error) { return g.Repositories(t.Context(), p) })
	if len(list) != 250 || list[0] != (Repository{ID: "1", Name: "acme/p1", DefaultBranch: "main"}) || !list[249].Private {
		t.Error(len(list), list[0])
	}
	f.Workflows["1"] = append(f.Workflows["1"], githubtest.Object{"id": 101, "path": ".github/workflows/old.yml", "state": "deleted"}, githubtest.Object{"id": 102, "path": ".github/workflows/test.yml", "state": "disabled_manually"})
	files := all(t, func(p string) (Page[Workflow], error) { return g.Workflows(t.Context(), "1", p) })
	if want := []Workflow{{"100", "1", ".github/workflows/deploy.yml"}, {"102", "1", ".github/workflows/test.yml"}}; !reflect.DeepEqual(files, want) {
		t.Error(files)
	}
	f.Runners = []githubtest.Object{{"id": 7, "name": "r7", "status": "online"}, {"id": 8, "name": "r8", "status": "offline"}}
	runners := all(t, func(p string) (Page[Runner], error) { return g.Runners(t.Context(), "1", p) })
	if want := []Runner{{ID: "7", Name: "r7", Online: true}, {ID: "8", Name: "r8"}}; !reflect.DeepEqual(runners, want) {
		t.Error(runners)
	}
	if f.Asked("evil") != 0 {
		t.Error("followed an address")
	}
}

func TestGitHubRuns(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	f.Project(1, "acme/pay")
	now := time.Now().UTC().Truncate(time.Second)
	for i := range 250 {
		f.Run("1", i+1, "success", now.Add(time.Duration(i-250)*time.Hour))
	}
	runs := all(t, func(p string) (Page[Run], error) { return g.Runs(t.Context(), "1", now.Add(-240*time.Hour), p) })
	if len(runs) != 240 || f.Asked("/actions/runs?") != 3 {
		t.Error(len(runs), f.Requests)
	}
	// It stops when a whole page is too old.
	if runs := all(t, func(p string) (Page[Run], error) { return g.Runs(t.Context(), "1", now.Add(-10*time.Hour), p) }); len(runs) != 10 || f.Asked("/actions/runs?") != 5 {
		t.Error(len(runs), f.Asked("/actions/runs?"))
	}
	want := Run{ID: "250", Repository: "1", Workflow: "100", Branch: "main", Commit: fmt.Sprintf("%040x", 250), Starter: "9", Trigger: "push", State: Succeeded, Native: "success", Created: now.Add(-2 * time.Hour), Updated: now.Add(-time.Hour)}
	if runs[0] != want {
		t.Errorf("%+v", runs[0])
	}
	if run, err := g.Run(t.Context(), "1", "250"); err != nil || run != want { // the same as in the list, so its jobs are not asked again
		t.Error(run, err)
	}
	run := f.Runs["1"][0]
	delete(run, "triggering_actor")
	if run, err := g.Run(t.Context(), "1", "250"); err != nil || run.Starter != "8" {
		t.Error(run, err)
	}
	// A run for the copy of a stranger can have the same name of a branch.
	for _, from := range []any{githubtest.Object{"id": 2}, nil} {
		run["head_repository"] = from
		if run, err := g.Run(t.Context(), "1", "250"); err != nil || !run.Fork {
			t.Error(from, run, err)
		}
	}
	for name, change := range map[string]any{"id": 7, "repository": githubtest.Object{"id": 2}, "updated_at": "never"} {
		old := run[name]
		run[name] = change
		if _, err := g.Run(t.Context(), "1", "250"); name != "id" && !errors.Is(err, ErrAnswer) {
			t.Error(name, err)
		}
		if name == "repository" {
			if _, err := g.Runs(t.Context(), "1", time.Time{}, ""); !errors.Is(err, ErrAnswer) {
				t.Error("a run of another project in the list:", err)
			}
		}
		run[name] = old
	}
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/runs/250") {
			fmt.Fprint(w, `{"id":251,"repository":{"id":1}}`)
			return true
		}
		return false
	}
	if _, err := g.Run(t.Context(), "1", "250"); !errors.Is(err, ErrAnswer) {
		t.Error("another run:", err)
	}
	for _, id := range []string{"", "0", "x", "1/../2"} {
		if _, err := g.Run(t.Context(), "1", id); !errors.Is(err, ErrNotFound) {
			t.Error(id, err)
		}
		if _, err := g.Run(t.Context(), id, "1"); !errors.Is(err, ErrNotFound) {
			t.Error(id, err)
		}
		if _, err := g.Jobs(t.Context(), "1", id, ""); !errors.Is(err, ErrNotFound) {
			t.Error(id, err)
		}
	}
}

// AT-003: the words of GitHub mean the same as those of GitLab, and an unknown one is never a success.
func TestGitHubWords(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	f.Project(1, "acme/pay")
	for word, want := range map[string]State{"queued": Waiting, "requested": Waiting, "waiting": Waiting, "pending": Waiting, "in_progress": Running, "success": Succeeded, "failure": Failed, "timed_out": Failed,
		"startup_failure": Failed, "stale": Failed, "cancelled": Cancelled, "skipped": Skipped, "action_required": Waiting, "neutral": Unknown, "a new word": Unknown, "SUCCESS": Unknown} {
		f.Run("1", 5, word, time.Now())
		run, err := g.Run(t.Context(), "1", "5")
		if err != nil || run.State != want || run.Native != word {
			t.Error(word, run, err)
		}
		if p, err := g.Jobs(t.Context(), "1", "5", ""); err != nil || len(p.List) != 1 || p.List[0].State != want || p.List[0].Native != word || p.List[0].ID != "50" || p.List[0].Runner != "7" || p.List[0].Run != "5" || p.List[0].Started.IsZero() {
			t.Error(word, p, err)
		}
	}
	for _, c := range []struct {
		status, conclusion any
		native             string
	}{{"completed", nil, "completed"}, {"in_progress", "success", "in_progress"}, {"new", "success", "new"}, {nil, "success", ""}} {
		f.Runs["1"][0]["status"], f.Runs["1"][0]["conclusion"] = c.status, c.conclusion
		if run, err := g.Run(t.Context(), "1", "5"); err != nil || run.State == Succeeded || run.Native != c.native {
			t.Error(c, run, err)
		}
	}
	f.Jobs["5"][0]["run_id"] = 6
	if _, err := g.Jobs(t.Context(), "1", "5", ""); !errors.Is(err, ErrAnswer) {
		t.Error("a job of another run:", err)
	}
}

func TestGitHubProtection(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	f.Project(1, "acme/pay")
	type o = githubtest.Object
	on, off := o{"enabled": true}, o{"enabled": false}
	reviews := func(n int, around ...o) o {
		return o{"required_approving_review_count": n, "bypass_pull_request_allowances": o{"users": around, "teams": []o{}, "apps": []o{}}}
	}
	pull := o{"type": "pull_request", "parameters": o{"required_approving_review_count": 2}}
	force := o{"type": "non_fast_forward"}
	for name, c := range map[string]struct {
		classic o
		rules   []o
		want    Protection
	}{
		"nothing": {nil, nil, Protection{Branch: "main", RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true}},
		"strict":  {o{"allow_force_pushes": off, "enforce_admins": on, "required_pull_request_reviews": reviews(2)}, nil, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, ReviewsKnown: true, Reviews: 2}},
		"administrators go around": {o{"allow_force_pushes": off, "enforce_admins": off, "required_pull_request_reviews": reviews(2)}, nil,
			Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true, Reviews: 2}},
		"one person goes around": {o{"allow_force_pushes": off, "enforce_admins": on, "required_pull_request_reviews": reviews(1, o{"id": 3})}, nil,
			Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true, Reviews: 1}},
		"force":               {o{"allow_force_pushes": on, "enforce_admins": on, "required_pull_request_reviews": reviews(1)}, nil, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, ReviewsKnown: true, Reviews: 1}},
		"no reviews":          {o{"allow_force_pushes": off, "enforce_admins": on}, nil, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true}},
		"no word about force": {o{"enforce_admins": on, "required_pull_request_reviews": reviews(1)}, nil, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, ReviewsKnown: true, Reviews: 1}},
		"empty":               {o{}, nil, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true}},
		// GitHub does not tell UCG who can go around the newer rules.
		"new rules":          {nil, []o{pull, force}, Protection{Branch: "main", Protected: true, ReviewsKnown: true, Reviews: 2}},
		"only force":         {nil, []o{force}, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true}},
		"only another rule":  {nil, []o{{"type": "deletion"}}, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, DirectPushers: true, ReviewsKnown: true}},
		"both":               {o{"allow_force_pushes": off, "enforce_admins": on, "required_pull_request_reviews": reviews(1)}, []o{pull}, Protection{Branch: "main", Protected: true, RulesKnown: true, ForcePush: true, ReviewsKnown: true, Reviews: 2}},
		"the old one closes": {o{"allow_force_pushes": off, "enforce_admins": on}, []o{pull}, Protection{Branch: "main", Protected: true, ReviewsKnown: true, Reviews: 2}},
	} {
		delete(f.Classic, "main")
		if c.classic != nil {
			f.Classic["main"] = c.classic
		}
		f.Rules["main"] = c.rules
		if p, err := g.Protection(t.Context(), "1", "main"); err != nil || p != c.want {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	// More than a page of rules.
	delete(f.Classic, "main")
	f.Rules["main"] = nil
	for range 150 {
		f.Rules["main"] = append(f.Rules["main"], o{"type": "deletion"})
	}
	f.Rules["main"] = append(f.Rules["main"], pull)
	if p, err := g.Protection(t.Context(), "1", "main"); err != nil || p.Reviews != 2 {
		t.Error(p, err)
	}
	f.Rules["main"] = nil
	f.Branches = append(f.Branches, "release/1?x")
	f.Classic["release/1?x"] = o{}
	if p, err := g.Protection(t.Context(), "1", "release/1?x"); err != nil || !p.Protected {
		t.Error(p, err)
	}
	for _, b := range []string{"missing", "", ".", ".."} {
		if _, err := g.Protection(t.Context(), "1", b); !errors.Is(err, ErrNotFound) {
			t.Error(b, err)
		}
	}
	// Without the right for the old rules, "no rules" would be a guess.
	delete(f.Rights, "administration")
	g.token = Token{}
	if _, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrForbidden) {
		t.Error(err)
	}
	f.Rules["main"] = []o{pull}
	if p, err := g.Protection(t.Context(), "1", "main"); err != nil || p != (Protection{Branch: "main", Protected: true}) {
		t.Error(p, err)
	}
}

// GitHub says "too many" with 429 or 403, and in different ways when to come back.
func TestGitHubBusy(t *testing.T) {
	f, g, waits := fakeGitHub(t)
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	text := `{"message":"You have exceeded a secondary rate limit. EVIL"}`
	in := func(d time.Duration) string { return strconv.FormatInt(time.Now().Add(d).Unix(), 10) }
	for name, c := range map[string]struct {
		code  int
		head  []string
		body  string
		want  error
		tries int
	}{
		"429 alone":        {429, nil, "", ErrBusy, 3},
		"absurd time":      {403, []string{"Retry-After", "2000000", "X-RateLimit-Remaining", "0"}, "", ErrBusy, 3},
		"429":              {429, []string{"Retry-After", "3"}, "", ErrBusy, 3},
		"403 with a time":  {403, []string{"Retry-After", "3"}, "", ErrBusy, 3},
		"too long":         {403, []string{"Retry-After", "3600"}, "", ErrBusy, 1},
		"used up":          {403, []string{"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", in(20 * time.Second)}, "", ErrBusy, 3},
		"used up for long": {403, []string{"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", in(50 * time.Minute)}, "", ErrBusy, 1},
		"strange time":     {403, []string{"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "x"}, "", ErrBusy, 3},
		"in the past":      {403, []string{"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "5"}, "", ErrBusy, 3},
		"only a text":      {403, nil, text, ErrBusy, 3},
		"may not":          {403, []string{"X-RateLimit-Remaining", "70"}, `{"message":"Resource not accessible by integration"}`, ErrForbidden, 1},
		"moved":            {301, []string{"Location", "https://evil.example"}, "", ErrAnswer, 1},
		"not signed in":    {401, nil, text, ErrToken, 1},
		"broken":           {502, nil, text, ErrUnreachable, 3},
		"no JSON":          {200, nil, "<html>", ErrAnswer, 1},
		"no list":          {200, nil, `{"total_count":0,"repositories":null}`, ErrAnswer, 1},
		"nothing":          {200, nil, `{}`, ErrAnswer, 1},
		"repeats the pass": {200, nil, `{"total_count":0,"repositories":[],"x":"` + githubtest.Pass + `"}`, ErrAnswer, 1},
	} {
		*waits = nil
		asked := 0
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			asked++
			for i := 0; i < len(c.head); i += 2 {
				w.Header().Set(c.head[i], c.head[i+1])
			}
			w.WriteHeader(c.code)
			fmt.Fprint(w, c.body)
			return true
		}
		_, err := g.Repositories(t.Context(), "")
		if !errors.Is(err, c.want) || asked != c.tries || strings.Contains(fmt.Sprint(err), "EVIL") {
			t.Error(name, err, asked)
		}
		for _, d := range *waits {
			if d < time.Second || d > time.Minute || (name == "only a text" || name == "429 alone") && d != time.Minute || name == "used up" && (d < 15*time.Second || d > 25*time.Second) {
				t.Error(name, d)
			}
		}
	}
	for _, page := range []string{"x", "0", "-1"} {
		if _, err := g.Repositories(t.Context(), page); !errors.Is(err, ErrAnswer) {
			t.Error(page, err)
		}
	}
}

func TestGitHubOddLists(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	f.Project(1, "acme/pay")
	bad := githubtest.Object{"id": 0}
	f.Projects = append(f.Projects, bad)
	f.Workflows["1"], f.Runs["1"], f.Jobs["5"], f.Runners = []githubtest.Object{bad}, []githubtest.Object{bad}, []githubtest.Object{bad}, []githubtest.Object{bad}
	for name, read := range map[string]func() error{
		"repositories": func() error { _, err := g.Repositories(t.Context(), ""); return err },
		"workflows":    func() error { _, err := g.Workflows(t.Context(), "1", ""); return err },
		"runs":         func() error { _, err := g.Runs(t.Context(), "1", time.Time{}, ""); return err },
		"jobs":         func() error { _, err := g.Jobs(t.Context(), "1", "5", ""); return err },
		"runners":      func() error { _, err := g.Runners(t.Context(), "1", ""); return err },
	} {
		if err := read(); !errors.Is(err, ErrAnswer) {
			t.Error(name, err)
		}
	}
	for name, read := range map[string]func() error{
		"workflows":  func() error { _, err := g.Workflows(t.Context(), "../1", ""); return err },
		"runs":       func() error { _, err := g.Runs(t.Context(), "x", time.Time{}, ""); return err },
		"jobs":       func() error { _, err := g.Jobs(t.Context(), "x", "5", ""); return err },
		"runners":    func() error { _, err := g.Runners(t.Context(), "", ""); return err },
		"protection": func() error { _, err := g.Protection(t.Context(), "0", "main"); return err },
	} {
		if err := read(); !errors.Is(err, ErrNotFound) {
			t.Error(name, err)
		}
	}
	endless := 0
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/rules/") {
			return false
		}
		endless++
		w.Header().Set("Link", `<x>; rel="next"`)
		fmt.Fprint(w, `[]`)
		return true
	}
	if _, err := g.Protection(t.Context(), "1", "main"); !errors.Is(err, ErrAnswer) || endless != MaxPages {
		t.Error(err, endless)
	}
}

func TestGitHubHasNoList(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	reads := map[string]func() error{
		"workflows":     func() error { _, err := g.Workflows(t.Context(), "1", ""); return err },
		"workflow_runs": func() error { _, err := g.Runs(t.Context(), "1", time.Time{}, ""); return err },
		"jobs":          func() error { _, err := g.Jobs(t.Context(), "1", "5", ""); return err },
		"runners":       func() error { _, err := g.Runners(t.Context(), "1", ""); return err },
	}
	for name, read := range reads {
		for _, body := range []string{`{"total_count":0}`, `{"` + name + `":null}`, `{"` + name + `":[{"id":0,"run_id":5,"repository":{"id":1}}]}`} {
			f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
			if err := read(); !errors.Is(err, ErrAnswer) {
				t.Error(name, body, err)
			}
		}
	}
	// What cannot be an ID or a branch is not asked at all.
	f.Before = nil
	n := len(f.Requests)
	for _, bad := range []string{"", ".", ".."} {
		_, one := g.Run(t.Context(), "1", bad)
		_, two := g.Jobs(t.Context(), "1", bad, "")
		_, three := g.Protection(t.Context(), "1", bad)
		for _, err := range []error{one, two, three} {
			if !errors.Is(err, ErrNotFound) {
				t.Error(bad, err)
			}
		}
	}
	if len(f.Requests) != n {
		t.Error(f.Requests[n:])
	}
	// GitHub does not know the App any more.
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/app" {
			w.WriteHeader(404)
		}
		return r.URL.Path == "/app"
	}
	if err := g.Check(t.Context()); !errors.Is(err, ErrToken) {
		t.Error(err)
	}
}

// A stop is told as a stop, also while GitHub explains a problem.
func TestGitHubStopsDuringAProblem(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	if err := g.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	f.Before = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(403)
		fmt.Fprint(w, `{"message":"`)
		w.(http.Flusher).Flush()
		time.Sleep(100 * time.Millisecond) // UCG has the first part
		cancel()
		<-r.Context().Done()
		return true
	}
	if _, err := g.Repositories(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestGitHubAsksBeforeEachRequest(t *testing.T) {
	f, g, _ := fakeGitHub(t)
	stop := errors.New("stop")
	g.may = func() error { return stop }
	g.asApp.may = g.may
	if err := g.Check(t.Context()); !errors.Is(err, stop) || len(f.Requests) != 0 {
		t.Error(err, f.Requests)
	}
	if s := fmt.Sprintf("%v %+v %#v", g, *g, g.app); strings.Contains(s, "CANARY") || strings.Contains(s, g.app.key.D.String()) {
		t.Error("printed a secret")
	}
}

func signedByGitHub(secret Token, body string) http.Header {
	m := hmac.New(sha256.New, []byte(secret.Reveal()))
	m.Write([]byte(body))
	h := http.Header{}
	h.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	h.Set("X-GitHub-Event", "workflow_run")
	h.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
	return h
}

// The example in the documentation of GitHub.
func TestSignatureOfGitHubFromOutside(t *testing.T) {
	h := http.Header{}
	h.Set("X-Hub-Signature-256", "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")
	e, err := Open(GitHub, h, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Event(hide("It's a Secret to Everybody"), []byte("Hello, World!")); !errors.Is(err, ErrMessage) { // signed, but no JSON
		t.Error(err)
	}
	if _, err := e.Event(hide("It's a Secret to Everybody"), []byte("Hello, World?")); !errors.Is(err, ErrSignature) {
		t.Error(err)
	}
}

func TestMessageOfGitHub(t *testing.T) {
	secret := NewMessageSecret()
	run := `{"action":"completed","workflow_run":{"id":31},"repository":{"id":1}}`
	for body, want := range map[string]Event{
		run: {Kind: "workflow_run", Repository: "1", Run: "31"},
		`{"action":"queued","workflow_job":{"id":9,"run_id":31},"repository":{"id":1}}`: {Kind: "workflow_job", Repository: "1", Run: "31"},
		`{"zen":"a","hook_id":7,"hook":{}}`:                                             {Kind: "other"},
		`{"action":"opened","repository":{"id":1}}`:                                     {Kind: "other"},
	} {
		ev, err := take(GitHub, secret, signedByGitHub(secret, body), body)
		if err != nil || !IsMessageID(ev.ID) || ev.Kind != want.Kind || ev.Repository != want.Repository || ev.Run != want.Run || !ev.Time.IsZero() {
			t.Error(body, ev, err)
		}
	}
	for _, body := range []string{``, `7`, `null`, `[]`, `{"workflow_run":7}`, `{"workflow_run":{"id":0},"repository":{"id":1}}`, `{"workflow_run":{"id":5}}`, `{"workflow_job":{"id":5},"repository":{"id":1}}`, `payload=%7B%7D`} {
		if ev, err := take(GitHub, secret, signedByGitHub(secret, body), body); !errors.Is(err, ErrMessage) || !IsMessageID(ev.ID) || ev.Run != "" {
			t.Error(body, ev, err)
		}
	}
	// What GitHub does not sign changes nothing: the same body is the same message.
	h := signedByGitHub(secret, run)
	first, _ := take(GitHub, secret, h, run)
	h.Set("X-GitHub-Delivery", "another")
	h.Set("X-GitHub-Event", "ping")
	if second, err := take(GitHub, secret, h, run); err != nil || second != first {
		t.Error(first, second, err)
	}
	if other, _ := take(GitHub, secret, signedByGitHub(secret, run+" "), run+" "); other.ID == first.ID {
		t.Error("two messages with one ID")
	}
	good := h.Get("X-Hub-Signature-256")
	for name, value := range map[string][]string{"none": nil, "two": {good, good}, "short": {good[:70]}, "long": {good + "00"}, "SHA-1": {"sha1=" + good[7:]}, "capitals": {"sha256=" + strings.ToUpper(good[7:])}, "empty": {"sha256="}, "another": {"sha256=" + strings.Repeat("0", 64)}} {
		h["X-Hub-Signature-256"] = value
		if _, err := take(GitHub, secret, h, run); !errors.Is(err, ErrSignature) {
			t.Error(name, err)
		}
		if _, err := Open(GitHub, h, time.Now()); name != "another" && !errors.Is(err, ErrSignature) { // before the body is read
			t.Error(name, err)
		}
	}
	if _, err := take(GitHub, NewMessageSecret(), signedByGitHub(secret, run), run); !errors.Is(err, ErrSignature) {
		t.Error("another secret", err)
	}
	if _, err := take(GitHub, Token{}, signedByGitHub(Token{}, run), run); !errors.Is(err, ErrSignature) {
		t.Error("no secret", err)
	}
	if _, err := take(GitLab, secret, signedByGitHub(secret, run), run); !errors.Is(err, ErrSignature) {
		t.Error("GitHub message for GitLab", err)
	}
	if _, err := take("other", secret, signedByGitHub(secret, run), run); !errors.Is(err, ErrSignature) {
		t.Error("unknown kind", err)
	}
}
