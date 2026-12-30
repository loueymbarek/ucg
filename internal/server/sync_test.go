//go:build unix

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/policyfile"
	"guardian/internal/store"
)

// syncRig has one connection with a good token, and a policy that names the project 1.
func syncRig(t *testing.T) (x *rig, o *organisation, run func() store.Check, log *bytes.Buffer) {
	t.Helper()
	x, log = connectionRig(t)
	o = x.s.organisations["org"]
	o.Rules.Pipelines = map[string]policyfile.Pipeline{"main": {CISystem: "gitlab", From: policyfile.Source{Project: "group/pay", Branch: "refs/heads/main"}}}
	x.gitlab.Project(1, "group/pay")
	token, err := connector.NewToken("aaaa-canary-aaaa-aaaa")
	if err != nil {
		t.Fatal(err)
	}
	c := &x.store.connections[0]
	c.Token = o.Tokens.Seal(o.place(*c), token)
	return x, o, func() store.Check {
		x.store.check = store.Check{}
		x.s.syncOne(t.Context(), o, x.store.connections[0])
		return x.store.check
	}, log
}

func TestSyncWithoutTheDatabase(t *testing.T) {
	for broken, want := range map[string]string{"": "working", "SetCopies": "not_reachable", "SetCopies1": "not_reachable", "KeepCopies": "not_reachable", "Copies": "not_reachable", "Connections": "", "Checks": "", "SetCheck": ""} {
		x, _, run, log := syncRig(t)
		x.store.broken = broken
		if c := run(); c.Status != want || c.Copied.IsZero() != (broken != "") || strings.Contains(log.String(), "canary") {
			t.Error(broken, c, log)
		}
		if broken == "SetCheck" && !strings.Contains(log.String(), "cannot save the state") {
			t.Error(log)
		}
	}
	x, o, _, log := syncRig(t)
	x.store.broken = "Connections"
	if list := x.s.due(t.Context(), o); len(list) != 0 || !strings.Contains(log.String(), "cannot read the connections") {
		t.Error(list, log)
	}
}

type panicStore struct{ *brokenStore }

func (panicStore) Checks(context.Context) (map[string]store.Check, error) { panic("canary") }

// A mistake in the copying does not stop the server.
func TestMistakeInACopy(t *testing.T) {
	x, o, run, log := syncRig(t)
	o.Store = panicStore{x.store}
	if c := run(); c.Status != notReachable || !strings.Contains(c.Detail, "mistake") || !strings.Contains(log.String(), "mistake") || strings.Contains(log.String(), "canary") {
		t.Error(c, log)
	}
}

// A large project: fixed limits, and the rest comes later.
func TestLargeProject(t *testing.T) {
	x, _, run, _ := syncRig(t)
	old, now := time.Now().Add(-48*time.Hour), time.Now()
	for n := range maxNewRuns + 5 {
		x.gitlab.Run("1", n+1, "success", old)
	}
	count := func() (runs int) {
		for _, c := range x.store.copies["1"] {
			if c.Kind == copyRun {
				runs++
			}
		}
		return runs
	}
	if c := run(); c.Status != working || !strings.Contains(c.Detail, "200 new runs") || count() != maxNewRuns {
		t.Error(c, count())
	}
	if c := run(); c.Detail != "" || count() != maxNewRuns+5 {
		t.Error(c, count())
	}
	// A known run that must wait stays as it was, with its jobs.
	for n := range maxNewRuns + 5 {
		x.gitlab.Run("1", n+1, "failed", now)
	}
	run()
	states := map[connector.State]int{}
	for _, c := range x.store.copies["1"] {
		var r connector.Run
		if c.Kind == copyRun && json.Unmarshal(c.Data, &r) == nil {
			states[r.State]++
		}
	}
	if states[connector.Failed] != maxNewRuns || states[connector.Succeeded] != 5 {
		t.Error(states)
	}
	for n := range maxRuns {
		x.gitlab.Run("1", n+1000, "success", old)
	}
	if c := run(); !strings.Contains(c.Detail, "more than 1000 runs") {
		t.Error(c)
	}
}

func TestReadAll(t *testing.T) {
	read := func(page string) (connector.Page[int], error) {
		switch page {
		case "":
			return connector.Page[int]{List: []int{1, 2}, Next: "b"}, nil
		case "b":
			return connector.Page[int]{List: []int{2, 3}, Next: "c"}, nil
		}
		return connector.Page[int]{List: []int{3, 1}}, nil
	}
	id := func(n int) string { return fmt.Sprint(n) }
	for most, want := range map[int][]int{2: {1, 2}, 3: {1, 2, 3}, 9: {1, 2, 3}} {
		if list, complete, err := readAll(most, id, read); err != nil || !slices.Equal(list, want) || complete != (most > 2) {
			t.Error(most, list, complete, err)
		}
	}
}

func TestWhatThePolicyNames(t *testing.T) {
	from := func(system, project, branch string) policyfile.Pipeline {
		return policyfile.Pipeline{CISystem: system, From: policyfile.Source{Project: project, Branch: branch}}
	}
	p := &policyfile.Policy{Pipelines: map[string]policyfile.Pipeline{"a": from("g", "1", "refs/heads/main"), "b": from("g", "x/one", "refs/heads/release"), "c": from("g", "2", "refs/tags/v1"), "d": from("other", "3", "refs/heads/main"), "e": from("g", "gone", "main"), "f": from("g", "gone", "x")}}
	all := []connector.Repository{{ID: "1", Name: "x/one", DefaultBranch: "main"}, {ID: "2", Name: "x/two"}, {ID: "3", Name: "x/three"}}
	branches, unknown := watched(p, "g", all)
	if want := "map[1:[main release] 2:[]]"; fmt.Sprint(branches) != want || !slices.Equal(unknown, []string{"gone"}) {
		t.Error(branches, unknown)
	}
}

// When a connection is asked: every 15 minutes, at most once in a minute, never twice at once.
func TestWhenToAsk(t *testing.T) {
	q, now := newSyncs(), time.Now()
	begins := func(id string, at time.Duration) *job {
		_, j := q.begin(t.Context(), "org", id, now.Add(at))
		return j
	}
	a := begins("a", 0)
	if a == nil || begins("a", time.Hour) != nil {
		t.Error("not once at a time")
	}
	q.end(a)
	if begins("a", syncEvery-1) != nil {
		t.Error("too soon")
	}
	q.want("a")
	if begins("a", syncGap-1) != nil {
		t.Error("too soon after a question")
	}
	if a = begins("a", syncGap); a == nil {
		t.Fatal("not when an owner asked")
	}
	q.end(a)
	if a = begins("a", syncGap+syncEvery); a == nil {
		t.Fatal("not after 15 minutes")
	}
	for n := 1; n < syncsAtOnce; n++ {
		if begins(fmt.Sprint(n), 0) == nil {
			t.Error("not", n)
		}
	}
	if begins("one more", 0) != nil {
		t.Error("too many at once")
	}
	if _, j := q.begin(t.Context(), "another organisation", "z", now); j == nil {
		t.Error("one organisation stops another")
	}
	q.end(a)
	ctx, j := q.begin(t.Context(), "org", "one more", now)
	if j == nil || ctx.Err() != nil {
		t.Fatal("not when there is room")
	}
	if q.forget("one more"); ctx.Err() == nil {
		t.Error("goes on after the end")
	}
	q.end(j)
}

// Without one of these, nobody is asked.
func TestWhoIsNotAsked(t *testing.T) {
	for name, change := range map[string]func(*rig, *organisation){
		"no store":     func(_ *rig, o *organisation) { o.Store = nil },
		"no policy":    func(_ *rig, o *organisation) { o.Rules = nil },
		"no key":       func(_ *rig, o *organisation) { o.Tokens = nil },
		"expired":      func(_ *rig, o *organisation) { o.Rules.Expires = time.Now().Add(-time.Second) },
		"removed":      func(x *rig, _ *organisation) { x.store.connections[0].Removed = time.Now() },
		"no connector": func(x *rig, _ *organisation) { x.store.connections[0].Kind = "jenkins" },
	} {
		x, o, _, _ := syncRig(t)
		if len(x.s.due(t.Context(), o)) != 1 {
			t.Fatal("not due")
		}
		if change(x, o); len(x.s.due(t.Context(), o)) != 0 {
			t.Error(name)
		}
	}
	for name, change := range map[string]func(*store.Connection){
		"removed":           func(c *store.Connection) { c.Removed = time.Now() },
		"gone":              func(c *store.Connection) { c.ID = "c2" },
		"another kind":      func(c *store.Connection) { c.Kind = "github" },
		"another address":   func(c *store.Connection) { c.Address = "https://evil.example" },
		"another CI system": func(c *store.Connection) { c.CISystem = "other" },
		"a damaged token":   func(c *store.Connection) { c.Token = []byte("x") },
	} {
		x, o, _, log := syncRig(t)
		c := x.store.connections[0]
		change(&x.store.connections[0])
		if x.s.syncOne(t.Context(), o, c); x.gitlab.Asked("") != 0 || x.store.check.Status != "" || log.Len() != 0 {
			t.Error(name, x.gitlab.Requests, x.store.check, log)
		}
	}
	x, o, _, _ := syncRig(t)
	c := x.store.connections[0]
	if c.Kind = "github"; true { // the seal fits, but the policy says another type
		token, _ := connector.NewToken("aaaa-canary-aaaa-aaaa")
		c.Token = o.Tokens.Seal(o.place(c), token)
	}
	if _, ok := x.s.connect(o, c); ok {
		t.Error("the policy says another type")
	}
}

func TestMeaningOfErrors(t *testing.T) {
	for err, want := range map[error]string{nil: working, connector.ErrToken: tokenRefused, connector.ErrWrites: tokenRefused, connector.ErrForbidden: tokenRefused, connector.ErrBusy: notReachable, connector.ErrAnswer: notReachable, errDisk: notReachable} {
		if status, detail := verdict(err); status != want || (detail == "") != (err == nil) {
			t.Error(err, status, detail)
		}
	}
	for _, err := range []error{context.Canceled, context.DeadlineExceeded} {
		if status, detail := verdict(fmt.Errorf("x: %w", err)); status != notReachable || detail != "it took too long" {
			t.Error(status, detail)
		}
	}
	if roots(policyfile.CISystem{}) != nil {
		t.Error("without a CA, those of this computer are good")
	}
}

// What comes too late is not saved, and is no problem.
func TestLateCopy(t *testing.T) {
	for _, broken := range []string{"late SetCopies", "late SetCopies1", "late KeepCopies", "late SetCheck"} {
		x, _, run, log := syncRig(t)
		if x.store.broken = broken; run().Status != "" || log.Len() != 0 {
			t.Error(broken, x.store.check, log)
		}
	}
	x, o, _, log := syncRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	x.gitlab.Before = func(http.ResponseWriter, *http.Request) bool { cancel(); return false }
	if x.s.syncOne(ctx, o, x.store.connections[0]); x.store.check.Status != "" || log.Len() != 0 {
		t.Error("after the end:", x.store.check, log)
	}
}

// One part that the token may not read is a gap. Any other error keeps the old copy.
func TestPartsOfAProject(t *testing.T) {
	for end, what := range map[string]string{"/projects/1": "the pipeline file", "/branches/main": "the rules of the branch main", "/runners": "the runners", "/pipelines": "the runs"} {
		for code, want := range map[int]string{403: working, 404: working, 429: notReachable, 401: tokenRefused} {
			x, _, run, _ := syncRig(t)
			x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
				if !strings.HasSuffix(r.URL.Path, end) {
					return false
				}
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(code)
				return true
			}
			c := run()
			if c.Status != want || x.store.has("SetCopies1") != (want == working) || strings.Contains(c.Detail, "may not read "+what) != (want == working) {
				t.Error(end, code, c)
			}
		}
	}
}

func TestReadingCopiesWithoutTheDatabase(t *testing.T) {
	for _, broken := range []string{"", "Copies", "Connections", "Member"} {
		for _, path := range []string{"/repositories", "/repositories/1", "/repositories/1/runs"} {
			x, _, _, _ := syncRig(t)
			x.store.broken = broken
			want := 503
			if broken == "" {
				want = 200
			}
			if code, out := x.do(asPerson, "GET", "/api/v1/integrations/c1"+path, ""); code != want {
				t.Error(broken, path, code, out)
			}
		}
	}
	x, _, _, _ := syncRig(t)
	if code, out := x.do(asPerson, "POST", "/api/v1/integrations", `{"name":"a","ci_system":"none","token":"aaaa-canary-aaaa-aaaa"}`, "Sec-Fetch-Site", "same-origin"); code != 400 || !strings.Contains(out, "ci_system must") {
		t.Error(code, out)
	}
}

func TestAsksForTheRightConnection(t *testing.T) {
	x, o, _, _ := syncRig(t)
	c := x.store.connections[0]
	other := c
	other.ID = "c0"
	token, _ := connector.NewToken("aaaa-canary-aaaa-aaaa")
	other.Token = o.Tokens.Seal(o.place(other), token)
	x.store.connections = []store.Connection{other, c}
	if x.s.syncOne(t.Context(), o, c); x.store.check.Connection != "c1" {
		t.Error(x.store.check)
	}
}

// More data than the limit: the newest runs stay, and the copy says that it is not complete.
func TestTooMuchData(t *testing.T) {
	x, _, run, _ := syncRig(t)
	for n := range 60 {
		x.gitlab.Run("1", n+1, "success", time.Now().Add(-48*time.Hour))
		jobs := make([]map[string]any, maxJobs)
		for i := range jobs {
			jobs[i] = map[string]any{"id": i + 1, "name": strings.Repeat("\U0001F600", 300), "status": "success"}
		}
		x.gitlab.Jobs[fmt.Sprint(n+1)] = jobs
	}
	c := run()
	size, newest := 0, false
	for _, one := range x.store.copies["1"] {
		size += len(one.Data)
		newest = newest || one.Kind == copyRun && one.ID == "60"
	}
	if c.Status != working || strings.Count(c.Detail, "too much data") != 1 || size > store.MaxCopies || size < store.MaxCopies/2 || !newest {
		t.Error(c, size, newest)
	}
}

// Findings of the security review.
func TestOneBadProject(t *testing.T) {
	x, o, run, _ := syncRig(t)
	x.gitlab.Project(2, "group/shop")
	o.Rules.Pipelines["two"] = policyfile.Pipeline{CISystem: "gitlab", From: policyfile.Source{Project: "2", Branch: "refs/heads/main"}}
	for bad, code := range map[string]int{"1": 418, "2": 500} {
		x.store.saved = nil
		x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/projects/"+bad) {
				w.WriteHeader(code)
				return true
			}
			return false
		}
		if c := run(); c.Status != notReachable || !c.Copied.IsZero() || !strings.HasPrefix(c.Detail, "project "+bad+": ") || x.store.has("SetCopies"+bad) || !x.store.has("SetCopies"+map[string]string{"1": "2", "2": "1"}[bad]) {
			t.Error(bad, c, x.store.saved)
		}
	}
}

func TestDatabaseTextIsNotShown(t *testing.T) {
	x, _, run, _ := syncRig(t)
	x.store.broken = "SetCopies1"
	if c := run(); c.Status != notReachable || strings.Contains(c.Detail, errDisk.Error()) || !strings.Contains(c.Detail, "could not save") {
		t.Error(c)
	}
}

func TestTimeOfTheTokenBefore(t *testing.T) {
	x, o, _, _ := syncRig(t)
	x.gitlab.Before = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(418); return true }
	for _, since := range []time.Duration{-time.Hour, time.Hour} {
		old := time.Now()
		x.store.connections[0].TokenSince = old.Add(since)
		x.store.check = store.Check{Connection: "c1", Status: working, Checked: old, Copied: old}
		if x.s.syncOne(t.Context(), o, x.store.connections[0]); x.store.check.Copied.IsZero() != (since > 0) || x.store.check.Status != notReachable {
			t.Error(since, x.store.check)
		}
	}
}

func TestTokenThatCannotBeChecked(t *testing.T) {
	const body = `{"name":"a","ci_system":"gitlab","token":"aaaa-canary-aaaa-aaaa"}`
	for code, want := range map[int]int{404: 400, 418: 400, 302: 400, 401: 400, 403: 400, 429: 201} {
		x, _, _, _ := syncRig(t)
		x.gitlab.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(code)
			return true
		}
		_, out := x.do(asPerson, "POST", "/api/v1/integrations", body, "Sec-Fetch-Site", "same-origin")
		if x.store.has("AddConnection") != (want == 201) || strings.Contains(out, "TOKEN_REFUSED") != (want == 400) {
			t.Error(code, out)
		}
	}
	// The sender leaves while GitLab is asked.
	x, o, _, _ := syncRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	x.gitlab.Before = func(http.ResponseWriter, *http.Request) bool { cancel(); return false }
	w := httptest.NewRecorder()
	if _, ok := x.s.tryToken(w, httptest.NewRequest("POST", "/", nil).WithContext(ctx), caller{o: o}, x.store.connections[0]); ok || w.Code != 503 {
		t.Error("saved for nobody", w.Code)
	}
}

func TestStatusBeforeTheFirstCopyAndAfterThePolicy(t *testing.T) {
	x, o, _, _ := syncRig(t)
	if check, ok := x.s.tryToken(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), caller{o: o}, x.store.connections[0]); !ok || check.Status != working || !strings.Contains(check.Detail, "first copy") {
		t.Error(check)
	}
	good := store.Check{Connection: "c1", Status: working, Checked: time.Now()}
	if v := x.s.showConnection(o, x.store.connections[0], known{checks: map[string]store.Check{good.Connection: good}}); v.Status != working {
		t.Error(v)
	}
	o.Rules.Expires = time.Now().Add(-time.Second)
	if v := x.s.showConnection(o, x.store.connections[0], known{checks: map[string]store.Check{good.Connection: good}}); v.Status != policyEnded {
		t.Error(v)
	}
}

// Also when the database did not confirm a new token, the old one is not used any more.
func TestUnsureNewToken(t *testing.T) {
	for _, broken := range []string{"unsure ReplaceToken", ""} {
		x, _, _, _ := syncRig(t)
		ctx, j := x.s.syncs.begin(t.Context(), "org", "c1", time.Now())
		x.store.broken = broken
		x.do(asPerson, "PUT", "/api/v1/integrations/c1/token", `{"token":"aaaa-canary-aaaa-aaaa"}`, "Sec-Fetch-Site", "same-origin")
		if ctx.Err() == nil {
			t.Error(broken, "requests with the old token go on")
		}
		x.s.syncs.end(j)
	}
}

func TestLargeListOfProjects(t *testing.T) {
	x, _, run, _ := syncRig(t)
	long := strings.Repeat("\U0001F600", 255)
	for n := range 4500 {
		x.gitlab.Projects = append(x.gitlab.Projects, map[string]any{"id": n + 2, "path_with_namespace": long, "default_branch": long})
	}
	size := 0
	c := run()
	for _, one := range x.store.copies[""] {
		size += len(one.Data)
	}
	if c.Status != working || !strings.Contains(c.Detail, "list of repositories is too large") || size > store.MaxCopies || size < store.MaxCopies/2 {
		t.Error(c, size)
	}
}
