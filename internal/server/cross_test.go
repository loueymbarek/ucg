//go:build unix

package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/gitlabtest"
	"guardian/internal/store"
)

// crossRig is syncRig with a run that GitLab confirms.
func crossRig(t *testing.T) (x *rig, o *organisation, i *store.Identity, log func() string) {
	t.Helper()
	x, o, _, text := syncRig(t)
	o.asking = map[string]*places{"gitlab": newPlaces()}
	x.gitlab.Run("1", 7, "running", time.Now())
	return x, o, &store.Identity{Pipeline: "main", CISystem: "gitlab", Project: "1", Branch: "refs/heads/main", Run: "7"}, func() string { return text.String() }
}

func TestWhatIsNotAsked(t *testing.T) {
	for name, c := range map[string]struct {
		change func(x *rig, o *organisation, i *store.Identity)
		detail string
	}{
		"a name of a project": {func(_ *rig, _ *organisation, i *store.Identity) { i.Project = "group/pay" }, "by its ID"},
		"another type": {func(_ *rig, o *organisation, _ *store.Identity) {
			s := o.Rules.CISystems["gitlab"]
			s.Type = ""
			o.Rules.CISystems["gitlab"] = s
		}, "cannot ask this CI system"},
		"another key of the server": {func(x *rig, _ *organisation, _ *store.Identity) { x.store.connections[0].Token = []byte("x") }, "needs a new token"},
		"no database":               {func(x *rig, _ *organisation, _ *store.Identity) { x.store.broken = "Connections" }, "cannot read its connections"},
	} {
		x, o, i, _ := crossRig(t)
		if got := x.s.cross(t.Context(), o, i, "", time.Time{}); !got.Confirmed {
			t.Fatal(name, got)
		}
		n := x.gitlab.Asked("/")
		c.change(x, o, i)
		if got := x.s.cross(t.Context(), o, i, "", time.Time{}); got.Confirmed || !strings.Contains(got.Detail, c.detail) || x.gitlab.Asked("/") != n {
			t.Error(name, got.Detail, x.gitlab.Asked("/")-n)
		}
	}
	// All places are taken.
	x, o, i, _ := crossRig(t)
	for range crossAtOnce {
		o.asking["gitlab"].first <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if got := x.s.cross(ctx, o, i, "", time.Time{}); got.Confirmed || !strings.Contains(got.Detail, "too many other questions") {
		t.Error(got)
	}
}

// With two connections, the second one is asked only when the first one has no clear answer.
func TestTwoConnections(t *testing.T) {
	for name, c := range map[string]struct {
		change    func(x *rig)
		confirmed bool
		asked     int
	}{
		"both are good":        {func(*rig) {}, true, 1},
		"a clear no":           {func(x *rig) { x.gitlab.Branches["main"] = false }, false, 1},
		"the first has no key": {func(x *rig) { x.store.connections[0].Token = nil }, true, 1},
		"nobody sees the run":  {func(x *rig) { x.gitlab.Runs["1"] = nil }, false, 2},
	} {
		x, o, i, _ := crossRig(t)
		second := x.store.connections[0]
		second.ID = "c2"
		x.store.connections = append(x.store.connections, second)
		token, _ := o.Tokens.Open(o.place(x.store.connections[0]), second.Token)
		x.store.connections[1].Token = o.Tokens.Seal(o.place(second), token)
		c.change(x)
		if got := x.s.cross(t.Context(), o, i, "", time.Time{}); got.Confirmed != c.confirmed || x.gitlab.Asked("/self") != c.asked {
			t.Error(name, got, x.gitlab.Asked("/self"))
		}
	}
}

// A request that is denied anyway, or was answered before, costs the CI system nothing.
func TestRequestsThatNeedNoQuestion(t *testing.T) {
	x, o, i, _ := crossRig(t)
	who, q := asker{id: "ci:main", projects: []string{"pay", "other"}, level: 2, identity: i}, ReleaseRequest{Project: "pay", Environment: "production"}
	ask := func(q ReleaseRequest, idem string) *crossed {
		t.Helper()
		c, err := x.s.crossRequest(t.Context(), o, who, q, idem)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := ask(q, "new"); c == nil || !c.Confirmed {
		t.Fatal(c)
	}
	x.store.releases["r"] = &store.Release{ID: "r", KeyID: "ci:main", IdempotencyKey: "old"}
	if c := ask(q, "old"); c != nil {
		t.Error("a repeated request:", c)
	}
	if c := ask(ReleaseRequest{Project: "other", Environment: "production"}, ""); c != nil {
		t.Error("a project that is not listed:", c)
	}
	if c := ask(ReleaseRequest{Project: "pay", Environment: "nowhere"}, ""); c != nil {
		t.Error("an unknown environment:", c)
	}
	x.store.broken = "Repeated"
	if c, err := x.s.crossRequest(t.Context(), o, who, q, "new"); err == nil || c != nil {
		t.Error("without the database:", c)
	}
	x.store.broken = ""
	x.s.cfg.Now = func() time.Time { return o.Rules.Expires.Add(time.Second) }
	if c := ask(q, ""); c != nil {
		t.Error("an expired policy:", c)
	}
}

// GitLab calls a run "failed" when one job failed, also when somebody cancelled the others. And one that was cancelled can
// run again. The jobs still show it.
func TestCancelledJobs(t *testing.T) {
	x, o, i, _ := crossRig(t)
	asked := time.Now()
	job := func(id int, status string, finished any) gitlabtest.Object {
		return gitlabtest.Object{"id": id, "name": "j", "status": status, "finished_at": finished}
	}
	for name, c := range map[string]struct {
		run  string
		jobs []gitlabtest.Object
		ok   bool
		text string
	}{
		"failed":                    {"failed", []gitlabtest.Object{job(1, "failed", asked), job(2, "failed", asked)}, true, ""},
		"failed and cancelled":      {"failed", []gitlabtest.Object{job(1, "failed", asked), job(2, "canceled", asked.Add(time.Second))}, false, "cancelled"},
		"runs again":                {"running", []gitlabtest.Object{job(3, "running", nil), job(2, "canceled", asked.Add(time.Second))}, false, "cancelled"},
		"is being cancelled":        {"running", []gitlabtest.Object{job(2, "canceling", nil)}, false, "cancelled"},
		"cancelled, without a time": {"failed", []gitlabtest.Object{job(2, "canceled", nil)}, false, "cancelled"},
		"another clock":             {"failed", []gitlabtest.Object{job(2, "canceled", asked.Add(1-crossSkew))}, false, "cancelled"},
		"cancelled long before":     {"running", []gitlabtest.Object{job(2, "canceled", asked.Add(-crossSkew))}, true, ""},
	} {
		x.gitlab.Run("1", 7, c.run, time.Now())
		x.gitlab.Jobs["7"] = c.jobs
		if got := x.s.cross(t.Context(), o, i, "", asked); got.Confirmed != c.ok || got.final == c.ok || !strings.Contains(got.Detail, c.text) {
			t.Error(name, got)
		}
	}
	// UCG does not guess about jobs that it did not read.
	x.gitlab.Run("1", 7, "running", time.Now())
	var many []gitlabtest.Object
	for n := range crossJobs + 1 {
		many = append(many, job(n+1, "success", asked))
	}
	x.gitlab.Jobs["7"] = many
	if got := x.s.cross(t.Context(), o, i, "", asked); got.Confirmed || got.final || !strings.Contains(got.Detail, "too many jobs") {
		t.Error(got)
	}
	if got := x.s.cross(t.Context(), o, i, "", time.Time{}); got.Confirmed || got.final {
		t.Error(got)
	}
}

// How long an answer counts, and when UCG asks again.
func TestAnswersGetOld(t *testing.T) {
	x, o, i, log := crossRig(t)
	rel := &store.Release{ID: "r", Level: 3, Identity: i, CrossCheck: &store.CrossCheck{}}
	now := time.Now()
	yes, no, unclear := crossed{CrossCheck: store.CrossCheck{Confirmed: true, Connection: x.store.connections[0].ID, Time: now}}, crossed{}.not(true, "why"), crossed{}.not(false, "later")
	runs := func() bool {
		x.s.rechecks.mu.Lock()
		defer x.s.rechecks.mu.Unlock()
		return x.s.rechecks.list["r"].running
	}
	for name, c := range map[string]struct {
		answer crossed
		age    time.Duration
		at     bool
		stop   string
		again  bool
	}{
		"new yes":            {yes, crossFresh - 1, true, "", false},
		"old yes":            {yes, crossFresh, false, "", true},
		"yes of the future":  {yes, -time.Second, false, "", true},
		"new no":             {no, crossFresh - 1, false, "why", false},
		"old no":             {no, crossFresh, false, "why", false},
		"new unclear answer": {unclear, crossPause - 1, false, "", false},
		"old unclear answer": {unclear, crossPause, false, "", true},
	} {
		arrived, open := make(chan struct{}, 9), make(chan struct{})
		x.gitlab.Lock()
		x.gitlab.Before = func(_ http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/self") {
				arrived <- struct{}{}
				<-open
			}
			return false
		}
		x.gitlab.Unlock()
		x.s.rechecks.list = map[string]*recheck{"r": {at: now.Add(-c.age), crossed: c.answer}}
		at, _, stop := x.s.confirmed(t.Context(), o, rel, now)
		if (at != nil) != c.at || (stop != "") != (c.stop != "") || !strings.Contains(stop, c.stop) || runs() != c.again {
			t.Error(name, at, stop, runs())
		}
		if c.again {
			<-arrived
			// While one question runs, there is no second one, and no grant.
			if at, _, stop := x.s.confirmed(t.Context(), o, rel, now); at != nil || stop != "" || !runs() {
				t.Error(name, "while it runs:", at, stop)
			}
			close(open)
			for n := 0; runs(); n++ {
				if time.Sleep(5 * time.Millisecond); n > 1000 {
					t.Fatal("it does not end")
				}
			}
			if len(arrived) != 0 {
				t.Error(name, "asked twice")
			}
			if at, _, stop := x.s.confirmed(t.Context(), o, rel, x.s.now()); at == nil || stop != "" {
				t.Error(name, "after the new answer:", at, stop, log())
			}
		}
	}
	// Nothing is kept for ever.
	x.s.rechecks.list = map[string]*recheck{"old": {at: now.Add(-crossFresh)}, "running": {running: true}, "new": {at: now}, "newer": {at: now.Add(time.Minute)}, "no": {at: now.Add(-crossFresh), crossed: no}, "old no": {at: now.Add(-crossKeep), crossed: no}}
	x.s.rechecks.put("r", yes, now)
	if len(x.s.rechecks.list) != 5 || x.s.rechecks.list["old"] != nil || x.s.rechecks.list["old no"] != nil {
		t.Error(x.s.rechecks.list)
	}
}

type panicConnections struct{ *brokenStore }

func (panicConnections) Connections(context.Context) ([]store.Connection, error) { panic("canary") }

// A mistake in UCG stops neither the server nor makes a grant.
func TestMistakeWhileAsking(t *testing.T) {
	x, o, i, log := crossRig(t)
	o.Store = panicConnections{x.store}
	rel := &store.Release{ID: "r", Level: 3, Identity: i, CrossCheck: &store.CrossCheck{}}
	for n := 0; ; n++ {
		at, _, stop := x.s.confirmed(t.Context(), o, rel, x.s.now())
		if at != nil || stop != "" {
			t.Fatal(at, stop)
		}
		x.s.rechecks.mu.Lock()
		done := !x.s.rechecks.list["r"].running
		x.s.rechecks.mu.Unlock()
		if done {
			break
		}
		if time.Sleep(5 * time.Millisecond); n > 1000 {
			t.Fatal("it does not end")
		}
	}
	if strings.Contains(log(), "canary") || !strings.Contains(log(), "a mistake in UCG") {
		t.Error(log())
	}
}

// An answer counts only while the connection is there, with the token that asked.
func TestAnswerOfAConnectionThatIsGone(t *testing.T) {
	for name, change := range map[string]func(x *rig){
		"disconnected":                           func(x *rig) { x.store.connections[0].Removed = time.Now() },
		"another token":                          func(x *rig) { x.store.connections[0].TokenSince = time.Now().Add(time.Minute) },
		"another token, and the clock went back": func(x *rig) { x.store.connections[0].TokenSince = time.Now().Add(-time.Hour) },
		"another one":                            func(x *rig) { x.store.connections[0].ID = "c9" },
		"without database":                       func(x *rig) { x.store.broken = "Connections" },
	} {
		x, o, i, _ := crossRig(t)
		c := x.s.cross(t.Context(), o, i, "", time.Time{})
		if !c.Confirmed || !x.s.still(t.Context(), o, c) {
			t.Fatal(name, c)
		}
		x.gitlab.Lock()
		x.gitlab.Before = func(_ http.ResponseWriter, r *http.Request) bool {
			return strings.HasSuffix(r.URL.Path, "/self") && !sleep()
		}
		x.gitlab.Unlock()
		rel, now := &store.Release{ID: "r", Level: 3, Identity: i, CrossCheck: &store.CrossCheck{}}, x.s.now()
		x.s.rechecks.list = map[string]*recheck{"r": {at: now, crossed: c}}
		if at, _, stop := x.s.confirmed(t.Context(), o, rel, now); at == nil || stop != "" {
			t.Fatal(name, at, stop)
		}
		change(x)
		if x.s.still(t.Context(), o, c) {
			t.Error(name, "the answer still counts")
		}
		if at, _, stop := x.s.confirmed(t.Context(), o, rel, now); at != nil || stop != "" {
			t.Error(name, "a grant with this answer:", at, stop)
		}
	}
}

func sleep() bool { time.Sleep(20 * time.Millisecond); return true }

// New requests cannot take the places of the questions before a grant.
func TestPlacesForTheSecondQuestion(t *testing.T) {
	x, o, i, _ := crossRig(t)
	for range crossAtOnce {
		o.asking["gitlab"].first <- struct{}{}
	}
	if got := x.s.cross(t.Context(), o, i, "", time.Now()); !got.Confirmed {
		t.Error(got)
	}
}

// A pipeline that has too many releases already costs the CI system nothing.
func TestTooManyReleasesAskNothing(t *testing.T) {
	x, o, i, _ := crossRig(t)
	for n := range maxUnfinished {
		id := string(rune('a' + n))
		x.store.releases[id] = &store.Release{ID: id, KeyID: "ci:main", Status: store.StatusPending, Created: x.s.now(), Level: 2}
	}
	n := x.gitlab.Asked("/")
	who, q := asker{id: "ci:main", projects: []string{"pay"}, level: 2, identity: i}, ReleaseRequest{Project: "pay", Environment: "production"}
	if c, err := x.s.crossRequest(t.Context(), o, who, q, ""); !errors.Is(err, errTooMany) || c != nil || x.gitlab.Asked("/") != n {
		t.Error(c, err)
	}
	delete(x.store.releases, "a")
	if c, err := x.s.crossRequest(t.Context(), o, who, q, ""); err != nil || c == nil || !c.Confirmed {
		t.Error(c, err)
	}
	x.store.broken = "Unfinished"
	if c, err := x.s.crossRequest(t.Context(), o, who, q, ""); err == nil || c != nil {
		t.Error("without the database:", c)
	}
}

// Somebody keeps all places busy, so UCG cannot ask about a cancelled run at first. The release waits
// until UCG could ask, also when L2 is enough.
func TestBusyPlacesDoNotHideACancelledRun(t *testing.T) {
	x, o, i, _ := crossRig(t)
	for range crossAtOnce {
		o.asking["gitlab"].first <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	c := x.s.cross(ctx, o, i, "", time.Time{})
	if c.Confirmed || !c.missed || c.Connection != "" {
		t.Fatal(c)
	}
	x.gitlab.Lock()
	x.gitlab.Runs["1"][0]["status"] = "canceled"
	x.gitlab.Unlock()
	now := x.s.now()
	rel := &store.Release{ID: "r", Level: 2, Created: now, Identity: i, CrossCheck: &c.CrossCheck}
	x.s.rechecks.put("r", c, now)
	for n, at := 0, now; ; n++ {
		_, ready, stop := x.s.confirmed(t.Context(), o, rel, at)
		if ready {
			t.Fatal("a grant without an answer")
		}
		if stop != "" {
			return
		}
		if at = now.Add(2 * time.Second); n > 1000 {
			t.Fatal("it does not end")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Where nobody can answer, a release with L2 does not wait for a question.
func TestNobodyToAsk(t *testing.T) {
	x, o, i, _ := crossRig(t)
	if x.s.nobodyToAsk(t.Context(), o, i.CISystem) {
		t.Error("there is a connection")
	}
	if !x.s.nobodyToAsk(t.Context(), o, "jenkins") {
		t.Error("a system that UCG cannot ask")
	}
	x.store.broken = "Connections"
	if x.s.nobodyToAsk(t.Context(), o, i.CISystem) {
		t.Error("UCG does not know the connections")
	}
	x.store.broken = ""
	good := x.store.connections[0]
	x.store.connections[0].CISystem = "another"
	if !x.s.nobodyToAsk(t.Context(), o, i.CISystem) {
		t.Error("a connection to another system")
	}
	x.store.connections[0] = good
	x.store.connections[0].Removed = time.Now()
	if !x.s.nobodyToAsk(t.Context(), o, i.CISystem) {
		t.Error("a connection that was removed")
	}
	x.store.connections[0] = good
	o.Rules.CISystems = nil
	if !x.s.nobodyToAsk(t.Context(), o, i.CISystem) {
		t.Error("the policy does not have the system")
	}
}
