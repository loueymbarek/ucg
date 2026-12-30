//go:build unix

package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"guardian/internal/connector"
	"guardian/internal/policyfile"
	"guardian/internal/store"
)

const (
	syncEvery   = 15 * time.Minute
	syncGap     = time.Minute // between two copies of one connection, also when an owner asks
	syncLimit   = 10 * time.Minute
	syncWindow  = 30 * 24 * time.Hour // how old a run can be
	checkLimit  = 10 * time.Second    // for a new token, while the owner waits
	syncsAtOnce = 2                   // for each organisation, so that one cannot stop the others

	maxRepositories = 5000
	maxRuns         = 1000 // of one repository
	maxNewRuns      = 200  // of one repository in one copy; each needs a request for its jobs
	maxJobs         = 200  // of one run
	maxRunners      = 500
	maxWorkflows    = 200
)

// The status of a connection.
const (
	notChecked   = "not_checked"
	working      = "working"
	tokenRefused = "token_refused"
	notReachable = "not_reachable"
	needsToken   = "needs_token"
	policyEnded  = "policy_expired"
	removed      = "removed"
)

// The kinds of copies.
const (
	copyRepository = "repository"
	copyWorkflow   = "workflow"
	copyRun        = "run"
	copyJobs       = "jobs" // of one run, with its ID
	copyRunner     = "runner"
	copyProtection = "protection"
)

// syncs remembers which connections are asked now, so that it can stop.
type syncs struct {
	mu   sync.Mutex
	jobs map[string]*job // by ID of the connection
	wake chan struct{}
	busy map[string]int // how many run, by organisation
}

type job struct {
	of    string // whose limit it uses
	began time.Time
	due   time.Time
	pause time.Time          // no messages before
	stop  context.CancelFunc // nil when it does not run
}

func newSyncs() *syncs {
	return &syncs{jobs: map[string]*job{}, wake: make(chan struct{}, 1), busy: map[string]int{}}
}

func (q *syncs) call() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// want asks for a copy soon.
func (q *syncs) want(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if j := q.jobs[id]; j != nil {
		j.due = j.began.Add(syncGap)
	}
	q.call()
}

// forget stops the requests of a connection at once. A connection that still exists begins again.
func (q *syncs) forget(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if j := q.jobs[id]; j != nil {
		if j.stop != nil {
			j.stop()
		}
		delete(q.jobs, id)
	}
	q.call()
}

// begin returns a context when this connection is due.
func (q *syncs) begin(ctx context.Context, of, id string, now time.Time) (context.Context, *job) {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		j = &job{}
		q.jobs[id] = j
	}
	if j.stop != nil || now.Before(j.due) {
		return nil, nil
	}
	if q.busy[of] >= syncsAtOnce {
		return nil, nil // the next one that ends calls
	}
	q.busy[of]++
	j.of, j.began, j.due = of, now, now.Add(syncEvery)
	ctx, j.stop = context.WithTimeout(ctx, syncLimit)
	return ctx, j
}

// beginMessages returns a context when nothing else asks this connection now. A copy handles the messages itself, so
// an old answer never replaces a newer one. Long copies do not use up the limit for messages.
func (q *syncs) beginMessages(ctx context.Context, of, id string, now time.Time) (context.Context, *job) {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if of += "/messages"; j == nil || j.stop != nil || now.Before(j.pause) || q.busy[of] >= syncsAtOnce { // nil: its first copy comes now
		return nil, nil
	}
	q.busy[of]++
	j.of = of
	ctx, j.stop = context.WithTimeout(ctx, messagesWorkLimit)
	return ctx, j
}

// rest stops the work on messages for a while. Otherwise the loop would come back at once, for ever.
func (q *syncs) rest(j *job, until time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	j.pause = until
}

func (q *syncs) end(j *job) {
	q.mu.Lock()
	defer q.mu.Unlock()
	j.stop()
	j.stop = nil
	q.busy[j.of]--
	q.call()
}

// Sync asks the CI systems of all connections, until ctx ends.
func (s *Server) Sync(ctx context.Context) {
	var running sync.WaitGroup
	defer running.Wait()
	for ctx.Err() == nil {
		for _, o := range s.organisations {
			list := s.due(ctx, o)
			var told map[string]bool // those with messages
			if len(list) > 0 {
				var err error
				if told, err = o.Store.ConnectionsWithMessages(ctx, s.now()); err != nil {
					s.cfg.Log.Error("cannot read the messages", "organisation", o.name, "error", err)
				}
			}
			for _, c := range list {
				work := func(ctx context.Context, _ *job) { s.syncOne(ctx, o, c) }
				own, j := s.syncs.begin(ctx, o.name, c.ID, s.now())
				if j == nil && told[c.ID] {
					work = func(ctx context.Context, j *job) {
						if !s.onlyMessages(ctx, o, c) {
							s.syncs.rest(j, s.now().Add(syncGap))
						}
					}
					own, j = s.syncs.beginMessages(ctx, o.name, c.ID, s.now())
				}
				if j == nil {
					continue
				}
				running.Go(func() {
					defer s.syncs.end(j)
					work(own, j)
				})
			}
		}
		select {
		case <-ctx.Done():
		case <-s.syncs.wake:
		case <-time.After(30 * time.Second):
		}
	}
}

// due lists the connections of an organisation that UCG can ask now.
func (s *Server) due(ctx context.Context, o *organisation) []store.Connection {
	if o.Store == nil || o.Rules == nil || o.Tokens == nil || o.Rules.Expired(s.now()) {
		return nil
	}
	list, err := o.Store.Connections(ctx)
	if err != nil {
		s.cfg.Log.Error("cannot read the connections", "organisation", o.name, "error", err)
		return nil
	}
	return slices.DeleteFunc(list, func(c store.Connection) bool { return !c.Removed.IsZero() || !connector.Has(connector.Kind(c.Kind)) })
}

// connect returns the connector of a connection, when its token belongs to what the signed policy says now.
func (s *Server) connect(o *organisation, c store.Connection) (connector.Connector, bool) {
	if o.Rules == nil || o.Tokens == nil {
		return nil, false
	}
	kind, address, err := o.address(c.CISystem)
	if err != nil || address != c.Address || string(kind) != c.Kind {
		return nil, false
	}
	token, err := o.Tokens.Open(o.place(c), c.Token)
	if err != nil {
		return nil, false
	}
	ci := s.cfg.Connector(kind, address, token, roots(o.Rules.CISystems[c.CISystem]), func() error {
		if o.Rules.Expired(s.now()) {
			return errExpired
		}
		return nil
	})
	return ci, ci != nil // nil: the token has not the form for this kind
}

var errExpired = errors.New("the signed policy has expired")

// roots are the CAs for a CI system; nil means those of this computer.
func roots(s policyfile.CISystem) *x509.CertPool {
	if s.CA == "" {
		return nil
	}
	p := x509.NewCertPool()
	p.AppendCertsFromPEM([]byte(s.CA)) // checked when the server started
	return p
}

// verdict is the status that an error means.
func verdict(err error) (status, detail string) {
	switch {
	case err == nil:
		return working, ""
	case errors.Is(err, connector.ErrToken), errors.Is(err, connector.ErrWrites), errors.Is(err, connector.ErrForbidden):
		return tokenRefused, err.Error()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return notReachable, "it took too long"
	}
	for _, known := range []error{connector.ErrNotFound, connector.ErrBusy, connector.ErrUnreachable, connector.ErrCertificate, connector.ErrAnswer, errExpired} {
		if errors.Is(err, known) {
			return notReachable, err.Error()
		}
	}
	return notReachable, "UCG could not save the copy; see the log of the server" // the text could say something about the database
}

// again reads a connection again: after begin, removing it stops the requests.
func (s *Server) again(ctx context.Context, o *organisation, c store.Connection) (store.Connection, bool) {
	list, err := o.Store.Connections(ctx)
	i := slices.IndexFunc(list, func(x store.Connection) bool { return x.ID == c.ID && x.Removed.IsZero() })
	if err != nil || i < 0 {
		return c, false
	}
	return list[i], true
}

// syncOne asks one CI system. Whatever happens here, releases go on.
func (s *Server) syncOne(ctx context.Context, o *organisation, c store.Connection) {
	var copied time.Time
	defer func() {
		if p := recover(); p != nil { // without its text, which could have an answer of the CI system
			s.cfg.Log.Error("a copy stopped because of a mistake in UCG", "organisation", o.name, "connection", c.ID, "type", fmt.Sprintf("%T", p))
			if err := o.Store.SetCheck(context.WithoutCancel(ctx), c.TokenSince, store.Check{Connection: c.ID, Status: notReachable, Detail: "a mistake in UCG; see the log of the server", Checked: s.now(), Copied: copied}); err != nil {
				s.cfg.Log.Error("cannot save the state of a connection", "organisation", o.name, "connection", c.ID, "error", err)
			}
		}
	}()
	c, ok := s.again(ctx, o, c)
	if !ok {
		return
	}
	ci, ok := s.connect(o, c)
	if !ok {
		return // the list shows needs_token
	}
	check := store.Check{Connection: c.ID, Checked: s.now()}
	old, err := o.Store.Checks(ctx)
	if err != nil {
		s.cfg.Log.Error("cannot read the state of a connection", "organisation", o.name, "connection", c.ID, "error", err)
		return
	}
	if !old[c.ID].Checked.Before(c.TokenSince) { // else it was with another token
		copied = old[c.ID].Copied
	}
	check.Copied = copied
	err = ci.Check(ctx)
	if check.Status, check.Detail = verdict(err); err == nil {
		var gaps []string
		gaps, err = s.copy(ctx, o, c, ci)
		if check.Status, check.Detail = verdict(err); err == nil {
			if check.Copied = s.now(); len(gaps) > 0 {
				check.Detail = short("not complete: " + strings.Join(gaps, "; "))
			}
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, store.ErrNotFound) {
		return // disconnected, another token, or the server stops
	}
	if err != nil {
		s.cfg.Log.Warn("cannot copy from a CI system", "organisation", o.name, "connection", c.ID, "status", check.Status, "error", err)
	}
	if err := o.Store.SetCheck(ctx, c.TokenSince, check); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.cfg.Log.Error("cannot save the state of a connection", "organisation", o.name, "connection", c.ID, "error", err)
	}
}

// readAll reads a list to its end, each ID once, but not more than most and not more than 100 pages.
func readAll[T any](most int, id func(T) string, read func(page string) (connector.Page[T], error)) (list []T, complete bool, err error) {
	seen := map[string]bool{}
	page := ""
	for range connector.MaxPages {
		p, err := read(page)
		if err != nil {
			return nil, false, err
		}
		for _, x := range p.List {
			if seen[id(x)] {
				continue
			}
			if len(list) == most {
				return list, false, nil
			}
			seen[id(x)] = true
			list = append(list, x)
		}
		if p.Next == "" {
			return list, true, nil
		}
		page = p.Next
	}
	return list, false, nil
}

func asCopy(kind, id string, v any) store.Copy {
	b, err := json.Marshal(v)
	if err != nil { // the connector lets no such value through
		panic(err)
	}
	return store.Copy{Kind: kind, ID: id, Data: b}
}

// copy reads the CI system and saves what it says. What it could not read completely is in gaps.
func (s *Server) copy(ctx context.Context, o *organisation, c store.Connection, ci connector.Connector) (gaps []string, err error) {
	all, complete, err := readAll(maxRepositories, func(r connector.Repository) string { return r.ID }, func(page string) (connector.Page[connector.Repository], error) { return ci.Repositories(ctx, page) })
	if err != nil {
		return nil, err
	}
	if !complete {
		gaps = append(gaps, "there are more than 5000 repositories")
	}
	copies, room := make([]store.Copy, 0, len(all)), store.MaxCopies
	for _, r := range all {
		x := asCopy(copyRepository, r.ID, r)
		if room -= len(x.Data); room < 0 {
			gaps = append(gaps, "the list of repositories is too large")
			break
		}
		copies = append(copies, x)
	}
	if err := o.Store.SetCopies(ctx, c.ID, c.TokenSince, "", copies); err != nil {
		return nil, err
	}
	wanted, unknown := watched(&o.Rules.Policy, c.CISystem, all)
	for _, name := range unknown {
		gaps = append(gaps, "the token does not show the project "+name+" of the policy")
	}
	ids := slices.Sorted(maps.Keys(wanted))
	if err := o.Store.KeepCopies(ctx, c.ID, c.TokenSince, ids); err != nil {
		return nil, err
	}
	// A problem of one repository does not stop the others. In another order each time, a slow one does not either.
	var problem error
	rand.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	for _, id := range ids {
		s.readMessages(ctx, o, c, ci, false) // so that they do not wait for a long copy
		more, err := s.copyRepository(ctx, o, c, ci, id, wanted[id])
		if errors.Is(err, connector.ErrAnswer) || errors.Is(err, connector.ErrUnreachable) {
			problem = fmt.Errorf("project %s: %w", id, err)
			continue
		}
		if err != nil {
			return nil, err
		}
		gaps = append(gaps, more...)
	}
	return gaps, problem
}

// watched returns the repositories that the policy names for a CI system, with their branches. A
// policy can use the ID or the name. A name always has a slash, so it is never an ID.
func watched(rules *policyfile.Policy, system string, all []connector.Repository) (branches map[string][]string, unknown []string) {
	branches = map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(rules.Pipelines)) {
		p := rules.Pipelines[name]
		if p.CISystem != system {
			continue
		}
		i := slices.IndexFunc(all, func(r connector.Repository) bool { return p.From.Project == r.ID || p.From.Project == r.Name })
		if i < 0 {
			if !slices.Contains(unknown, p.From.Project) {
				unknown = append(unknown, p.From.Project)
			}
			continue
		}
		id := all[i].ID
		if branches[id] == nil && all[i].DefaultBranch != "" {
			branches[id] = []string{all[i].DefaultBranch}
		}
		branch := strings.TrimPrefix(p.From.Branch, "refs/heads/")
		if !strings.HasPrefix(branch, "refs/") && !slices.Contains(branches[id], branch) {
			branches[id] = append(branches[id], branch)
		} else if branches[id] == nil {
			branches[id] = []string{}
		}
	}
	return branches, unknown
}

// copyRepository copies one repository. It saves everything together at the end.
func (s *Server) copyRepository(ctx context.Context, o *organisation, c store.Connection, ci connector.Connector, id string, branches []string) (gaps []string, err error) {
	gap := func(text string) { gaps = append(gaps, "project "+id+": "+text) }
	// skip reports whether a part can be left out: this token may not read it, or it is gone.
	skip := func(err error, what string) bool {
		if errors.Is(err, connector.ErrForbidden) || errors.Is(err, connector.ErrNotFound) {
			gap("the token may not read " + what)
			return true
		}
		return false
	}
	var list []store.Copy
	files, complete, err := readAll(maxWorkflows, func(w connector.Workflow) string { return w.ID }, func(page string) (connector.Page[connector.Workflow], error) { return ci.Workflows(ctx, id, page) })
	if err != nil && !skip(err, "the pipeline files") {
		return nil, err
	}
	if err == nil && !complete {
		gap("there are more than 200 pipeline files")
	}
	for _, w := range files {
		list = append(list, asCopy(copyWorkflow, w.ID, w))
	}
	for i, branch := range branches {
		p, err := ci.Protection(ctx, id, branch)
		if err != nil {
			if skip(err, "the rules of the branch "+branch) {
				continue
			}
			return nil, err
		}
		list = append(list, asCopy(copyProtection, strconv.Itoa(i+1), p))
	}
	runners, complete, err := readAll(maxRunners, func(r connector.Runner) string { return r.ID }, func(page string) (connector.Page[connector.Runner], error) { return ci.Runners(ctx, id, page) })
	if err != nil && !skip(err, "the runners") {
		return nil, err
	}
	if err == nil && !complete {
		gap("there are more than 500 runners")
	}
	for _, r := range runners {
		list = append(list, asCopy(copyRunner, r.ID, r))
	}
	room := store.MaxCopies
	for _, x := range list {
		room -= len(x.Data)
	}
	runs, err := s.copyRuns(ctx, o, c, ci, id, room, gap)
	if err != nil && !skip(err, "the runs") {
		return nil, err
	}
	return gaps, o.Store.SetCopies(ctx, c.ID, c.TokenSince, id, append(list, runs...))
}

// copyRuns returns the runs of a repository with their jobs. It asks only for the jobs of runs that are new or changed.
// room is how many bytes it can return.
func (s *Server) copyRuns(ctx context.Context, o *organisation, c store.Connection, ci connector.Connector, id string, room int, gap func(string)) (list []store.Copy, err error) {
	since := s.now().Add(-syncWindow)
	runs, complete, err := readAll(maxRuns, func(r connector.Run) string { return r.ID }, func(page string) (connector.Page[connector.Run], error) { return ci.Runs(ctx, id, since, page) })
	if err != nil {
		return nil, err
	}
	if !complete {
		gap("there are more than 1000 runs in 30 days")
	}
	before, err := o.Store.Copies(ctx, c.ID, id, "", "", 0)
	if err != nil {
		return nil, err
	}
	saved, jobs := map[string]connector.Run{}, map[string]store.Copy{}
	for _, b := range before {
		switch b.Kind {
		case copyRun:
			var r connector.Run
			if json.Unmarshal(b.Data, &r) == nil {
				saved[b.ID] = r
			}
		case copyJobs:
			jobs[b.ID] = b
		}
	}
	asked, late, hidden := 0, false, false
	add := func(run, jobs store.Copy) {
		if room -= len(run.Data) + len(jobs.Data); room < 0 {
			gap("there is too much data; the oldest runs are missing")
			return
		}
		list = append(list, run, jobs)
	}
	for _, r := range runs {
		if room < 0 {
			break
		}
		kept, there := jobs[r.ID]
		// The jobs of a run that goes on can change without a change of the run.
		goes := (r.State == connector.Waiting || r.State == connector.Running) && s.now().Sub(r.Updated) < 24*time.Hour
		if !there || saved[r.ID] != r || goes {
			if asked++; asked > maxNewRuns {
				if late = true; there {
					add(asCopy(copyRun, r.ID, saved[r.ID]), kept) // as it was
				}
				continue
			}
			found, complete, err := readJobs(ctx, ci, id, r.ID)
			if errors.Is(err, connector.ErrForbidden) || errors.Is(err, connector.ErrNotFound) { // not found: perhaps deleted meanwhile
				if hidden = true; there {
					add(asCopy(copyRun, r.ID, saved[r.ID]), kept)
				}
				continue
			}
			if err != nil {
				return nil, err
			}
			if !complete {
				gap("the run " + r.ID + " has more than 200 jobs")
			}
			kept = asCopy(copyJobs, r.ID, found)
		}
		add(asCopy(copyRun, r.ID, r), kept)
	}
	if hidden {
		gap("the CI system did not show the jobs of some runs, so these are missing or old")
	}
	if late {
		gap("there are more than 200 new runs; the others come with the next copies")
	}
	return list, nil
}
