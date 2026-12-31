//go:build unix

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"guardian/internal/connector"
	"guardian/internal/store"
)

// Level L3 (ADR-0038): UCG asks the CI system itself about the run of a token, and does not use its
// copies for that. It asks once when the pipeline asks for a release, and again before a grant.

const (
	crossLimit  = 10 * time.Second // for all questions about one run
	crossFresh  = 30 * time.Second // how old an answer may be when a grant is made
	crossKeep   = 15 * time.Minute // how long UCG remembers a clear no; longer than a release waits for its gateway
	crossPause  = 10 * time.Second // before UCG asks again about a release that waits
	crossSkew   = 5 * time.Minute  // how different the clock of the CI system may be
	crossJobs   = 2000             // of one run
	crossAtOnce = 10               // for one CI system of one organisation: new requests, and as many before a grant
)

var errTooMany = errors.New("this pipeline has too many releases that are not finished")

// places are the questions to one CI system that run now. New requests cannot take the places of the releases
// that need a second answer before their grant.
type places struct{ first, again chan struct{} }

func newPlaces() *places {
	return &places{first: make(chan struct{}, crossAtOnce), again: make(chan struct{}, crossAtOnce)}
}

// crossed is the answer of the CI systems about one run.
type crossed struct {
	store.CrossCheck
	since   time.Time // when the connection got the token that asked
	against string    // what differs from the token
	final   bool      // it was a clear answer, and asking again soon will not help
	missed  bool      // UCG could not even ask
	stopped bool      // somebody cancelled the run: no release at any level
}

func (c crossed) not(final bool, detail string) crossed {
	c.Confirmed, c.final, c.Detail = false, final, detail
	return c
}

// cross asks about a run. asked is the time of the release, or zero when UCG asks for the first time: then a job of the
// run must be running, because it is asking for the release. Later, nobody may have cancelled one.
func (s *Server) cross(ctx context.Context, o *organisation, i *store.Identity, commit string, asked time.Time) (c crossed) {
	c.Time = s.now()
	if o.Rules.CISystems[i.CISystem].Reaches() < 3 {
		return c.not(true, "UCG cannot ask this CI system for level L3")
	}
	if !idForm.MatchString(i.Project) {
		return c.not(true, "for level L3, the policy must name the project by its ID")
	}
	list, err := o.Store.Connections(ctx)
	if err != nil {
		s.log(ctx, o, "cannot read the connections", err)
		c.missed = true
		return c.not(false, "UCG cannot read its connections now")
	}
	list = slices.DeleteFunc(list, func(x store.Connection) bool { return !x.Removed.IsZero() || x.CISystem != i.CISystem })
	if len(list) == 0 {
		return c.not(false, "UCG has no connection to this CI system")
	}
	ctx, cancel := context.WithTimeout(ctx, crossLimit)
	defer cancel()
	place := o.asking[i.CISystem].first
	if !asked.IsZero() {
		place = o.asking[i.CISystem].again
	}
	select {
	case place <- struct{}{}:
		defer func() { <-place }()
	case <-ctx.Done():
		c.missed = true
		return c.not(false, "too many other questions to this CI system wait for an answer")
	}
	for n, x := range list {
		c.Connection, c.since = x.ID, x.TokenSince
		ci, ok := s.connect(o, x)
		if !ok {
			c = c.not(false, "the connection needs a new token")
			continue
		}
		end, _ := ctx.Deadline()
		own, cancel := context.WithTimeout(ctx, time.Until(end)/time.Duration(len(list)-n)) // so that one cannot use the time of the others
		c = crossOne(own, c, ci, i, commit, asked)
		cancel()
		if c.Confirmed || c.final {
			break
		}
	}
	return c
}

// nobodyToAsk reports whether UCG surely has no connection to a CI system that could answer.
func (s *Server) nobodyToAsk(ctx context.Context, o *organisation, system string) bool {
	if o.Rules.CISystems[system].Reaches() < 3 {
		return true
	}
	list, err := o.Store.Connections(ctx)
	if err != nil {
		s.log(ctx, o, "cannot read the connections", err)
		return false
	}
	return !slices.ContainsFunc(list, func(x store.Connection) bool { return x.Removed.IsZero() && x.CISystem == system })
}

// still reports whether the connection that gave this answer is there, with the same token. An owner can disconnect it
// while UCG asks, or before the grant.
func (s *Server) still(ctx context.Context, o *organisation, c crossed) bool {
	list, err := o.Store.Connections(ctx)
	if err != nil {
		s.log(ctx, o, "cannot read the connections", err)
		return false
	}
	return slices.ContainsFunc(list, func(x store.Connection) bool {
		return x.ID == c.Connection && x.Removed.IsZero() && x.TokenSince.Equal(c.since)
	})
}

// crossOne asks through one connection.
func crossOne(ctx context.Context, c crossed, ci connector.Connector, i *store.Identity, commit string, asked time.Time) crossed {
	unknown := func(what string, err error) crossed {
		_, detail := verdict(err)
		return c.not(false, what+": "+detail)
	}
	if err := ci.Check(ctx); err != nil { // one that can write is not used
		return unknown("the connection", err)
	}
	run, err := ci.Run(ctx, i.Project, i.Run)
	if err != nil {
		return unknown("the run", err)
	}
	c.Commit = run.Commit
	branch := strings.TrimPrefix(i.Branch, "refs/heads/")
	switch {
	case run.Tag:
		c.against = "it is the run of a tag, not of a branch"
	case run.Fork:
		c.against = "the code of the run is from a copy of the repository"
	case run.Branch != branch:
		c.against = fmt.Sprintf("the branch of the run is %q, not %q", run.Branch, branch)
	case run.Commit == "" || commit != "" && run.Commit != commit:
		c.against = fmt.Sprintf("the commit of the run is %q, not %q", run.Commit, commit)
	}
	if c.against != "" {
		return c.not(true, c.against)
	}
	switch run.State {
	case connector.Cancelled:
		if c.stopped = true; asked.IsZero() {
			c.against = "the run was cancelled"
		}
		return c.not(true, "the run was cancelled")
	case connector.Unknown:
		return c.not(false, "the run: UCG does not understand its state")
	}
	jobs, complete, err := readAll(crossJobs, func(j connector.Job) string { return j.ID }, func(page string) (connector.Page[connector.Job], error) {
		return ci.Jobs(ctx, i.Project, i.Run, page)
	})
	if err != nil {
		return unknown("the jobs of the run", err)
	}
	if asked.IsZero() {
		if !slices.ContainsFunc(jobs, func(j connector.Job) bool { return j.State == connector.Running }) {
			// GitLab says "failed" for a cancelled run in which another job had failed.
			if slices.ContainsFunc(jobs, func(j connector.Job) bool { return j.State == connector.Cancelled }) {
				c.stopped, c.against = true, "the run was cancelled"
				return c.not(true, c.against)
			}
			return c.not(complete, "no job of this run is running now")
		}
	} else {
		// A run that was cancelled can say "failed", because of another job, or run again.
		if slices.ContainsFunc(jobs, func(j connector.Job) bool {
			return j.State == connector.Cancelled && (j.Finished.IsZero() || j.Finished.After(asked.Add(-crossSkew)))
		}) {
			c.stopped = true
			return c.not(true, "a job of the run was cancelled")
		}
		if !complete {
			return c.not(false, "the run has too many jobs")
		}
	}
	p, err := ci.Protection(ctx, i.Project, branch)
	if err != nil {
		return unknown("the rules of the branch", err)
	}
	if !p.Protected {
		return c.not(true, "the branch is not protected")
	}
	c.Confirmed, c.Detail, c.Warnings = true, "", weaknesses(p)
	return c
}

// weaknesses says what a person who approves should know about a protected branch.
func weaknesses(p connector.Protection) (list []string) {
	switch {
	case !p.RulesKnown:
		list = append(list, "the CI system does not say who can push to the branch without a review")
	case p.DirectPushers:
		list = append(list, "somebody can push to the branch without a review")
	}
	if p.RulesKnown && p.ForcePush {
		list = append(list, "somebody can perhaps replace the history of the branch")
	}
	switch {
	case !p.ReviewsKnown:
		list = append(list, "the CI system does not say how many people must review a change")
	case p.Reviews == 0:
		list = append(list, "a change needs no review")
	}
	return list
}

// ---- again, before the grant

// rechecks remembers the last answers. It is not saved: after a restart UCG asks again.
type rechecks struct {
	mu   sync.Mutex
	list map[string]*recheck // by ID of the release
}

type recheck struct {
	running bool
	at      time.Time
	crossed
}

// put saves an answer, and forgets those that nobody can use any more. A slow answer is older than others that
// are here already, and those stay.
func (q *rechecks) put(id string, c crossed, at time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for other, r := range q.list {
		if keep := map[bool]time.Duration{true: crossKeep, false: crossFresh}[r.final]; !r.running && at.Sub(r.at) >= keep {
			delete(q.list, other)
		}
	}
	q.list[id] = &recheck{at: at, crossed: c}
}

// recent also refuses a time in the future: the clock may have gone back.
func (r *recheck) recent(now time.Time, limit time.Duration) bool {
	return !now.Before(r.at) && now.Sub(r.at) < limit
}

// confirmed says whether a release may get its grant now, by what the CI system says about its run. When it is not
// ready, UCG asks in the background: the gateway and other releases do not wait for that. stop says why the release
// must end. A release with level L3 needs a clear yes, and at is its time. For another one only a clear no counts:
// somebody cancelled the run, or it is another one than the token says.
func (s *Server) confirmed(ctx context.Context, o *organisation, rel *Release, now time.Time) (at *time.Time, ready bool, stop string) {
	if rel.Level < 3 && s.nobodyToAsk(ctx, o, rel.Identity.CISystem) {
		return nil, true, ""
	}
	s.rechecks.mu.Lock()
	defer s.rechecks.mu.Unlock()
	if r := s.rechecks.list[rel.ID]; r != nil {
		switch {
		case r.running:
			return nil, false, ""
		case rel.Level < 3 && (r.stopped || r.against != ""):
			return nil, false, "the CI system says that this release must stop: " + r.Detail
		case rel.Level < 3 && !r.missed && r.recent(now, crossFresh):
			return nil, true, ""
		case rel.Level < 3: // too old: ask again
		case r.Confirmed && r.recent(now, crossFresh) && s.still(ctx, o, r.crossed):
			return &r.at, true, ""
		case !r.Confirmed && r.final: // also when somebody starts the run again
			return nil, false, "the CI system does not confirm this release any more: " + r.Detail
		case !r.Confirmed && r.recent(now, crossPause):
			return nil, false, ""
		}
	}
	s.rechecks.list[rel.ID] = &recheck{running: true}
	i, commit, asked := *rel.Identity, rel.CrossCheck.Commit, rel.Created
	if commit == "" {
		commit = rel.Request.Commit
	}
	go func() {
		c := crossed{}.not(false, "a mistake in UCG")
		began := s.now()
		defer func() {
			if p := recover(); p != nil { // without its text, which could have an answer of the CI system
				s.cfg.Log.Error("asking a CI system stopped because of a mistake in UCG", "organisation", o.name, "id", rel.ID, "type", fmt.Sprintf("%T", p))
			}
			s.rechecks.put(rel.ID, c, began)
		}()
		if c = s.cross(context.Background(), o, &i, commit, asked); !c.Confirmed {
			s.cfg.Log.Warn("the CI system did not confirm a release again", "organisation", o.name, "id", rel.ID, "detail", c.Detail)
		}
	}()
	return nil, false, ""
}

// crossRequest asks about a new request, unless it was answered before, or the pipeline or its policy cannot get a release now.
func (s *Server) crossRequest(ctx context.Context, o *organisation, who asker, q ReleaseRequest, idem string) (*crossed, error) {
	if who.identity == nil || o.Rules.Expired(s.now()) || !slices.Contains(o.Rules.Environments[q.Environment].Projects, q.Project) {
		return nil, nil
	}
	if idem != "" {
		if _, err := o.Store.Repeated(ctx, who.id, idem); !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	list, err := o.Store.Unfinished(ctx, who.id, s.now())
	if err != nil {
		return nil, err
	}
	if n := len(slices.DeleteFunc(list, func(r *Release) bool { return late(r, s.now()) })); n >= maxUnfinished {
		return nil, fmt.Errorf("%w: %d", errTooMany, n)
	}
	c := s.cross(ctx, o, who.identity, q.Commit, time.Time{})
	return &c, nil
}
