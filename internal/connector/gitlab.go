package connector

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// gitLab asks a GitLab through its REST API, version 4. It only reads.
type gitLab struct{ api }

// NewGitLab returns a connector for the GitLab at an address. It does not connect. nil
// roots are the CAs of this computer.
func NewGitLab(address string, token Token, roots *x509.CertPool, may func() error) Connector {
	sign := func(h http.Header, t Token) { h.Set("PRIVATE-TOKEN", t.Reveal()) }
	return &gitLab{newAPI(strings.TrimSuffix(address, "/")+"/api/v4/", token, sign, roots, may)}
}

// list reads one page. The next one is a number, and always a higher one.
func (g *gitLab) list(ctx context.Context, path string, q url.Values, page string, into any) (next string, err error) {
	now, err := pageNumber(page)
	if err != nil {
		return "", err
	}
	q.Set("per_page", strconv.Itoa(perPage))
	q.Set("page", strconv.Itoa(now))
	head, err := g.get(ctx, path, q, into)
	if err != nil {
		return "", err
	}
	if next = head.Get("X-Next-Page"); next == "" {
		return "", nil
	}
	if n, err := strconv.Atoi(next); err != nil || n <= now {
		return "", ErrAnswer
	}
	return next, nil
}

// project returns the first part of a path. A name would need more care.
func project(id, rest string) (string, error) {
	if !number.MatchString(id) {
		return "", ErrNotFound
	}
	return "projects/" + id + rest, nil
}

func (g *gitLab) Check(ctx context.Context) error {
	var t struct {
		Active  bool        `json:"active"`
		Revoked bool        `json:"revoked"`
		Scopes  few[string] `json:"scopes"`
	}
	if _, err := g.get(ctx, "personal_access_tokens/self", nil, &t); err != nil {
		return err
	}
	if !t.Active || t.Revoked {
		return ErrToken
	}
	if slices.ContainsFunc(t.Scopes, func(s string) bool { return !strings.HasPrefix(s, "read_") }) {
		return ErrWrites
	}
	if !slices.Contains(t.Scopes, "read_api") {
		return ErrForbidden
	}
	return nil
}

func (g *gitLab) Repositories(ctx context.Context, page string) (p Page[Repository], err error) {
	// By ID and not by page: nothing is missed or doubled when a project is made meanwhile.
	q := url.Values{"membership": {"true"}, "order_by": {"id"}, "sort": {"asc"}, "pagination": {"keyset"}, "per_page": {strconv.Itoa(perPage)}}
	last := int64(0)
	if page != "" {
		if last, err = strconv.ParseInt(page, 10, 64); err != nil {
			return p, ErrAnswer
		}
		q.Set("id_after", page)
	}
	var list few[struct {
		ID         int64  `json:"id"`
		Name       string `json:"path_with_namespace"`
		Branch     string `json:"default_branch"`
		Visibility string `json:"visibility"`
	}]
	if _, err := g.get(ctx, "projects", q, &list); err != nil {
		return p, err
	}
	for _, x := range list {
		if x.ID <= last {
			return Page[Repository]{}, ErrAnswer
		}
		last = x.ID
		p.List = append(p.List, Repository{ID: text(x.ID), Name: clean(x.Name), DefaultBranch: clean(x.Branch), Private: x.Visibility != "public"})
	}
	if len(list) > 0 { // a short page is not always the last one
		p.Next = text(last)
	}
	return p, nil
}

func (g *gitLab) Workflows(ctx context.Context, repository, _ string) (p Page[Workflow], err error) {
	path, err := project(repository, "")
	if err != nil {
		return p, err
	}
	var x struct {
		Config string `json:"ci_config_path"`
	}
	if _, err := g.get(ctx, path, nil, &x); err != nil {
		return p, err
	}
	if x.Config == "" {
		x.Config = ".gitlab-ci.yml"
	}
	p.List = []Workflow{{ID: repository, Repository: repository, Path: clean(x.Config)}} // GitLab has one for each project
	return p, nil
}

type pipeline struct {
	ID       int64     `json:"id"`
	Status   string    `json:"status"`
	Source   string    `json:"source"`
	Ref      string    `json:"ref"`
	SHA      string    `json:"sha"`
	Created  time.Time `json:"created_at"`
	Updated  time.Time `json:"updated_at"`
	Finished time.Time `json:"finished_at"`
	Tag      *bool     `json:"tag"`
	Project  int64     `json:"project_id"`
	User     struct {
		ID int64 `json:"id"`
	} `json:"user"`
}

func (x pipeline) run(repository string) Run {
	return Run{ID: text(x.ID), Repository: repository, Workflow: repository, Branch: clean(x.Ref), Commit: clean(x.SHA), Starter: text(x.User.ID), Trigger: clean(x.Source),
		State: gitLabState(x.Status), Native: clean(x.Status), Created: date(x.Created), Updated: date(x.Updated), Finished: date(x.Finished), Tag: x.Tag != nil && *x.Tag}
}

func (g *gitLab) Runs(ctx context.Context, repository string, since time.Time, page string) (p Page[Run], err error) {
	path, err := project(repository, "/pipelines")
	if err != nil {
		return p, err
	}
	var list few[pipeline]
	q := url.Values{"order_by": {"id"}, "sort": {"desc"}, "updated_after": {since.UTC().Format(time.RFC3339)}}
	if p.Next, err = g.list(ctx, path, q, page, &list); err != nil {
		return p, err
	}
	for _, x := range list {
		if x.ID < 1 {
			return Page[Run]{}, ErrAnswer
		}
		p.List = append(p.List, x.run(repository))
	}
	return p, nil
}

func (g *gitLab) Run(ctx context.Context, repository, id string) (Run, error) {
	path, err := project(repository, "/pipelines/"+id)
	if err != nil || !number.MatchString(id) {
		return Run{}, ErrNotFound
	}
	var x pipeline
	if _, err := g.get(ctx, path, nil, &x); err != nil {
		return Run{}, err
	}
	if text(x.ID) != id || text(x.Project) != repository || x.Tag == nil {
		return Run{}, ErrAnswer
	}
	return x.run(repository), nil
}

func (g *gitLab) Jobs(ctx context.Context, repository, run, page string) (p Page[Job], err error) {
	path, err := project(repository, "/pipelines/"+run+"/jobs")
	if err != nil || !number.MatchString(run) {
		return p, ErrNotFound
	}
	var list few[struct {
		ID       int64     `json:"id"`
		Name     string    `json:"name"`
		Status   string    `json:"status"`
		Started  time.Time `json:"started_at"`
		Finished time.Time `json:"finished_at"`
		Runner   struct {
			ID int64 `json:"id"`
		} `json:"runner"`
	}]
	if p.Next, err = g.list(ctx, path, url.Values{"include_retried": {"true"}}, page, &list); err != nil {
		return p, err
	}
	for _, x := range list {
		if x.ID < 1 {
			return Page[Job]{}, ErrAnswer
		}
		p.List = append(p.List, Job{ID: text(x.ID), Run: run, Name: clean(x.Name), Runner: text(x.Runner.ID), State: gitLabState(x.Status), Native: clean(x.Status), Started: date(x.Started), Finished: date(x.Finished)})
	}
	return p, nil
}

func (g *gitLab) Runners(ctx context.Context, repository, page string) (p Page[Runner], err error) {
	path, err := project(repository, "/runners")
	if err != nil {
		return p, err
	}
	var list few[struct {
		ID          int64  `json:"id"`
		Description string `json:"description"`
		Type        string `json:"runner_type"`
		Status      string `json:"status"`
	}]
	if p.Next, err = g.list(ctx, path, url.Values{}, page, &list); err != nil {
		return p, err
	}
	for _, x := range list {
		if x.ID < 1 {
			return Page[Runner]{}, ErrAnswer
		}
		p.List = append(p.List, Runner{ID: text(x.ID), Name: clean(x.Description), Shared: x.Type != "project_type", Online: x.Status == "online"})
	}
	return p, nil
}

// Protection reads whether a branch is protected, and its rules. Some GitLab versions or roles do not show the rules.
func (g *gitLab) Protection(ctx context.Context, repository, branch string) (p Protection, err error) {
	path, err := project(repository, "/repository/branches/"+url.PathEscape(branch))
	if err != nil {
		return p, err
	}
	if branch == "" || branch == "." || branch == ".." {
		return p, ErrNotFound
	}
	var b struct {
		Name      string `json:"name"`
		Protected *bool  `json:"protected"`
	}
	if _, err := g.get(ctx, path, nil, &b); err != nil {
		return p, err
	}
	if b.Name != branch || b.Protected == nil {
		return p, ErrAnswer
	}
	p = Protection{Branch: clean(branch), Protected: *b.Protected}
	path, _ = project(repository, "/protected_branches")
	page := ""
	for n := 1; ; n++ {
		if n > MaxPages {
			return Protection{}, ErrAnswer
		}
		var list few[struct {
			Name  string `json:"name"`
			Force bool   `json:"allow_force_push"`
			Push  few[struct {
				Level *int   `json:"access_level"`
				User  *int64 `json:"user_id"`
				Group *int64 `json:"group_id"`
				Role  *int64 `json:"member_role_id"`
				Key   *int64 `json:"deploy_key_id"`
			}] `json:"push_access_levels"`
		}]
		if page, err = g.list(ctx, path, url.Values{}, page, &list); errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
			return Protection{Branch: p.Branch, Protected: p.Protected}, nil // the rules are not known
		} else if err != nil {
			return Protection{}, err
		}
		for _, rule := range list {
			if !matches(rule.Name, branch) {
				continue
			}
			p.RulesKnown = p.RulesKnown || len(rule.Push) > 0
			// With more than one rule, GitLab uses the one that allows more.
			p.ForcePush = p.ForcePush || rule.Force
			for _, level := range rule.Push {
				// Only the level 0 alone means "nobody".
				nobody := level.Level != nil && *level.Level == 0 && level.User == nil && level.Group == nil && level.Role == nil && level.Key == nil
				p.DirectPushers = p.DirectPushers || !nobody
			}
		}
		if page == "" {
			break
		}
	}
	if !p.Protected {
		p.RulesKnown, p.ForcePush, p.DirectPushers = true, true, true
	}
	if !p.RulesKnown { // protected, but no rule says so: it was changed meanwhile, or belongs to a group
		return Protection{Branch: p.Branch, Protected: p.Protected}, nil
	}
	return p, nil
}

// matches compares a branch with a rule, where * stands for any text.
func matches(rule, branch string) bool {
	parts := strings.Split(rule, "*")
	if len(parts) == 1 {
		return rule == branch
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(branch) < len(first)+len(last) || !strings.HasPrefix(branch, first) || !strings.HasSuffix(branch, last) {
		return false
	}
	rest := branch[len(first) : len(branch)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		_, after, found := strings.Cut(rest, part)
		if !found {
			return false
		}
		rest = after
	}
	return true
}

func gitLabState(s string) State {
	switch s {
	case "created", "waiting_for_resource", "preparing", "pending", "manual", "scheduled", "waiting_for_callback":
		return Waiting
	case "running":
		return Running
	case "success":
		return Succeeded
	case "failed":
		return Failed
	case "canceled", "canceling": // somebody stopped it, although a job may still clean up
		return Cancelled
	case "skipped":
		return Skipped
	}
	return Unknown
}

var _ fmt.Formatter = Token{} // a connector that is printed does not show its token
