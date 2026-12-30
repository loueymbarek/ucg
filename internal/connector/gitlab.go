package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	perPage     = 100
	maxAnswer   = 8 << 20
	maxText     = 255 // like in GitLab
	tries       = 3
	longestWait = time.Minute // when the CI system asks to come back later
)

// gitLab asks a GitLab through its REST API, version 4. It only reads.
type gitLab struct {
	base  string
	token Token
	http  *http.Client
	pause func(context.Context, time.Duration) error // replaced by tests
	may   func() error                               // see New
}

// NewGitLab returns a connector for the GitLab at an address. It does not connect. nil
// roots are the CAs of this computer.
func NewGitLab(address string, token Token, roots *x509.CertPool, may func() error) Connector {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	t.MaxResponseHeaderBytes = 64 << 10
	return &gitLab{base: strings.TrimSuffix(address, "/") + "/api/v4/", token: token, pause: pause, may: may,
		// An address in an answer is never followed: the token must not go there.
		http: &http.Client{Timeout: 20 * time.Second, Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// get reads one answer. An error never has the token, or a text of the CI system.
func (g *gitLab) get(ctx context.Context, path string, q url.Values, into any) (http.Header, error) {
	for try := 1; ; try++ {
		head, wait, err := g.once(ctx, path, q, into)
		if err == nil || wait == 0 || try == tries {
			return head, err
		}
		if wait > longestWait {
			return nil, err
		}
		if stopped := g.pause(ctx, wait); stopped != nil {
			return nil, stopped
		}
	}
}

// once returns how long to wait before another try, or 0 when that does not help.
func (g *gitLab) once(ctx context.Context, path string, q url.Values, into any) (http.Header, time.Duration, error) {
	if err := g.may(); err != nil {
		return nil, 0, err
	}
	address := g.base + path
	if len(q) > 0 {
		address += "?" + q.Encode()
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, 0, ErrAnswer
	}
	r.Header.Set("PRIVATE-TOKEN", g.token.Reveal())
	r.Header.Set("User-Agent", "ucg")
	res, err := g.http.Do(r)
	if err != nil {
		var cert *tls.CertificateVerificationError
		switch {
		case ctx.Err() != nil:
			return nil, 0, ctx.Err()
		case errors.As(err, &cert):
			return nil, 0, ErrCertificate
		}
		return nil, time.Second, ErrUnreachable
	}
	defer res.Body.Close()
	switch code := res.StatusCode; {
	case code == http.StatusOK:
	case code == http.StatusUnauthorized:
		return nil, 0, ErrToken
	case code == http.StatusForbidden:
		return nil, 0, ErrForbidden
	case code == http.StatusNotFound:
		return nil, 0, ErrNotFound
	case code == http.StatusTooManyRequests:
		seconds, err := strconv.Atoi(res.Header.Get("Retry-After"))
		if err != nil || seconds < 1 || seconds > 1e6 {
			seconds = 10
		}
		return nil, time.Duration(seconds) * time.Second, ErrBusy
	case code >= 500:
		return nil, time.Second, ErrUnreachable
	default: // also a redirect
		return nil, 0, ErrAnswer
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if err != nil {
		return nil, time.Second, ErrUnreachable
	}
	// "null" is no empty list. An answer that repeats the token would bring it into the database.
	if len(body) > maxAnswer || bytes.Equal(bytes.TrimSpace(body), []byte("null")) || bytes.Contains(body, []byte(g.token.Reveal())) || json.Unmarshal(body, into) != nil {
		return nil, 0, ErrAnswer
	}
	return res.Header, 0, nil
}

// list reads one page. The next one is a number, and always a higher one.
func (g *gitLab) list(ctx context.Context, path string, q url.Values, page string, into any) (next string, err error) {
	now := 1
	if page != "" {
		if now, err = strconv.Atoi(page); err != nil || now < 1 {
			return "", ErrAnswer
		}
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

var number = regexp.MustCompile(`\A[1-9][0-9]{0,18}\z`)

// project returns the first part of a path. A name would need more care.
func project(id, rest string) (string, error) {
	if !number.MatchString(id) {
		return "", ErrNotFound
	}
	return "projects/" + id + rest, nil
}

func text(id int64) string {
	if id < 1 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// few is a list in an answer. More than a page is refused before it needs memory: a small text can
// describe millions of empty things.
type few[T any] []T

func (l *few[T]) UnmarshalJSON(b []byte) error {
	*l = nil
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t == nil {
		return err
	} else if t != json.Delim('[') {
		return ErrAnswer
	}
	for d.More() {
		var x T
		if len(*l) == perPage {
			return ErrAnswer
		}
		if err := d.Decode(&x); err != nil {
			return err
		}
		*l = append(*l, x)
	}
	return nil
}

// date leaves out a time that JSON or a person could not use.
func date(t time.Time) time.Time {
	if t = t.UTC(); t.Year() < 1970 || t.Year() > 9998 {
		return time.Time{}
	}
	return t
}

// clean makes a text of the CI system short and harmless to print.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if r := []rune(s); len(r) > maxText {
		return string(r[:maxText]) + "..."
	}
	return s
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
	User     struct {
		ID int64 `json:"id"`
	} `json:"user"`
}

func (x pipeline) run(repository string) Run {
	return Run{ID: text(x.ID), Repository: repository, Workflow: repository, Branch: clean(x.Ref), Commit: clean(x.SHA), Starter: text(x.User.ID), Trigger: clean(x.Source),
		State: gitLabState(x.Status), Native: clean(x.Status), Created: date(x.Created), Updated: date(x.Updated), Finished: date(x.Finished)}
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
	if text(x.ID) != id {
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
	case "running", "canceling":
		return Running
	case "success":
		return Succeeded
	case "failed":
		return Failed
	case "canceled":
		return Cancelled
	case "skipped":
		return Skipped
	}
	return Unknown
}

var _ fmt.Formatter = Token{} // a connector that is printed does not show its token
