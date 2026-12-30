package connector

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// app is a GitHub App with one installation. Its private key says who it is, and brings passes that end after an hour.
type app struct {
	id, installation string
	key              *rsa.PrivateKey
}

// sealedApp is how an App is kept: as one token, because a sealed token is one text.
type sealedApp struct {
	ID           string `json:"app_id"`
	Installation string `json:"installation_id"`
	Key          []byte `json:"key"` // PKCS #1
}

// NewApp checks an App and makes one token of it. key is the file that GitHub gives. The error never repeats a part of it.
func NewApp(id, installation, key string) (Token, error) {
	if !number.MatchString(id) || !number.MatchString(installation) {
		return Token{}, errors.New("app_id and installation_id are numbers; GitHub shows them on the page of the App, and in the address of its installation")
	}
	wrong := errors.New("private_key must be the whole file with the private key of the App, that GitHub made")
	key = strings.TrimSpace(key)
	block, rest := pem.Decode([]byte(key))
	if block == nil || len(rest) > 0 || !strings.HasPrefix(key, "-----BEGIN ") {
		return Token{}, wrong
	}
	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		other, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
		if k, _ = other.(*rsa.PrivateKey); k == nil {
			return Token{}, wrong
		}
	}
	if k.N.BitLen() < 2048 {
		return Token{}, errors.New("the private key must have at least 2048 bits")
	}
	b, err := json.Marshal(sealedApp{id, installation, x509.MarshalPKCS1PrivateKey(k)})
	if err != nil {
		return Token{}, wrong
	}
	return NewToken(string(b))
}

// openApp returns the App in a token.
func openApp(t Token) (a app, ok bool) {
	var s sealedApp
	if json.Unmarshal([]byte(t.Reveal()), &s) != nil || !number.MatchString(s.ID) || !number.MatchString(s.Installation) {
		return a, false
	}
	key, err := x509.ParsePKCS1PrivateKey(s.Key)
	return app{s.ID, s.Installation, key}, err == nil
}

// statement signs who the App is, for the next minutes.
func (a app) statement(now time.Time) (Token, error) {
	part := base64.RawURLEncoding.EncodeToString
	// The clocks can differ. GitHub allows at most 10 minutes.
	text := part([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + part(fmt.Appendf(nil, `{"iss":"%s","iat":%d,"exp":%d}`, a.id, now.Unix()-60, now.Unix()+480))
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(nil, a.key, crypto.SHA256, sum[:])
	return hide(text + "." + part(signature)), err
}

// gitHub asks GitHub through its REST API. It only reads.
type gitHub struct {
	api   // with a pass of the installation
	asApp api
	app   app
}

// NewGitHub returns a connector for the GitHub at an address, or nil when the token is no App. It does not connect.
func NewGitHub(address string, token Token, roots *x509.CertPool, may func() error) Connector {
	a, ok := openApp(token)
	if !ok {
		return nil
	}
	sign := func(h http.Header, t Token) {
		h.Set("Authorization", "Bearer "+t.Reveal())
		h.Set("Accept", "application/vnd.github+json")
		h.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	g := &gitHub{api: newAPI(strings.TrimSuffix(address, "/")+"/", Token{}, sign, roots, may), app: a}
	g.problem = gitHubProblem
	g.asApp = g.api
	return g
}

// errUnprotected is the answer to a question about the protection of a branch that has none.
var errUnprotected = fmt.Errorf("%w: the branch is not protected", ErrNotFound)

// gitHubProblem knows the two answers whose code alone says too little: "too many requests" comes also as 403, and
// 404 is also the answer about a branch without protection.
func gitHubProblem(code int, h http.Header, body []byte) (time.Duration, error) {
	var m struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &m) // without a text, the code says it
	if code == http.StatusNotFound && m.Message == "Branch not protected" {
		return 0, errUnprotected
	}
	if code != http.StatusForbidden && code != http.StatusTooManyRequests {
		return 0, nil
	}
	if wait := retryAfter(h); wait > 0 {
		return wait, ErrBusy
	}
	if h.Get("X-Ratelimit-Remaining") == "0" {
		reset, _ := strconv.ParseInt(h.Get("X-Ratelimit-Reset"), 10, 64)
		if wait := time.Until(time.Unix(reset, 0)); wait > time.Second {
			return wait, ErrBusy
		}
		return longestWait, ErrBusy
	}
	if code == http.StatusTooManyRequests || strings.Contains(strings.ToLower(m.Message), "rate limit") {
		return longestWait, ErrBusy
	}
	return 0, nil
}

type rights map[string]string

// onlyRead reports whether each right is only to read. A word that UCG does not know is not.
func (r rights) onlyRead() bool {
	for _, right := range r {
		if right != "read" {
			return false
		}
	}
	return true
}

func (g *gitHub) Check(ctx context.Context) error {
	var err error
	if g.asApp.token, err = g.app.statement(time.Now()); err != nil {
		return ErrToken
	}
	// The key opens each installation of the App, so the App itself must not be able to write, too.
	var a struct {
		ID     int64  `json:"id"`
		Rights rights `json:"permissions"`
	}
	if _, err := g.asApp.get(ctx, "app", nil, &a); errors.Is(err, ErrNotFound) {
		return ErrToken
	} else if err != nil {
		return err
	}
	if text(a.ID) != g.app.id || a.Rights == nil {
		return ErrAnswer
	}
	if !a.Rights.onlyRead() {
		return ErrWrites
	}
	return g.enter(ctx)
}

// enter gets a pass that can only read.
func (g *gitHub) enter(ctx context.Context) error {
	g.token = Token{}
	var err error
	if g.asApp.token, err = g.app.statement(time.Now()); err != nil {
		return ErrToken
	}
	path := "app/installations/" + g.app.installation
	var i struct {
		ID        int64  `json:"id"`
		App       int64  `json:"app_id"`
		Suspended any    `json:"suspended_at"`
		Rights    rights `json:"permissions"`
	}
	if _, err := g.asApp.get(ctx, path, nil, &i); errors.Is(err, ErrNotFound) {
		return ErrToken
	} else if err != nil {
		return err
	}
	switch {
	case text(i.ID) != g.app.installation || text(i.App) != g.app.id || i.Rights == nil:
		return ErrAnswer
	case i.Suspended != nil:
		return ErrToken
	case !i.Rights.onlyRead():
		return ErrWrites
	case i.Rights["actions"] == "" || i.Rights["metadata"] == "":
		return ErrForbidden
	}
	ask := rights{"actions": "read", "metadata": "read"}
	if i.Rights["administration"] != "" { // for runners and branch protection
		ask["administration"] = "read"
	}
	body, err := json.Marshal(map[string]rights{"permissions": ask})
	if err != nil {
		return ErrAnswer
	}
	var pass struct {
		Token  string `json:"token"`
		Rights rights `json:"permissions"`
	}
	if _, err := g.asApp.ask(ctx, http.MethodPost, path+"/access_tokens", body, &pass); err != nil {
		return err
	}
	token, err := NewToken(pass.Token)
	if err != nil || pass.Rights == nil {
		return ErrAnswer
	}
	if !pass.Rights.onlyRead() {
		return ErrWrites
	}
	g.token = token
	return nil
}

// get reads one answer with the pass, and gets the pass first when there is none.
func (g *gitHub) get(ctx context.Context, path string, q url.Values, into any) (http.Header, error) {
	if g.token.Reveal() == "" {
		if err := g.enter(ctx); err != nil {
			return nil, err
		}
	}
	return g.api.get(ctx, path, q, into)
}

// list reads one page. The addresses in the answer are not used, only that there is a next page.
func (g *gitHub) list(ctx context.Context, path string, q url.Values, page string, into any) (next string, err error) {
	now, err := pageNumber(page)
	if err != nil {
		return "", err
	}
	q.Set("per_page", strconv.Itoa(perPage))
	q.Set("page", strconv.Itoa(now))
	head, err := g.get(ctx, path, q, into)
	if err != nil || !strings.Contains(head.Get("Link"), `rel="next"`) {
		return "", err
	}
	return strconv.Itoa(now + 1), nil
}

// hub returns the path of a repository by its ID. A name can move to another repository; an ID cannot.
func hub(id, rest string) (string, error) {
	if !number.MatchString(id) {
		return "", ErrNotFound
	}
	return "repositories/" + id + rest, nil
}

func (g *gitHub) Repositories(ctx context.Context, page string) (p Page[Repository], err error) {
	var x struct {
		List *few[struct {
			ID      int64  `json:"id"`
			Name    string `json:"full_name"`
			Branch  string `json:"default_branch"`
			Private *bool  `json:"private"`
		}] `json:"repositories"`
	}
	if p.Next, err = g.list(ctx, "installation/repositories", url.Values{}, page, &x); err != nil {
		return p, err
	}
	if x.List == nil {
		return Page[Repository]{}, ErrAnswer
	}
	for _, r := range *x.List {
		if r.ID < 1 {
			return Page[Repository]{}, ErrAnswer
		}
		p.List = append(p.List, Repository{ID: text(r.ID), Name: clean(r.Name), DefaultBranch: clean(r.Branch), Private: r.Private == nil || *r.Private})
	}
	return p, nil
}

func (g *gitHub) Workflows(ctx context.Context, repository, page string) (p Page[Workflow], err error) {
	path, err := hub(repository, "/actions/workflows")
	if err != nil {
		return p, err
	}
	var x struct {
		List *few[struct {
			ID    int64  `json:"id"`
			Path  string `json:"path"`
			State string `json:"state"`
		}] `json:"workflows"`
	}
	if p.Next, err = g.list(ctx, path, url.Values{}, page, &x); err != nil {
		return p, err
	}
	if x.List == nil {
		return Page[Workflow]{}, ErrAnswer
	}
	for _, w := range *x.List {
		if w.ID < 1 {
			return Page[Workflow]{}, ErrAnswer
		}
		if w.State != "deleted" {
			p.List = append(p.List, Workflow{ID: text(w.ID), Repository: repository, Path: clean(w.Path)})
		}
	}
	return p, nil
}

type identified struct {
	ID int64 `json:"id"`
}

type workflowRun struct {
	ID         int64      `json:"id"`
	Workflow   int64      `json:"workflow_id"`
	Branch     string     `json:"head_branch"`
	SHA        string     `json:"head_sha"`
	Event      string     `json:"event"`
	Status     string     `json:"status"`
	Conclusion string     `json:"conclusion"`
	Created    time.Time  `json:"created_at"`
	Updated    time.Time  `json:"updated_at"`
	First      identified `json:"actor"`
	Again      identified `json:"triggering_actor"` // who started it again
	Repository identified `json:"repository"`
	From       identified `json:"head_repository"`
}

func (x workflowRun) run(repository string) (Run, error) {
	if x.ID < 1 || text(x.Repository.ID) != repository {
		return Run{}, ErrAnswer
	}
	starter := x.Again.ID
	if starter < 1 {
		starter = x.First.ID
	}
	state, native := gitHubState(x.Status, x.Conclusion)
	return Run{ID: text(x.ID), Repository: repository, Workflow: text(x.Workflow), Branch: clean(x.Branch), Commit: clean(x.SHA), Starter: text(starter), Trigger: clean(x.Event),
		State: state, Native: clean(native), Created: date(x.Created), Updated: date(x.Updated), Fork: x.From.ID != x.Repository.ID}, nil
}

// Runs ends with the first page on which every run was made before since. GitHub cannot search for changes.
func (g *gitHub) Runs(ctx context.Context, repository string, since time.Time, page string) (p Page[Run], err error) {
	path, err := hub(repository, "/actions/runs")
	if err != nil {
		return p, err
	}
	var x struct {
		List *few[workflowRun] `json:"workflow_runs"`
	}
	if p.Next, err = g.list(ctx, path, url.Values{"exclude_pull_requests": {"true"}}, page, &x); err != nil {
		return p, err
	}
	if x.List == nil {
		return Page[Run]{}, ErrAnswer
	}
	old := true
	for _, r := range *x.List {
		run, err := r.run(repository)
		if err != nil {
			return Page[Run]{}, err
		}
		old = old && r.Created.Before(since)
		if !r.Updated.Before(since) {
			p.List = append(p.List, run)
		}
	}
	if old {
		p.Next = ""
	}
	return p, nil
}

func (g *gitHub) Run(ctx context.Context, repository, id string) (Run, error) {
	path, err := hub(repository, "/actions/runs/"+id)
	if err != nil || !number.MatchString(id) {
		return Run{}, ErrNotFound
	}
	var x workflowRun
	if _, err := g.get(ctx, path, nil, &x); err != nil {
		return Run{}, err
	}
	if text(x.ID) != id {
		return Run{}, ErrAnswer
	}
	return x.run(repository)
}

func (g *gitHub) Jobs(ctx context.Context, repository, run, page string) (p Page[Job], err error) {
	path, err := hub(repository, "/actions/runs/"+run+"/jobs")
	if err != nil || !number.MatchString(run) {
		return p, ErrNotFound
	}
	var x struct {
		List *few[struct {
			ID         int64     `json:"id"`
			Run        int64     `json:"run_id"`
			Name       string    `json:"name"`
			Status     string    `json:"status"`
			Conclusion string    `json:"conclusion"`
			Started    time.Time `json:"started_at"`
			Finished   time.Time `json:"completed_at"`
			Runner     int64     `json:"runner_id"`
		}] `json:"jobs"`
	}
	// all: also those of the tries before.
	if p.Next, err = g.list(ctx, path, url.Values{"filter": {"all"}}, page, &x); err != nil {
		return p, err
	}
	if x.List == nil {
		return Page[Job]{}, ErrAnswer
	}
	for _, j := range *x.List {
		if j.ID < 1 || text(j.Run) != run {
			return Page[Job]{}, ErrAnswer
		}
		state, native := gitHubState(j.Status, j.Conclusion)
		p.List = append(p.List, Job{ID: text(j.ID), Run: run, Name: clean(j.Name), Runner: text(j.Runner), State: state, Native: clean(native), Started: date(j.Started), Finished: date(j.Finished)})
	}
	return p, nil
}

// Runners lists only those of the repository itself: GitHub shows those of the organisation in another place.
func (g *gitHub) Runners(ctx context.Context, repository, page string) (p Page[Runner], err error) {
	path, err := hub(repository, "/actions/runners")
	if err != nil {
		return p, err
	}
	var x struct {
		List *few[struct {
			ID     int64  `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		}] `json:"runners"`
	}
	if p.Next, err = g.list(ctx, path, url.Values{}, page, &x); err != nil {
		return p, err
	}
	if x.List == nil {
		return Page[Runner]{}, ErrAnswer
	}
	for _, r := range *x.List {
		if r.ID < 1 {
			return Page[Runner]{}, ErrAnswer
		}
		p.List = append(p.List, Runner{ID: text(r.ID), Name: clean(r.Name), Online: r.Status == "online"})
	}
	return p, nil
}

type answer struct {
	Enabled bool `json:"enabled"`
}

type protection struct {
	Admins  answer `json:"enforce_admins"`
	Reviews *struct {
		Number int `json:"required_approving_review_count"`
		Around struct {
			Users few[json.RawMessage] `json:"users"`
			Teams few[json.RawMessage] `json:"teams"`
			Apps  few[json.RawMessage] `json:"apps"`
		} `json:"bypass_pull_request_allowances"`
	} `json:"required_pull_request_reviews"`
}

// Protection joins the two kinds of rules of GitHub: branch protection, and rulesets. GitHub tells only people who can
// change a ruleset who can go around it. So what only a ruleset forbids is not known, and never "nobody can".
func (g *gitHub) Protection(ctx context.Context, repository, branch string) (p Protection, err error) {
	name := url.PathEscape(branch)
	path, err := hub(repository, "/branches/"+name+"/protection")
	if err != nil {
		return p, err
	}
	if branch == "" || branch == "." || branch == ".." {
		return p, ErrNotFound
	}
	var c protection
	_, err = g.get(ctx, path, nil, &c)
	classic, hidden := err == nil, errors.Is(err, ErrForbidden)
	if !classic && !hidden && !errors.Is(err, errUnprotected) {
		return p, err
	}
	pull := false // a ruleset wants a review
	rules, reviews := 0, 0
	path, _ = hub(repository, "/rules/branches/"+name)
	page := ""
	for n := 1; ; n++ {
		if n > MaxPages {
			return p, ErrAnswer
		}
		var list few[struct {
			Type       string `json:"type"`
			Parameters struct {
				Reviews int `json:"required_approving_review_count"`
			} `json:"parameters"`
		}]
		if page, err = g.list(ctx, path, url.Values{}, page, &list); err != nil {
			return p, err
		}
		for _, r := range list {
			rules++
			if r.Type == "pull_request" {
				pull, reviews = true, max(reviews, r.Parameters.Reviews)
			}
		}
		if page == "" {
			break
		}
	}
	p = Protection{Branch: clean(branch), Protected: classic || rules > 0}
	if hidden {
		if !p.Protected {
			return Protection{}, ErrForbidden // "not protected" would be a guess
		}
		return p, nil
	}
	p.ReviewsKnown, p.Reviews = true, reviews
	// By default, administrators go around branch protection.
	noPush := false
	if c.Reviews != nil {
		p.Reviews = max(reviews, c.Reviews.Number)
		around := c.Reviews.Around
		noPush = c.Admins.Enabled && len(around.Users)+len(around.Teams)+len(around.Apps) == 0
	}
	if p.RulesKnown = noPush || !pull; p.RulesKnown {
		// Both kinds of rules can name people who may force-push, and GitHub shows them in neither.
		p.ForcePush, p.DirectPushers = true, !noPush
	}
	return p, nil
}

// gitHubState joins the two words of GitHub: how far a run is, and how it ended.
func gitHubState(status, conclusion string) (State, string) {
	switch status {
	case "queued", "requested", "waiting", "pending":
		return Waiting, status
	case "in_progress":
		return Running, status
	case "completed":
	default:
		return Unknown, status
	}
	switch conclusion {
	case "":
		return Unknown, status
	case "success":
		return Succeeded, conclusion
	case "failure", "timed_out", "startup_failure", "stale":
		return Failed, conclusion
	case "cancelled":
		return Cancelled, conclusion
	case "skipped":
		return Skipped, conclusion
	case "action_required": // a person must allow it first
		return Waiting, conclusion
	}
	return Unknown, conclusion // also "neutral"
}
