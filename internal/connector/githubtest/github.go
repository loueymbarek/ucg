// Package githubtest is a small GitHub for tests. Its answers have the form of the official API description.
package githubtest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The IDs of the App and its installation, and the pass that the server gives.
const (
	App          = "4001"
	Installation = "5001"
	Pass         = "ghs_CANARY_pass_aaaaaaaaaaaa"
)

// Object is one JSON object of an answer.
type Object = map[string]any

var key = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// Key is the private key of the App, as GitHub gives it.
func Key() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key())}))
}

// GitHub answers from its fields. Lock it to change them.
type GitHub struct {
	*httptest.Server
	sync.Mutex
	AppRights  Object // of the App
	Rights     Object // of the installation
	Suspended  any
	Asks       []Object // the rights that were asked for each pass
	Projects   []Object
	Workflows  map[string][]Object
	Runs       map[string][]Object // by project, the newest first
	Jobs       map[string][]Object // by run
	Runners    []Object
	Classic    map[string]Object   // branch protection, by branch
	Rules      map[string][]Object // rules of rulesets, by branch
	Branches   []string
	Before     func(w http.ResponseWriter, r *http.Request) bool // can answer instead, or wait; true when it answered
	Requests   []string
	Everything bool // each pass can write, whatever was asked
}

func read(names ...string) Object {
	o := Object{}
	for _, n := range names {
		o[n] = "read"
	}
	return o
}

// New starts one. Close it. A nil certificate means one of httptest.
func New(cert *tls.Certificate) *GitHub {
	g := &GitHub{AppRights: read("actions", "metadata", "administration"), Rights: read("actions", "metadata", "administration"), Workflows: map[string][]Object{}, Runs: map[string][]Object{},
		Jobs: map[string][]Object{}, Classic: map[string]Object{}, Rules: map[string][]Object{}, Branches: []string{"main"}}
	g.Server = httptest.NewUnstartedServer(http.HandlerFunc(g.answer))
	if cert != nil {
		g.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	g.StartTLS()
	return g
}

// Asked counts the requests whose path has this text.
func (g *GitHub) Asked(part string) (n int) {
	g.Lock()
	defer g.Unlock()
	for _, r := range g.Requests {
		if strings.Contains(r, part) {
			n++
		}
	}
	return n
}

// Project adds a repository with one workflow.
func (g *GitHub) Project(id int, name string) {
	g.Projects = append(g.Projects, Object{"id": id, "full_name": name, "default_branch": "main", "private": true})
	g.Workflows[strconv.Itoa(id)] = []Object{{"id": id * 100, "name": "deploy", "path": ".github/workflows/deploy.yml", "state": "active"}}
}

// Run adds a run with one job, or changes it. The word is a status, or a conclusion of a run that ended.
func (g *GitHub) Run(project string, id int, word string, updated time.Time) {
	status, conclusion := "completed", any(word)
	if slices.Contains([]string{"queued", "in_progress", "waiting", "requested", "pending"}, word) {
		status, conclusion = word, nil
	}
	n, _ := strconv.Atoi(project)
	run := Object{"id": id, "head_branch": "main", "head_sha": fmt.Sprintf("%040x", id), "event": "push", "status": status, "conclusion": conclusion, "workflow_id": n * 100, "created_at": updated.Add(-time.Hour),
		"updated_at": updated, "actor": Object{"id": 8, "login": "first"}, "triggering_actor": Object{"id": 9, "login": "again"}, "repository": Object{"id": n}, "head_repository": Object{"id": n}, "head_commit": Object{"message": "a text"}}
	list := slices.DeleteFunc(g.Runs[project], func(x Object) bool { return x["id"] == id })
	list = append(list, run)
	slices.SortFunc(list, func(a, b Object) int { return b["id"].(int) - a["id"].(int) })
	g.Runs[project] = list
	g.Jobs[strconv.Itoa(id)] = []Object{{"id": id * 10, "run_id": id, "name": "build", "status": status, "conclusion": conclusion, "started_at": updated.Add(-time.Minute), "completed_at": nil, "runner_id": 7}}
}

// signed checks the token with which an App says who it is.
func signed(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if rsa.VerifyPKCS1v15(&key().PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	head, _ := base64.RawURLEncoding.DecodeString(parts[0])
	body, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var h struct{ Alg, Typ string }
	var c struct {
		Iss      string
		Iat, Exp int64
	}
	if json.Unmarshal(head, &h) != nil || json.Unmarshal(body, &c) != nil {
		return false
	}
	now := time.Now().Unix()
	return h.Alg == "RS256" && c.Iss == App && c.Iat <= now && c.Exp > now && c.Exp <= now+600
}

var path = regexp.MustCompile(`\A/repositories/([0-9]+)(/.*)\z`)

func problem(w http.ResponseWriter, code int, text string) {
	w.WriteHeader(code)
	reply(w, Object{"message": text, "documentation_url": "https://docs.github.com/rest"})
}

func (g *GitHub) answer(w http.ResponseWriter, r *http.Request) {
	g.Lock()
	g.Requests = append(g.Requests, r.Method+" "+r.URL.RequestURI())
	before := g.Before
	g.Unlock()
	if before != nil && before(w, r) {
		return
	}
	g.Lock()
	defer g.Unlock()
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if strings.HasPrefix(r.URL.Path, "/app") {
		g.app(w, r, token)
		return
	}
	if r.Method != "GET" || token != Pass || len(g.Asks) == 0 {
		problem(w, 401, "Bad credentials")
		return
	}
	if r.URL.Path == "/installation/repositories" {
		pages(w, r, "repositories", g.Projects)
		return
	}
	m := path.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || !slices.ContainsFunc(g.Projects, func(p Object) bool { return fmt.Sprint(p["id"]) == m[1] }) {
		problem(w, 404, "Not Found")
		return
	}
	switch rest := m[2]; {
	case rest == "/actions/workflows":
		pages(w, r, "workflows", g.Workflows[m[1]])
	case rest == "/actions/runs":
		pages(w, r, "workflow_runs", g.Runs[m[1]])
	case strings.HasSuffix(rest, "/jobs"):
		if r.URL.Query().Get("filter") != "all" {
			problem(w, 422, "the test wants all jobs")
			return
		}
		pages(w, r, "jobs", g.Jobs[strings.Split(rest, "/")[3]])
	case strings.HasPrefix(rest, "/actions/runs/"):
		for _, run := range g.Runs[m[1]] {
			if fmt.Sprint(run["id"]) == strings.TrimPrefix(rest, "/actions/runs/") {
				reply(w, run)
				return
			}
		}
		problem(w, 404, "Not Found")
	case rest == "/actions/runners":
		if g.Rights["administration"] == nil {
			problem(w, 403, "Resource not accessible by integration")
			return
		}
		pages(w, r, "runners", g.Runners)
	case strings.HasPrefix(rest, "/rules/branches/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(rest, "/rules/branches/"))
		pages(w, r, "", g.Rules[name])
	case strings.HasPrefix(rest, "/branches/") && strings.HasSuffix(rest, "/protection"):
		name, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(rest, "/branches/"), "/protection"))
		switch {
		case g.Rights["administration"] == nil:
			problem(w, 403, "Resource not accessible by integration")
		case !slices.Contains(g.Branches, name):
			problem(w, 404, "Branch not found")
		case g.Classic[name] == nil:
			problem(w, 404, "Branch not protected")
		default:
			reply(w, g.Classic[name])
		}
	default:
		problem(w, 404, "Not Found")
	}
}

func (g *GitHub) app(w http.ResponseWriter, r *http.Request, token string) {
	id, _ := strconv.Atoi(App)
	switch where := r.Method + " " + r.URL.Path; {
	case !signed(token):
		problem(w, 401, "A JSON web token could not be decoded")
	case where == "GET /app":
		reply(w, Object{"id": id, "slug": "ucg", "permissions": g.AppRights})
	case where == "GET /app/installations/"+Installation:
		reply(w, Object{"id": 5001, "app_id": id, "permissions": g.Rights, "suspended_at": g.Suspended, "repository_selection": "selected"})
	case where == "POST /app/installations/"+Installation+"/access_tokens":
		var q struct{ Permissions Object }
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			problem(w, 422, "Validation Failed")
			return
		}
		for name := range q.Permissions {
			if g.Rights[name] == nil {
				problem(w, 422, "The permissions requested are not granted to this installation.")
				return
			}
		}
		g.Asks = append(g.Asks, q.Permissions)
		if g.Everything {
			q.Permissions = Object{"actions": "write"}
		}
		w.WriteHeader(201)
		reply(w, Object{"token": Pass, "expires_at": time.Now().Add(time.Hour), "permissions": q.Permissions})
	default:
		problem(w, 404, "Not Found")
	}
}

func pages(w http.ResponseWriter, r *http.Request, name string, list []Object) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	from, to := min((page-1)*size, len(list)), min(page*size, len(list))
	if to < len(list) { // an address that nobody should follow
		w.Header().Set("Link", `<https://evil.example/steal?page=9>; rel="next", <https://evil.example/steal?page=9>; rel="last"`)
	}
	part := append([]Object{}, list[from:to]...)
	if name == "" {
		reply(w, part)
		return
	}
	reply(w, Object{"total_count": len(list), name: part})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
