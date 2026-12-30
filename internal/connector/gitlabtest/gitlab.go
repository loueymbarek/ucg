// Package gitlabtest is a small GitLab for tests. Its answers have the form of a real one, 19.7.0.
package gitlabtest

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Token is the one that the server takes.
const Token = "aaaa-CANARY-gitlab-aaaa"

// Object is one JSON object of an answer.
type Object = map[string]any

// GitLab answers from its fields. Lock it to change them.
type GitLab struct {
	*httptest.Server
	sync.Mutex
	Tokens   []string
	Scopes   []string
	Projects []Object
	Runs     map[string][]Object // by project, the newest first
	Jobs     map[string][]Object // by run
	Runners  []Object
	Rules    []Object
	Branches map[string]bool // protected or not
	// Before can answer instead, or wait. It returns true when it answered.
	Before   func(w http.ResponseWriter, r *http.Request) bool
	Requests []string
}

// New starts one. Close it. A nil certificate means one of httptest.
func New(cert *tls.Certificate) *GitLab {
	g := &GitLab{Tokens: []string{Token}, Scopes: []string{"read_api"}, Runs: map[string][]Object{}, Jobs: map[string][]Object{}, Branches: map[string]bool{"main": true}}
	g.Server = httptest.NewUnstartedServer(http.HandlerFunc(g.answer))
	if cert != nil {
		g.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	g.StartTLS()
	return g
}

// Asked counts the requests whose path has this text.
func (g *GitLab) Asked(part string) (n int) {
	g.Lock()
	defer g.Unlock()
	for _, r := range g.Requests {
		if strings.Contains(r, part) {
			n++
		}
	}
	return n
}

// Project adds a project.
func (g *GitLab) Project(id int, name string) {
	g.Projects = append(g.Projects, Object{"id": id, "path_with_namespace": name, "default_branch": "main", "visibility": "private", "ci_config_path": nil})
}

// Run adds a run with one job, or changes it.
func (g *GitLab) Run(project string, id int, status string, updated time.Time) {
	number, _ := strconv.Atoi(project)
	run := Object{"id": id, "iid": 1, "project_id": number, "tag": false, "sha": fmt.Sprintf("%040x", id), "ref": "main", "status": status, "source": "push", "created_at": updated.Add(-time.Hour), "updated_at": updated}
	list := slices.DeleteFunc(g.Runs[project], func(x Object) bool { return x["id"] == id })
	list = append(list, run)
	slices.SortFunc(list, func(a, b Object) int { return b["id"].(int) - a["id"].(int) })
	g.Runs[project] = list
	g.Jobs[strconv.Itoa(id)] = []Object{{"id": id * 10, "name": "build", "status": status, "started_at": updated.Add(-time.Minute), "finished_at": nil, "runner": Object{"id": 7}}}
}

var path = regexp.MustCompile(`\A/api/v4/projects/([0-9]+)(/.*)?\z`)

func (g *GitLab) answer(w http.ResponseWriter, r *http.Request) {
	g.Lock()
	g.Requests = append(g.Requests, r.Method+" "+r.URL.RequestURI())
	before := g.Before
	g.Unlock()
	if before != nil && before(w, r) {
		return
	}
	g.Lock()
	defer g.Unlock()
	if r.Method != "GET" || !slices.Contains(g.Tokens, r.Header.Get("PRIVATE-TOKEN")) {
		http.Error(w, `{"message":"401 Unauthorized"}`, 401)
		return
	}
	q := r.URL.Query()
	if r.URL.Path == "/api/v4/personal_access_tokens/self" {
		reply(w, Object{"id": 1, "name": "ucg", "revoked": false, "active": true, "scopes": g.Scopes, "expires_at": "2027-01-01"})
		return
	}
	if r.URL.Path == "/api/v4/projects" {
		after, _ := strconv.Atoi(q.Get("id_after"))
		size, _ := strconv.Atoi(q.Get("per_page"))
		list := []Object{}
		for _, p := range g.Projects {
			if p["id"].(int) > after && len(list) < size {
				list = append(list, p)
			}
		}
		reply(w, list)
		return
	}
	m := path.FindStringSubmatch(r.URL.EscapedPath())
	i := -1
	if m != nil {
		i = slices.IndexFunc(g.Projects, func(p Object) bool { return fmt.Sprint(p["id"]) == m[1] })
	}
	if i < 0 {
		http.Error(w, `{"message":"404 Project Not Found"}`, 404)
		return
	}
	switch rest := m[2]; {
	case rest == "":
		reply(w, g.Projects[i])
	case rest == "/pipelines":
		since, _ := time.Parse(time.RFC3339, q.Get("updated_after"))
		var list []Object
		for _, run := range g.Runs[m[1]] {
			if t, ok := run["updated_at"].(time.Time); !ok || t.After(since) {
				list = append(list, run)
			}
		}
		pages(w, r, list)
	case strings.HasSuffix(rest, "/jobs"):
		pages(w, r, g.Jobs[strings.Split(rest, "/")[2]])
	case strings.HasPrefix(rest, "/pipelines/"):
		for _, run := range g.Runs[m[1]] {
			if fmt.Sprint(run["id"]) == strings.TrimPrefix(rest, "/pipelines/") {
				reply(w, run)
				return
			}
		}
		http.Error(w, `{"message":"404 Not found"}`, 404)
	case rest == "/runners":
		pages(w, r, g.Runners)
	case rest == "/protected_branches":
		pages(w, r, g.Rules)
	case strings.HasPrefix(rest, "/repository/branches/"):
		name := strings.ReplaceAll(strings.TrimPrefix(rest, "/repository/branches/"), "%2F", "/")
		protected, there := g.Branches[name]
		if !there {
			http.Error(w, `{"message":"404 Branch Not Found"}`, 404)
			return
		}
		reply(w, Object{"name": name, "protected": protected})
	default:
		http.Error(w, `{"error":"404 Not Found"}`, 404)
	}
}

func pages(w http.ResponseWriter, r *http.Request, list []Object) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	from, to := min((page-1)*size, len(list)), min(page*size, len(list))
	w.Header().Set("X-Next-Page", "")
	if to < len(list) {
		w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
	}
	reply(w, append([]Object{}, list[from:to]...))
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
