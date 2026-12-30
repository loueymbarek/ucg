//go:build unix

package lab

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/server"
)

// The contract is checked with every answer of every test of this package: the
// status must be in it, and the body must be as it says.

type operation struct {
	Request   map[string]map[string]media
	Responses map[string]struct{ Content map[string]media }
	Body      struct{ Content map[string]media } `json:"requestBody"`
	Security  []map[string]any
}

type media struct{ Schema map[string]any }

type contract struct {
	Paths      map[string]map[string]operation
	Components struct{ Schemas map[string]map[string]any }
	mux        *http.ServeMux
	mu         sync.Mutex
	problems   map[string]bool
	answered   map[string]bool // operation and status
}

func readContract() (*contract, error) {
	b, err := os.ReadFile("../../contracts/openapi.json")
	if err != nil {
		return nil, err
	}
	c := &contract{mux: http.NewServeMux(), problems: map[string]bool{}, answered: map[string]bool{}}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	for path, methods := range c.Paths {
		for method := range methods {
			c.mux.Handle(pattern(method, path), http.NotFoundHandler())
		}
	}
	return c, nil
}

func pattern(method, path string) string {
	if path == "/" {
		path = "/{$}"
	}
	return strings.ToUpper(method) + " " + path
}

func (c *contract) problem(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.problems[fmt.Sprintf(format, args...)] = true
}

type recorder struct {
	http.ResponseWriter
	code int
	body bytes.Buffer
}

func (r *recorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	r.body.Write(b)
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (c *contract) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, p := c.mux.Handler(r)
		method, path, found := strings.Cut(p, " ")
		if !found || method != r.Method { // HEAD, and what the server does not know
			next.ServeHTTP(w, r)
			return
		}
		op := c.Paths[strings.TrimSuffix(path, "{$}")][strings.ToLower(method)]
		var sent bytes.Buffer
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.TeeReader(r.Body, &sent), r.Body}
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.code == 0 || rec.code == 307 {
			return // the sender had left, or the path was not clean and http.ServeMux sends the clean one
		}
		answer, there := op.Responses[fmt.Sprint(rec.code)]
		if !there {
			c.problem("%s: status %d is not in the contract: %.200s", p, rec.code, rec.body.String())
			return
		}
		c.mu.Lock()
		c.answered[fmt.Sprint(p, " ", rec.code)] = true
		c.mu.Unlock()
		if t := rec.Header().Get("Content-Type"); t != "" && answer.Content == nil && rec.code/100 != 3 {
			c.problem("%s %d: the contract does not describe the body", p, rec.code)
		}
		if m, there := answer.Content["application/json"]; there {
			if err := c.valid(m.Schema, rec.body.Bytes()); err != nil {
				c.problem("%s %d: %v", p, rec.code, err)
			}
			if t := rec.Header().Get("Content-Type"); t != "application/json" {
				c.problem("%s %d: type %q", p, rec.code, t)
			}
		}
		if m, there := op.Body.Content["application/json"]; there && rec.code < 300 {
			if err := c.valid(m.Schema, sent.Bytes()); err != nil {
				c.problem("%s accepted a request that is not in the contract: %v", p, err)
			}
		}
	})
}

func (c *contract) valid(schema map[string]any, body []byte) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return err
	}
	return c.check(schema, v, "body")
}

// check knows the part of JSON Schema that the contract uses, and refuses the rest.
func (c *contract) check(schema map[string]any, v any, at string) error {
	if ref, there := schema["$ref"].(string); there {
		s, known := c.Components.Schemas[strings.TrimPrefix(ref, "#/components/schemas/")]
		if !known {
			return fmt.Errorf("%s: unknown reference %s", at, ref)
		}
		return c.check(s, v, at)
	}
	ok := false
	switch schema["type"] {
	case "object":
		_, ok = v.(map[string]any)
	case "array":
		_, ok = v.([]any)
	case "string":
		_, ok = v.(string)
	case "boolean":
		_, ok = v.(bool)
	case "integer":
		var n float64
		n, ok = v.(float64)
		ok = ok && n == float64(int64(n))
	}
	if !ok {
		return fmt.Errorf("%s: %v is not of type %v", at, v, schema["type"])
	}
	properties, _ := schema["properties"].(map[string]any)
	for key, rule := range schema {
		switch key {
		case "type", "description", "properties":
		case "required":
			for _, name := range rule.([]any) {
				if _, there := v.(map[string]any)[name.(string)]; !there {
					return fmt.Errorf("%s: %s is missing", at, name)
				}
			}
		case "additionalProperties":
			for name, value := range v.(map[string]any) {
				if _, known := properties[name]; known {
					continue
				}
				other, allowed := rule.(map[string]any)
				if !allowed {
					return fmt.Errorf("%s: %s is not in the contract", at, name)
				}
				if err := c.check(other, value, at+"."+name); err != nil {
					return err
				}
			}
		case "oneOf": // here only: which names must be there
			n := 0
			for _, one := range rule.([]any) {
				if !slices.ContainsFunc(one.(map[string]any)["required"].([]any), func(name any) bool { _, there := v.(map[string]any)[name.(string)]; return !there }) {
					n++
				}
			}
			if n != 1 {
				return fmt.Errorf("%s: %d of the forms fit", at, n)
			}
		case "items":
			for i, value := range v.([]any) {
				if err := c.check(rule.(map[string]any), value, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		case "enum":
			if !slices.Contains(rule.([]any), v) {
				return fmt.Errorf("%s: %v is not one of the values", at, v)
			}
		case "pattern":
			if !regexp.MustCompile(rule.(string)).MatchString(v.(string)) {
				return fmt.Errorf("%s: %v does not match", at, v)
			}
		case "format":
			if _, err := time.Parse(time.RFC3339, v.(string)); rule != "date-time" || err != nil {
				return fmt.Errorf("%s: %v is not a %v", at, v, rule)
			}
		default:
			return fmt.Errorf("%s: this test does not know %q", at, key)
		}
	}
	for name, rule := range properties {
		if value, there := v.(map[string]any)[name]; there {
			if err := c.check(rule.(map[string]any), value, at+"."+name); err != nil {
				return err
			}
		}
	}
	return nil
}

// notReached are statuses that need damage at one exact moment. Their handlers are
// tested in other ways.
var notReached = []string{
	"GET /api/v1/release-requests 503", "GET /api/v1/gateways/{gateway}/ledger 503", "GET /api/v1/members 503", "GET /api/v1/me 503",
	"PUT /api/v1/members/{subject} 503", "DELETE /api/v1/members/{subject} 503", "GET /{$} 503", "POST /api/v1/release-requests/{id}/approvals 503",
	"GET /api/v1/capabilities 503",
}

func TestMain(m *testing.M) {
	c, err := readContract()
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	wrap = c.wrap
	code := m.Run()
	for p := range c.problems {
		fmt.Println("contract_test.go: the server and contracts/openapi.json differ:", p)
		code = 1
	}
	if code == 0 && flag.Lookup("test.run").Value.String() == "" && flag.Lookup("test.list").Value.String() == "" { // all tests ran
		known := map[string]bool{}
		for path, methods := range c.Paths {
			for method, op := range methods {
				for status := range op.Responses {
					p := pattern(method, path) + " " + status
					known[p] = true
					if c.answered[p] == slices.Contains(notReached, p) {
						fmt.Println("contract_test.go: a status in the contract that no test gets, or one of notReached that a test gets:", p)
						code = 1
					}
				}
			}
		}
		for _, p := range notReached {
			if !known[p] {
				fmt.Println("contract_test.go: notReached names something that is not in the contract:", p)
				code = 1
			}
		}
	}
	os.Exit(code)
}

// Every address of the server is in the contract, and the other way round.
func TestContractHasEveryAddress(t *testing.T) {
	c, err := readContract()
	if err != nil {
		t.Fatal(err)
	}
	l, _ := build(t)
	var want []string
	for path, methods := range c.Paths {
		for method := range methods {
			want = append(want, pattern(method, path))
		}
	}
	got := l.Server.Routes()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("\nserver   %v\ncontract %v", got, want)
	}
}

// The check itself notices differences.
func TestContractCheck(t *testing.T) {
	c, err := readContract()
	if err != nil {
		t.Fatal(err)
	}
	const good = `{"error":{"code":"NOT_FOUND","message":"m","correlation_id":"0123456789abcdef0123456789abcdef"}}`
	schema := map[string]any{"$ref": "#/components/schemas/Error"}
	if err := c.valid(schema, []byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"NOT_FOUND", "NEW_CODE"}, {`"m"`, "1"}, {`"message"`, `"msg"`}, {`"code":"NOT_FOUND",`, ""}, {"0123456789abcdef0123456789abcdef", "x"}, {`{"error"`, `{"x":1,"error"`}} {
		if c.valid(schema, []byte(strings.Replace(good, change[0], change[1], 1))) == nil {
			t.Error("not noticed:", change)
		}
	}
}

// The number in an error answer leads to the log, and to the audit record.
func TestErrorNumber(t *testing.T) {
	l, _, _, log := people(t)
	number := func(method, path, key string, body any) string {
		t.Helper()
		var e struct{ Error map[string]string }
		if _, err := l.Call(method, path, key, body, &e); err != nil {
			t.Fatal(err)
		}
		n := e.Error["correlation_id"]
		if n == "" || strings.Count(log.String(), n) == 0 {
			t.Errorf("%s %s: number %q is not in the log", method, path, n)
		}
		return n
	}
	art, err := l.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	seen[number("GET", api+"/rel_x", "wrong", nil)] = true
	seen[number("GET", api+"/rel_x", l.Key, nil)] = true
	refused := number("POST", api, l.Key, server.ReleaseRequest{Project: "website", Environment: "production", Artifact: art})
	seen[refused] = true
	if len(seen) != 3 {
		t.Error("a number was used twice", seen)
	}
	found := false
	for _, e := range audit(t, l, "lab-org", "") {
		found = found || e.Action == "refused" && strings.Contains(e.Detail, refused)
	}
	if !found {
		t.Error("the audit record does not have the number", refused)
	}
	// The cause of a 503 has the same number.
	l.StopServer()
	if err := os.Rename(l.Keys.Path, l.Keys.Path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(l.Keys.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	n := number("GET", api+"/rel_x", l.Key, nil)
	for line := range strings.Lines(log.String()) {
		if strings.Contains(line, "cannot read pipeline keys") && strings.Contains(line, n) {
			return
		}
	}
	t.Error("the cause does not have the number", n, filepath.Base(l.Keys.Path))
}

// Answers that no other test asks for.
func TestContractRareAnswers(t *testing.T) {
	l, _ := build(t)
	for path, want := range map[string]int{"/healthz": 200, "/api/v1/gateways/gw-a/grants": 400, "/api/v1/gateways/gw-a/ledger": 200} {
		r, err := l.Client.HTTP.Get(l.Web.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != want {
			t.Error(path, r.StatusCode)
		}
	}
	r, err := l.Client.HTTP.Post(l.Web.URL+"/api/v1/gateways/gw-a/results", "application/json", strings.NewReader("{"))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 400 {
		t.Error(r.StatusCode)
	}
}

// Each address accepts only the identities that the contract names.
func TestContractIdentities(t *testing.T) {
	c, err := readContract()
	if err != nil {
		t.Fatal(err)
	}
	s := newStaff(t)
	plain := newBrowser(t, s.Lab)
	send := map[string]func(*http.Request) (*http.Response, error){
		"nobody":             plain.Client.Do,
		"session":            s.who["all tenant-owner"].Client.Do,
		"gatewayCertificate": s.Client.HTTP.Do,
		"pipelineKey": func(r *http.Request) (*http.Response, error) {
			r.Header.Set("Authorization", "Bearer "+s.Key)
			return plain.Client.Do(r)
		},
	}
	fill := strings.NewReplacer("{gateway}", "gw-a", "{id}", "rel_x", "{subject}", "nobody")
	for path, methods := range c.Paths {
		if !strings.HasPrefix(path, "/api/") {
			continue
		}
		for method, op := range methods {
			if len(op.Security) == 0 && !strings.HasPrefix(path, "/api/v1/webhooks/") { // those need a signature, and refuse all of these
				t.Error("no identity:", method, path)
			}
			for who, do := range send {
				named := slices.ContainsFunc(op.Security, func(m map[string]any) bool { _, there := m[who]; return there })
				r, err := http.NewRequest(strings.ToUpper(method), s.Web.URL+fill.Replace(path), nil)
				if err != nil {
					t.Fatal(err)
				}
				res, err := do(r)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if refused := res.StatusCode == 401 || res.StatusCode == 403; refused == named {
					t.Errorf("%s %s as %s: %d, in the contract: %v", method, path, who, res.StatusCode, named)
				}
			}
		}
	}
}
