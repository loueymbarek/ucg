//go:build unix

package lab

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/roles"
	"guardian/internal/server"
	"guardian/internal/signin/signintest"
	"guardian/internal/store"
)

// staff has one signed-in person for each role in lab-org, with project payments
// or with all projects, and an owner of client-b.
type staff struct {
	*Lab
	a, b *signintest.Provider
	who  map[string]*browser
	log  *bytes.Buffer
}

func (l *Lab) give(t *testing.T, org string, p *signintest.Provider, subject string, g roles.Grant) {
	t.Helper()
	if err := l.Stores[org].SetMember(t.Context(), store.By{Computer: "test"}, store.Member{Issuer: p.URL, Subject: subject, Grant: g}); err != nil {
		t.Fatal(err)
	}
}

func (s *staff) enter(t *testing.T, org, subject string) *browser {
	t.Helper()
	p := s.a
	if org == "client-b" {
		p = s.b
	}
	p.Subject = subject
	b := newBrowser(t, s.Lab)
	if code, page := b.get("/auth/login/" + org); code != 200 {
		t.Fatal(code, page)
	}
	return b
}

func newStaff(t *testing.T) *staff {
	t.Helper()
	l, a, b, log := people(t)
	s := &staff{l, a, b, map[string]*browser{}, log}
	for _, r := range roles.All {
		l.give(t, "lab-org", a, "all-"+string(r), roles.Grant{Role: r, AllProjects: true})
		s.who["all "+string(r)] = s.enter(t, "lab-org", "all-"+string(r))
		if r != roles.TenantOwner && r != roles.SecurityAdmin {
			l.give(t, "lab-org", a, string(r), roles.Grant{Role: r, Projects: []string{"payments"}})
			s.who[string(r)] = s.enter(t, "lab-org", string(r))
		}
	}
	s.who["no role"] = s.enter(t, "lab-org", "stranger")
	l.give(t, "client-b", b, "boss", roles.Grant{Role: roles.TenantOwner, AllProjects: true})
	s.who["client-b"] = s.enter(t, "client-b", "boss")
	return s
}

func (b *browser) send(method, path, body string) (int, string) {
	b.t.Helper()
	code, text, _ := b.do(http.NewRequest(method, b.l.Web.URL+path, strings.NewReader(body)))
	return code, text
}

const dev = `{"role":"developer","projects":["payments"]}`

// Every role against every address: only what docs/roles.md says works.
func TestRolesAndAddresses(t *testing.T) {
	s := newStaff(t)
	art, err := s.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	mine, code, err := s.Ask("production", art, nil)
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	web := websiteRelease(t, s.Lab, art)
	members := map[string]bool{"all tenant-owner": true}
	audits := map[string]bool{"all tenant-owner": true, "all security-admin": true, "all auditor": true}
	for name, b := range s.who {
		all, billing := strings.HasPrefix(name, "all "), strings.HasSuffix(name, "billing-viewer")
		reads := !billing && name != "no role" && name != "client-b"
		want := func(ok bool, yes, no int) int {
			if ok {
				return yes
			}
			return no
		}
		b.t = t
		is := func(what string, got, want int) {
			t.Helper()
			if got != want {
				t.Errorf("%s, %s: %d, want %d", name, what, got, want)
			}
		}
		if name == "client-b" { // an owner, but of nothing here
			code, _ := b.get("/api/v1/release-requests/" + mine.ID)
			is("release of lab-org", code, 404)
			code, body := b.get("/api/v1/release-requests")
			is("list", code, 200)
			if strings.Contains(body, "rel_") {
				t.Error("client-b sees", body)
			}
			code, body = b.get("/api/v1/members")
			is("members", code, 200)
			if strings.Contains(body, "all-") || strings.Contains(body, s.a.URL) {
				t.Error("client-b sees", body)
			}
			if _, body = b.get("/api/v1/audit"); strings.Contains(body, "all-") {
				t.Error("client-b sees", body)
			}
			code, _ = b.send("DELETE", "/api/v1/members/developer", "")
			is("remove a member of lab-org", code, 404)
			continue
		}
		code, _ := b.get("/api/v1/release-requests/" + mine.ID)
		is("own project", code, want(reads, 200, 403))
		code, hidden := b.get("/api/v1/release-requests/" + web)
		is("other project", code, want(reads, want(all, 200, 404), 403))
		if code == 404 {
			// Nobody learns that it exists.
			_, none := b.get("/api/v1/release-requests/rel_none")
			if strip(hidden) != strip(none) {
				t.Error(name, hidden, none)
			}
		}
		code, body := b.get("/api/v1/release-requests")
		is("list", code, want(reads, 200, 403))
		if strings.Contains(body, mine.ID) != reads || strings.Contains(body, web) != (reads && all) {
			t.Error(name, "list:", body)
		}
		code, _ = b.get("/api/v1/audit")
		is("audit", code, want(audits[name], 200, 403))
		code, _ = b.get("/api/v1/members")
		is("members", code, want(members[name], 200, 403))
		code, _ = b.send("PUT", "/api/v1/members/new-person", dev)
		is("add a member", code, want(members[name], 200, 403))
		code, _ = b.send("DELETE", "/api/v1/members/new-person", "")
		is("remove a member", code, want(members[name], 200, 403))
		// Nobody but an owner raises themselves.
		if !members[name] {
			subject := strings.Replace(name, " ", "-", 1)
			code, _ = b.send("PUT", "/api/v1/members/"+subject, `{"role":"tenant-owner","all_projects":true}`)
			is("become an owner", code, 403)
		}
		code, _ = b.send("POST", api, "{}")
		is("request a release", code, 401)
	}
	if n := len(find(audit(t, s.Lab, "lab-org", ""), "refused")); n < 20 {
		t.Error(n, "refusals in the audit record")
	}
}

// strip removes the number of an error, which is always new.
func strip(body string) string {
	var e struct{ Error map[string]string }
	_ = json.Unmarshal([]byte(body), &e)
	delete(e.Error, "correlation_id")
	b, _ := json.Marshal(e.Error)
	return string(b)
}

func websiteRelease(t *testing.T, l *Lab, art string) string {
	t.Helper()
	key, _, err := l.Keys.Create("lab-org", "website", "w", 1e12)
	if err != nil {
		t.Fatal(err)
	}
	var r server.Release
	if code, err := l.Call("POST", api, key, server.ReleaseRequest{Project: "website", Environment: "production", Artifact: art}, &r); err != nil || code != 201 {
		t.Fatal(code, err)
	}
	return r.ID
}

func TestMembersAPI(t *testing.T) {
	s := newStaff(t)
	owner := s.who["all tenant-owner"]
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"no body": {"", 400}, "not JSON": {"x", 400}, "two values": {dev + dev, 400}, "unknown field": {`{"role":"developer","projects":["a"],"x":1}`, 400},
		"twice": {`{"role":"developer","ROLE":"tenant-owner","all_projects":true}`, 400}, "no role": {`{"projects":["a"]}`, 400}, "unknown role": {`{"role":"root","all_projects":true}`, 400},
		"no projects": {`{"role":"developer"}`, 400}, "both": {`{"role":"developer","projects":["a"],"all_projects":true}`, 400}, "wildcard": {`{"role":"developer","projects":["*"]}`, 400},
		"owner of one project": {`{"role":"tenant-owner","projects":["a"]}`, 400}, "too large": {`{"role":"` + strings.Repeat("x", 70000) + `"}`, 413},
	} {
		if code, body := owner.send("PUT", "/api/v1/members/n", c.body); code != c.code {
			t.Error(name, code, body)
		}
	}
	for _, subject := range []string{"a%0Ab", strings.Repeat("x", 256), "%C3%A9"} {
		if code, _ := owner.send("PUT", "/api/v1/members/"+subject, dev); code != 400 {
			t.Error(subject, code)
		}
	}
	for _, subject := range []string{"auth0|x/y z", "a%2Fb", "?x=1"} { // providers use such IDs
		path := "/api/v1/members/" + url.PathEscape(subject)
		if code, body := owner.send("PUT", path, dev); code != 200 || !strings.Contains(body, `"subject":`) {
			t.Error(subject, code, body)
		}
		if code, _ := owner.send("DELETE", path, ""); code != 200 {
			t.Error(subject, code)
		}
	}
	if code, _ := owner.send("DELETE", "/api/v1/members/nobody", ""); code != 404 {
		t.Error(code)
	}
	for method, body := range map[string]string{"DELETE": "", "PUT": dev} {
		if code, text := owner.send(method, "/api/v1/members/all-tenant-owner", body); code != 409 || !strings.Contains(text, "LAST_OWNER") {
			t.Error(method, code, text)
		}
	}
	// A change works at the next request, and a removed person is signed out.
	d := s.who["developer"]
	if _, m := d.me(); m.Role != "developer" || len(m.Projects) != 1 || m.AllProjects {
		t.Error(m)
	}
	owner.send("PUT", "/api/v1/members/developer", `{"role":"auditor","all_projects":true}`)
	if code, _ := d.get("/api/v1/audit"); code != 200 {
		t.Error("new role:", code)
	}
	owner.send("DELETE", "/api/v1/members/developer", "")
	if code, _ := d.me(); code != 401 {
		t.Error("removed, but signed in:", code)
	}
	d = s.enter(t, "lab-org", "developer")
	if code, m := d.me(); code != 200 || m.Role != "" {
		t.Error(code, m)
	}
	if code, _ := d.get("/api/v1/release-requests"); code != 403 {
		t.Error("removed, but reads releases:", code)
	}
	// Other websites change nothing, also with the cookie.
	for _, method := range []string{"PUT", "DELETE"} {
		r, err := http.NewRequest(method, s.Web.URL+"/api/v1/members/auditor", strings.NewReader(dev))
		r.Header.Set("Origin", "https://evil.example")
		if code, _, _ := owner.do(r, err); code != 403 {
			t.Error(method, code)
		}
	}
	// They also cannot fill the record with refusals of somebody, not even with links and images.
	before := len(find(audit(t, s.Lab, "lab-org", ""), "refused"))
	for _, site := range []string{"cross-site", "same-site", "odd"} {
		for _, path := range []string{"/api/v1/release-requests/x", "/api/v1/members", "/api/v1/me"} {
			r, err := http.NewRequest("GET", s.Web.URL+path, nil)
			r.Header.Set("Sec-Fetch-Site", site)
			if code, body, _ := s.who["auditor"].do(r, err); code != 403 || !strings.Contains(body, "OTHER_WEBSITE") {
				t.Error(site, path, code, body)
			}
		}
	}
	if after := len(find(audit(t, s.Lab, "lab-org", ""), "refused")); after != before {
		t.Error(after-before, "refusals caused by another website")
	}
	for _, site := range []string{"same-origin", "none"} {
		r, err := http.NewRequest("GET", s.Web.URL+"/api/v1/me", nil)
		r.Header.Set("Sec-Fetch-Site", site)
		if code, _, _ := owner.do(r, err); code != 200 {
			t.Error(site, code)
		}
	}
	// The log names who was refused, also when the record is over its limit.
	for range 65 {
		s.who["auditor"].get("/api/v1/members")
	}
	n := 0
	for _, e := range find(audit(t, s.Lab, "lab-org", ""), "refused") {
		if e.Actor == "person auditor" {
			n++
		}
	}
	if lines := strings.Count(s.log.String(), "person=auditor"); lines != 65 || n != 60 {
		t.Error(lines, "refusals in the log,", n, "in the record")
	}
	// The record says who did it.
	list := audit(t, s.Lab, "lab-org", "")
	removed := find(list, "member removed")
	if e := removed[len(removed)-1]; e.Actor != "person all-tenant-owner" || e.Target != "person developer" {
		t.Error(e)
	}
	// A pipeline key and a gateway certificate are not a person.
	for _, path := range []string{"/api/v1/members", "/api/v1/audit", "/api/v1/release-requests"} {
		if code, err := s.Call("GET", path, s.Key, nil, nil); err != nil || code != 401 {
			t.Error(path, code, err)
		}
	}
	restartServer(t, s.Lab)
	if _, m := s.who["auditor"].me(); m.Role != "auditor" {
		t.Error("after a restart:", m)
	}
}

func TestPages(t *testing.T) {
	s := newStaff(t)
	art, err := s.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for range 3 {
		r, _, err := s.Ask("production", art, nil)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, r.ID)
	}
	d := s.who["developer"]
	_, first := d.get("/api/v1/release-requests?limit=2")
	_, second := d.get("/api/v1/release-requests?limit=2&before=" + want[1])
	if !strings.Contains(first, want[2]) || !strings.Contains(first, want[1]) || strings.Contains(first, want[0]) || !strings.Contains(second, want[0]) || strings.Contains(second, want[1]) {
		t.Error(first, second)
	}
	a := s.who["all auditor"]
	var page struct {
		Events []store.AuditEvent `json:"events"`
		Next   uint64             `json:"next_before"`
	}
	_, body := a.get("/api/v1/audit?limit=5")
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Events) < 5 || page.Next == 0 {
		t.Error(err, body)
	}
	for _, q := range []string{"limit=0", "limit=101", "limit=x", "before=-1", "before=x", "limit=1&limit=2", "limit=%"} {
		if code, _ := a.get("/api/v1/audit?" + q); code != 400 {
			t.Error(q, code)
		}
	}
}
