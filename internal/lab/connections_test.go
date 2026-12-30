//go:build unix

package lab

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/connector/githubtest"
	"guardian/internal/connector/gitlabtest"
	"guardian/internal/roles"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

const (
	readToken  = "aaaa-CANARY-aaaa-aaaa"
	otherToken = "bbbb-CANARY-bbbb-bbbb"

	connectionsAPI = "/api/v1/integrations"
	addGitLab      = `{"name":"main","ci_system":"gitlab","token":"` + readToken + `"}`
)

// gitlabs are the people of the lab with two GitLabs and a GitHub. The policy names the first GitLab, and GitHub.
type gitlabs struct {
	*staff
	gitlab, other *gitlabtest.GitLab
	hub           *githubtest.GitHub
}

func (s *gitlabs) policies(more string) {
	ca, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.CA.Cert.Raw})))
	const claims = `"audience":"https://ucg.example/ORG","claims":{"project":"project_id","branch":"ref","pipeline_file":"ci_config_ref_uri","run":"pipeline_id"}`
	s.Policies = map[string]string{}
	for _, org := range []string{"lab-org", "client-b"} {
		s.Policies[org] = strings.ReplaceAll(`{`+more+`"environments":{"production":{"gateway":"gw-a","projects":["payments"],"min_level":1,"mode":"enforce"}},"ci_systems":{
			"gitlab":{"type":"gitlab","issuer":"`+s.gitlab.URL+`","ca":CERTIFICATE,`+claims+`},
			"untyped":{"issuer":"https://other.example",`+claims+`},
			"github":{"type":"github","issuer":"https://token.actions.githubusercontent.com",`+claims+`}},
			"pipelines":{"hub":{"ci_system":"github","projects":["payments"],"from":{"project":"acme/pay","branch":"refs/heads/main","pipeline_file":"x"}},"main":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"1","branch":"refs/heads/main","pipeline_file":"x"}},
				"release":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"1","branch":"refs/heads/release","pipeline_file":"x"}},
				"tag":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"group/shop","branch":"refs/tags/v1","pipeline_file":"x"}}}}`, "ORG", org)
		// Last, because the letters of a certificate can be anything, also ORG.
		s.Policies[org] = strings.Replace(s.Policies[org], "CERTIFICATE", string(ca), 1)
	}
}

func connected(t *testing.T) *gitlabs {
	t.Helper()
	s := &gitlabs{staff: newStaff(t)}
	pair := func() *tls.Certificate {
		cert, key, err := s.CA.Server("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return &pair
	}
	for _, g := range []**gitlabtest.GitLab{&s.gitlab, &s.other} {
		*g = gitlabtest.New(pair())
		(*g).Tokens = []string{readToken, otherToken}
		t.Cleanup((*g).Close)
	}
	// The address of GitHub is fixed, so the lab leads only its requests to another one.
	s.hub = githubtest.New(pair())
	t.Cleanup(s.hub.Close)
	ca := x509.NewCertPool()
	ca.AddCert(s.CA.Cert)
	s.Connector = func(k connector.Kind, address string, token connector.Token, roots *x509.CertPool, may func() error) connector.Connector {
		if address == "https://api.github.com" {
			address, roots = s.hub.URL, ca
		}
		return connector.New(k, address, token, roots, may)
	}
	s.TokenKeys = map[string][]byte{"lab-org": bytes.Repeat([]byte{1}, 32), "client-b": bytes.Repeat([]byte{2}, 32)}
	s.policies("")
	s.restart(t)
	return s
}

// restart keeps the address, so the browsers stay signed in.
func (s *staff) restart(t *testing.T) {
	t.Helper()
	old := s.Web.URL
	restartServer(t, s.Lab)
	for _, b := range s.who {
		value := b.at(old, sessionCookie)
		b.set(sessionCookie, value)
		b.CloseIdleConnections()
	}
}

func (b *browser) at(address, name string) string {
	r, _ := http.NewRequest("GET", address, nil)
	for _, c := range b.Jar.Cookies(r.URL) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) integration(method, path, body string, code int) server.Integration {
	b.t.Helper()
	got, text := b.send(method, path, body)
	var v server.Integration
	if got != code || code < 300 && json.Unmarshal([]byte(text), &v) != nil {
		b.t.Fatal(method, path, got, text)
	}
	return v
}

func (b *browser) integrations() (list []server.Integration) {
	b.t.Helper()
	code, text := b.get(connectionsAPI)
	var v struct{ Integrations []server.Integration }
	if code != 200 || json.Unmarshal([]byte(text), &v) != nil {
		b.t.Fatal(code, text)
	}
	return v.Integrations
}

// AT-010: the token of a connection is in no answer, log, error, audit record or table.
func TestTokenOfAConnectionIsNeverShown(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	var answers strings.Builder
	add := func(method, path, body string) {
		_, text := owner.send(method, path, body)
		answers.WriteString(text)
	}
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	add("GET", connectionsAPI, "")
	add("POST", connectionsAPI, addGitLab) // the name exists
	for _, bad := range []string{
		`{"name":"main","ci_system":"gitlab","token":["` + readToken + `"]}`,
		`{"name":"main","ci_system":"gitlab","` + readToken + `":"x"}`,
		`{"name":"x","ci_system":"gitlab","token":"` + readToken + ` "}`,
		`{"name":"` + readToken + `","ci_system":"gitlab","token":"` + readToken + `"}`,
		`{"name":"x","kind":"` + readToken + `","ci_system":"gitlab","token":"` + readToken + `"}`,
		`{"name":"x","ci_system":"` + readToken + `","token":"` + readToken + `"}`,
		`{"token":"` + readToken + `","token":"` + readToken + `"}`, readToken, `{"token":"` + readToken,
	} {
		add("POST", connectionsAPI, bad)
		add("PUT", connectionsAPI+"/"+c.ID+"/token", bad)
	}
	add("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`)
	for name, b := range s.who { // also with a role that may not
		if name != "all tenant-owner" {
			b.t = t
			_, text := b.send("POST", connectionsAPI, addGitLab)
			if name != "client-b" {
				answers.WriteString(text)
			}
		}
	}
	add("DELETE", connectionsAPI+"/"+c.ID, "")
	add("GET", "/api/v1/audit?limit=100", "")
	for place, text := range map[string]string{"an answer": answers.String(), "the log": s.log.String(), "the database": dump(t, s.Lab)} {
		if strings.Contains(text, "CANARY") || strings.Contains(text, "aaaa-aaaa") {
			t.Error("the token is in", place)
		}
	}
	if !strings.Contains(answers.String(), "connection token replaced") {
		t.Error("the audit record is not complete:", answers.String())
	}
}

// AT-029: disconnecting deletes the token at once and the rest after the time in the policy.
func TestLifeOfAConnection(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	now := time.Now()
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	if c.Address != s.gitlab.URL || c.Status != "working" || c.Name != "main" || c.Kind != connector.GitLab {
		t.Error(c)
	}
	hub := owner.integration("POST", connectionsAPI, addGitHub("hub"), 201)
	if hub.Address != "https://api.github.com" {
		t.Error(hub)
	}
	place := connector.Place{Organisation: "lab-org", Connection: c.ID, Kind: c.Kind, Address: c.Address}
	box, _ := connector.NewBox(s.TokenKeys["lab-org"])
	saved := func(id string) []byte {
		t.Helper()
		list, err := s.Stores["lab-org"].Connections(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range list {
			if one.ID == id {
				return one.Token
			}
		}
		return nil
	}
	if got, err := box.Open(place, saved(c.ID)); err != nil || got.Reveal() != readToken {
		t.Error("the saved token:", err)
	}
	c = owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 200)
	if got, err := box.Open(place, saved(c.ID)); err != nil || got.Reveal() != otherToken || c.Note == "" {
		t.Error("the new token:", err, c)
	}
	c = owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	if c.Status != "removed" || c.DeletedOn.Sub(c.Removed) != 90*24*time.Hour || !strings.Contains(c.Note, "CI system") || saved(c.ID) != nil {
		t.Error(c)
	}
	owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 404)
	owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 404)
	owner.integration("POST", connectionsAPI, addGitLab, 201) // the name is free
	s.Server.DeleteOldConnections(t.Context())
	if n := len(owner.integrations()); n != 3 {
		t.Error("deleted too early:", n)
	}
	s.Now = func() time.Time { return now.Add(2 * 24 * time.Hour) }
	s.policies(`"keep_removed_connections_days":1,`)
	restartServer(t, s.Lab)
	s.Server.DeleteOldConnections(t.Context())
	list, err := s.Stores["lab-org"].Connections(t.Context())
	if err != nil || len(list) != 2 || slices.ContainsFunc(list, func(x store.Connection) bool { return x.ID == c.ID }) {
		t.Error(list, err)
	}
	if n := len(find(audit(t, s.Lab, "lab-org", ""), "connection deleted")); n != 1 {
		t.Error(n)
	}
}

// The signed policy alone decides where a token goes. When it changes, the old token is not used.
func TestAddressComesFromThePolicy(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	for name, body := range map[string]string{
		"address":        `{"name":"a","ci_system":"gitlab","token":"` + readToken + `","address":"https://evil.example"}`,
		"unknown system": `{"name":"a","ci_system":"none","token":"` + readToken + `"}`,
		"a kind":         `{"name":"a","kind":"gitlab","ci_system":"gitlab","token":"` + readToken + `"}`,
		"no type":        `{"name":"a","ci_system":"untyped","token":"` + readToken + `"}`,
		"no name":        `{"ci_system":"gitlab","token":"` + readToken + `"}`,
		"odd name":       `{"name":"a b","ci_system":"gitlab","token":"` + readToken + `"}`,
		"no token":       `{"name":"a","ci_system":"gitlab"}`,
		"two objects":    addGitLab + "{}",
		"null":           "null",
	} {
		if code, text := owner.send("POST", connectionsAPI, body); code != 400 {
			t.Error(name, code, text)
		}
	}
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	if code, _ := owner.send("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"short"}`); code != 400 {
		t.Error("a short token:", code)
	}
	if code, _ := owner.send("POST", connectionsAPI, strings.Repeat(" ", 2<<20)); code != 413 {
		t.Error("a large body:", code)
	}
	if code, _ := owner.send("PUT", connectionsAPI+"/"+c.ID+"/token", strings.Repeat(" ", 2<<20)); code != 413 {
		t.Error("a large body:", code)
	}
	status := func() string { t.Helper(); return owner.integrations()[0].Status }
	for org, doc := range s.Policies {
		s.Policies[org] = strings.ReplaceAll(doc, s.gitlab.URL, s.other.URL)
	}
	s.restart(t)
	if got := status(); got != "needs_token" {
		t.Error("after a new address:", got)
	}
	if v := owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 200); v.Address != s.other.URL || v.Status != "working" {
		t.Error(v)
	}
	s.TokenKeys["lab-org"] = bytes.Repeat([]byte{9}, 32)
	s.restart(t)
	if got := status(); got != "needs_token" {
		t.Error("after another key:", got)
	}
	delete(s.TokenKeys, "lab-org")
	s.restart(t)
	if got := status(); got != "needs_token" {
		t.Error("without a key:", got)
	}
	for _, r := range [][3]string{{"POST", connectionsAPI, addGitLab}, {"PUT", connectionsAPI + "/" + c.ID + "/token", `{"token":"` + otherToken + `"}`}} {
		if code, text := owner.send(r[0], r[1], r[2]); code != 409 || !strings.Contains(text, "NO_TOKEN_KEY") {
			t.Error(code, text)
		}
	}
	for org, doc := range s.Policies {
		doc = strings.ReplaceAll(strings.ReplaceAll(doc, `"gitlab":`, `"renamed":`), `"ci_system":"gitlab"`, `"ci_system":"renamed"`)
		s.Policies[org] = strings.ReplaceAll(doc, s.other.URL, s.gitlab.URL)
	}
	s.TokenKeys["lab-org"] = bytes.Repeat([]byte{9}, 32)
	s.restart(t)
	if got := status(); got != "needs_token" {
		t.Error("when the policy lost the system:", got)
	}
	owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 400)
	owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
}

// Every role: docs/roles.md. Nobody sees or changes a connection of another organisation.
func TestWhoMayUseConnections(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	for name, b := range s.who {
		b.t = t
		owns, sees := name == "all tenant-owner", name == "all tenant-owner" || name == "all security-admin"
		is := func(what string, got, yes int, ok bool) {
			t.Helper()
			if !ok {
				yes = 403
			}
			if got != yes {
				t.Errorf("%s, %s: %d, want %d", name, what, got, yes)
			}
		}
		code, _ := b.get("/api/v1/capabilities")
		is("abilities", code, 200, true)
		if name == "client-b" {
			if list := b.integrations(); len(list) != 0 {
				t.Error("client-b sees", list)
			}
			b.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 404)
			b.integration("DELETE", connectionsAPI+"/"+c.ID, "", 404)
			b.integration("POST", connectionsAPI, addGitLab, 201)
			continue
		}
		code, _ = b.get(connectionsAPI)
		is("list", code, 200, sees)
		code, _ = b.send("POST", connectionsAPI, strings.Replace(addGitLab, "main", "second", 1))
		is("add", code, 201, owns)
		if !owns {
			code, _ = b.send("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`)
			is("replace", code, 200, false)
			code, _ = b.send("DELETE", connectionsAPI+"/"+c.ID, "")
			is("disconnect", code, 200, false)
		}
	}
	if list := owner.integrations(); len(list) != 2 {
		t.Error(list)
	}
	nobody := newBrowser(t, s.Lab)
	for _, r := range [][2]string{{"GET", connectionsAPI}, {"POST", connectionsAPI}, {"PUT", connectionsAPI + "/" + c.ID + "/token"}, {"DELETE", connectionsAPI + "/" + c.ID}, {"GET", "/api/v1/capabilities"}} {
		if code, _ := nobody.send(r[0], r[1], addGitLab); code != 401 {
			t.Error("without a sign-in:", r, code)
		}
		req, _ := http.NewRequest(r[0], s.Web.URL+r[1], strings.NewReader(addGitLab))
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		if code, _, _ := owner.do(req, nil); r[0] != "GET" && code != 403 {
			t.Error("from another website:", r, code)
		}
		if code, err := s.Call(r[0], r[1], s.Key, nil, nil); err != nil || code != 401 {
			t.Error("with a pipeline key:", r, code, err)
		}
	}
	// A person who loses the role loses the connections with it.
	s.give(t, "lab-org", s.a, "all-tenant-owner", roles.Grant{Role: roles.TenantOwner, AllProjects: true})
	s.give(t, "lab-org", s.a, "second", roles.Grant{Role: roles.TenantOwner, AllProjects: true})
	s.give(t, "lab-org", s.a, "all-tenant-owner", roles.Grant{Role: roles.Auditor, AllProjects: true})
	owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 403)
}

func TestCapabilities(t *testing.T) {
	s := newStaff(t)
	b := s.who["no role"]
	b.t = t
	code, text := b.get("/api/v1/capabilities")
	if code != 200 || !strings.Contains(text, "GitLab CI") || !strings.Contains(text, `"tested_on"`) {
		t.Error(code, text)
	}
	req, _ := http.NewRequest("GET", s.Web.URL+"/api/v1/capabilities", io.LimitReader(nil, 0))
	if code, _, _ := newBrowser(t, s.Lab).do(req, nil); code != 401 {
		t.Error(code)
	}
}

// A row that was changed in the database stops everything about connections.
func TestDamagedConnections(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	if err := storetest.Exec(s.Database.Admin, "update ucg.connections set address = 'https://evil.example'"); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][3]string{{"GET", connectionsAPI}, {"PUT", connectionsAPI + "/" + c.ID + "/token", `{"token":"` + otherToken + `"}`}, {"DELETE", connectionsAPI + "/" + c.ID}, {"POST", connectionsAPI, strings.Replace(addGitLab, "main", "second", 1)}} {
		if code, text := owner.send(r[0], r[1], r[2]); code != 503 || strings.Contains(text, "evil") {
			t.Error(r[0], code, text)
		}
	}
}
