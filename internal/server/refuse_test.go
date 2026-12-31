//go:build unix

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/connector/gitlabtest"
	"guardian/internal/grant"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
	"guardian/internal/roles"
	"guardian/internal/signin"
	"guardian/internal/store"
)

var errDisk = errors.New("the disk is broken")

// brokenStore works until the call that a test names. It writes down what was saved.
type brokenStore struct {
	hooks       map[string]store.Webhook
	messages    []store.Message
	store.Store // nil: a call that no test expects is a panic
	broken      string
	releases    map[string]*store.Release
	saved       []string
	position    store.Position
	connections []store.Connection
	check       store.Check
	copies      map[string][]store.Copy // by repository
}

func (b *brokenStore) call(name string) error {
	if name == b.broken {
		return errDisk
	}
	if "unsure "+name == b.broken {
		return store.ErrUnsure
	}
	if "late "+name == b.broken {
		return store.ErrNotFound
	}
	return nil
}

func (b *brokenStore) save(name string) error {
	if err := b.call(name); err != nil {
		return err
	}
	b.saved = append(b.saved, name)
	return nil
}

func (b *brokenStore) has(name string) bool {
	return strings.Contains(" "+strings.Join(b.saved, " ")+" ", " "+name+" ")
}

func (b *brokenStore) Release(_ context.Context, id string) (*store.Release, error) {
	if err := b.call("Release"); err != nil {
		return nil, err
	}
	if r := b.releases[id]; r != nil {
		return new(*r), nil
	}
	return nil, store.ErrNotFound
}

func (b *brokenStore) Repeated(_ context.Context, _, key string) (*store.Release, error) {
	if err := b.call("Repeated"); err != nil {
		return nil, err
	}
	for _, r := range b.releases {
		if r.IdempotencyKey == key {
			return r, nil
		}
	}
	return nil, store.ErrNotFound
}

func (b *brokenStore) Open(context.Context, string, time.Time) (list []*store.Release, err error) {
	for _, r := range b.releases {
		list = append(list, r)
	}
	return list, b.call("Open")
}

func (b *brokenStore) Unfinished(context.Context, string, time.Time) (list []*store.Release, err error) {
	for _, r := range b.releases {
		list = append(list, r)
	}
	return list, b.call("Unfinished")
}

func (b *brokenStore) Answer(context.Context, *store.Release, store.Approval, bool) error {
	return b.save("Answer")
}

func (b *brokenStore) Waiting(context.Context, string) (list []*store.Release, err error) {
	for _, r := range b.releases {
		if r.Status == store.StatusWaiting {
			list = append(list, r)
		}
	}
	return list, b.call("Waiting")
}

func (b *brokenStore) NotGranted(ctx context.Context) ([]*store.Release, error) {
	list, _ := b.Waiting(ctx, "")
	return list, b.call("NotGranted")
}

func (b *brokenStore) AddEvidence(_ context.Context, e *store.Evidence) (*store.Evidence, bool, error) {
	return e, true, b.save("AddEvidence")
}

func (b *brokenStore) EvidenceOf(context.Context, string, string) ([]store.Evidence, bool, error) {
	return nil, false, b.call("EvidenceOf")
}

func (b *brokenStore) EvidenceFor(context.Context, string, string, string, []string) ([]store.Evidence, error) {
	return nil, b.call("EvidenceFor")
}

func (b *brokenStore) EvidenceEnvelope(context.Context, string) (json.RawMessage, error) {
	return nil, b.call("EvidenceEnvelope")
}

func (b *brokenStore) StillApproved(context.Context, *store.Release) error {
	return b.call("StillApproved")
}

func (b *brokenStore) Expire(_ context.Context, id, _ string) error {
	if r := b.releases[id]; r == nil || r.Status != store.StatusPending && r.Status != store.StatusWaiting {
		return store.ErrNotFound
	}
	return b.save("Expire")
}

func (b *brokenStore) Position(context.Context, string) (store.Position, error) {
	return b.position, b.call("Position")
}

func (b *brokenStore) AddRelease(_ context.Context, r *store.Release) error {
	err := b.save("AddRelease")
	if err == nil {
		b.releases[r.ID] = r
	}
	return err
}

func (b *brokenStore) AddGrant(_ context.Context, r *store.Release, g store.Grant) error {
	err := b.save("AddGrant")
	if err == nil {
		r.Grant, r.Status = &g, store.StatusDeploying
	}
	return err
}
func (b *brokenStore) AddResult(context.Context, string, store.Result) error {
	return b.save("AddResult")
}
func (b *brokenStore) SetPosition(context.Context, string, store.Position) error {
	return b.save("SetPosition")
}
func (b *brokenStore) RecordKey(context.Context, store.Key) error      { return b.save("RecordKey") }
func (b *brokenStore) SetPolicy(context.Context, store.Policy) error   { return b.call("SetPolicy") }
func (b *brokenStore) AddRefusal(context.Context, store.Refusal) error { return b.save("AddRefusal") }
func (b *brokenStore) HasKey(string) bool                              { return false }

func (b *brokenStore) Session(context.Context, string, time.Time, time.Time, time.Time) (store.Session, error) {
	return store.Session{Issuer: "https://idp", Subject: "ana"}, b.call("Session")
}
func (b *brokenStore) Member(context.Context, string, string) (store.Member, error) {
	return store.Member{Grant: roles.Grant{Role: roles.TenantOwner, AllProjects: true}}, b.call("Member")
}
func (b *brokenStore) Members(context.Context, string) ([]store.Member, error) {
	return nil, b.call("Members")
}
func (b *brokenStore) Connections(context.Context) ([]store.Connection, error) {
	return b.connections, b.call("Connections")
}
func (b *brokenStore) AddConnection(_ context.Context, _ store.By, c store.Connection) error {
	b.connections = append(b.connections, c)
	return b.save("AddConnection")
}
func (b *brokenStore) ReplaceToken(context.Context, store.By, string, string, []byte, time.Time) error {
	return b.save("ReplaceToken")
}
func (b *brokenStore) RemoveConnection(context.Context, store.By, string, time.Time) error {
	return b.save("RemoveConnection")
}
func (b *brokenStore) Checks(context.Context) (map[string]store.Check, error) {
	return map[string]store.Check{b.check.Connection: b.check}, b.call("Checks")
}
func (b *brokenStore) SetCheck(_ context.Context, _ time.Time, c store.Check) error {
	err := b.save("SetCheck")
	if err == nil {
		b.check = c
	}
	return err
}
func (b *brokenStore) SetCopies(_ context.Context, _ string, _ time.Time, repository string, list []store.Copy) error {
	err := b.save("SetCopies" + repository)
	if err == nil {
		if b.copies == nil {
			b.copies = map[string][]store.Copy{}
		}
		b.copies[repository] = list
	}
	return err
}
func (b *brokenStore) SetRun(_ context.Context, _ string, _ time.Time, repository, run string, list []store.Copy) error {
	err := b.save("SetRun" + run)
	if err == nil {
		b.copies[repository] = append(slices.DeleteFunc(b.copies[repository], func(c store.Copy) bool { return c.ID == run }), list...)
	}
	return err
}
func (b *brokenStore) Webhooks(context.Context) (map[string]store.Webhook, error) {
	return b.hooks, b.call("Webhooks")
}
func (b *brokenStore) SetWebhook(_ context.Context, _ store.By, w store.Webhook) error {
	err := b.save("SetWebhook")
	if err == nil {
		b.hooks = map[string]store.Webhook{w.Connection: w}
	}
	return err
}
func (b *brokenStore) RemoveWebhook(context.Context, store.By, string) error {
	return b.save("RemoveWebhook")
}
func (b *brokenStore) AddMessage(_ context.Context, _ string, _ time.Time, m store.Message) (bool, error) {
	err := b.save("AddMessage")
	if err != nil || slices.ContainsFunc(b.messages, func(x store.Message) bool { return x.ID == m.ID }) {
		return false, err
	}
	b.messages = append(b.messages, m)
	return true, nil
}
func (b *brokenStore) Messages(context.Context, string, string, int) ([]store.Message, error) {
	return b.messages, b.call("Messages")
}
func (b *brokenStore) WaitingMessages(_ context.Context, _ string, now time.Time, _ int) (list []store.Message, err error) {
	for _, m := range b.messages {
		if m.Status == store.MessageWaiting && !m.Next.After(now) {
			list = append(list, m)
		}
	}
	return list, b.call("WaitingMessages")
}
func (b *brokenStore) ConnectionsWithMessages(context.Context, time.Time) (map[string]bool, error) {
	return map[string]bool{"c1": true}, b.call("ConnectionsWithMessages")
}
func (b *brokenStore) SetMessages(_ context.Context, _ string, _ time.Time, list []store.Message) error {
	err := b.save("SetMessages")
	for _, m := range list {
		for i := range b.messages {
			if err == nil && b.messages[i].ID == m.ID {
				b.messages[i] = m
			}
		}
	}
	return err
}
func (b *brokenStore) KeepCopies(context.Context, string, time.Time, []string) error {
	return b.save("KeepCopies")
}
func (b *brokenStore) Copies(_ context.Context, _, repository, kind, _ string, _ int) (list []store.Copy, err error) {
	for _, c := range b.copies[repository] {
		if kind == "" || c.Kind == kind {
			list = append(list, c)
		}
	}
	return list, b.call("Copies")
}
func (b *brokenStore) DeleteConnections(context.Context, time.Time) (int, error) {
	return 1, b.save("DeleteConnections")
}
func (b *brokenStore) Releases(context.Context, roles.Grant, string, int) ([]*store.Release, error) {
	var list []*store.Release
	for _, r := range b.releases {
		list = append(list, r)
	}
	return list, b.call("Releases")
}
func (b *brokenStore) Events(context.Context, uint64, int) ([]store.AuditEvent, uint64, error) {
	return nil, 0, b.call("Events")
}

// rig is a server with one organisation, a pipeline key and a gateway certificate.
type rig struct {
	*testing.T
	s     *Server
	store *brokenStore
	key   string
	keys  KeyFile
	tls   *tls.ConnectionState

	gitlab *gitlabtest.GitLab // see connectionRig
}

const digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func newRig(t *testing.T) *rig {
	t.Helper()
	x := &rig{T: t, store: &brokenStore{releases: map[string]*store.Release{}}, keys: KeyFile{filepath.Join(t.TempDir(), "keys")}}
	policyPublic, policyKey, _ := ed25519.GenerateKey(nil)
	_, signing, _ := ed25519.GenerateKey(nil)
	doc := `{"environments":{"production":{"gateway":"gw","projects":["pay"],"min_level":1,"mode":"enforce"}}}`
	file, err := policyfile.Sign([]byte(doc), "org", policyKey, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Verify(file, "org", policyPublic, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if x.key, _, err = x.keys.Create("org", "pay", "ci", time.Hour); err != nil {
		t.Fatal(err)
	}
	o := Organisation{Rules: rules, SigningKey: signing, Store: x.store, SignIn: &signin.Config{Issuer: "https://idp"}}
	if x.s, err = New(Config{Organisations: map[string]Organisation{"org": o}, Keys: x.keys}); err != nil {
		t.Fatal(err)
	}
	x.s.wait = 10 * time.Millisecond
	x.s.organisations["org"].provider = &signin.Provider{} // these tests only need that there is one
	ca, err := pki.NewCA("x")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, _ := ca.Gateway("org", "gw")
	b, _ := pem.Decode(certPEM)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	x.tls = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c, ca.Cert}}}
	return x
}

const (
	asPipeline = "pipeline"
	asGateway  = "gateway"
	asPerson   = "person"
)

func (x *rig) do(who, method, path, body string, head ...string) (int, string) {
	x.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	switch who {
	case asPipeline:
		r.Header.Set("Authorization", "Bearer "+x.key)
	case asGateway:
		r.TLS = x.tls
		for k, v := range map[string]string{"Epoch": "ep_1", "Seq": "5", "Head": strings.Repeat("a", 64)} {
			r.Header.Set("UCG-Ledger-"+k, v)
		}
	case asPerson:
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "org." + strings.Repeat("A", 26)})
	}
	for i := 0; i < len(head); i += 2 {
		r.Header.Set(head[i], head[i+1])
	}
	w := httptest.NewRecorder()
	x.s.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

const goodRequest = `{"project":"pay","environment":"production","artifact":"app@` + digest + `"}`

func (x *rig) pending() *store.Release {
	x.Helper()
	if code, out := x.do(asPipeline, "POST", "/api/v1/release-requests", goodRequest, "Idempotency-Key", "one"); code != 201 {
		x.Fatal(code, out)
	}
	for _, r := range x.store.releases {
		return r
	}
	return nil
}

// Rule 4: a database call that fails ends the request. Nothing is authorized, and
// nothing that depends on it is saved.
func TestEveryDatabaseFailureRefuses(t *testing.T) {
	const release, gateway = "/api/v1/release-requests", "/api/v1/gateways/gw/"
	result := func(r *store.Release, state string) string {
		return `{"request_id":"` + r.ID + `","grant_id":"` + r.Grant.ID + `","state":"` + state + `"}`
	}
	for _, c := range []struct {
		broken, who, method, path string
		body                      func(*store.Release) string
		never                     string // must not be saved
	}{
		{"RecordKey", asPipeline, "POST", release, nil, "AddRelease"},
		{"Repeated", asPipeline, "POST", release, nil, "AddRelease"},
		{"Unfinished", asPipeline, "POST", release, nil, "AddRelease"},
		{"RecordKey", asGateway, "GET", gateway + "grants", nil, "AddGrant"},
		{"AddRelease", asPipeline, "POST", release, nil, "AddRelease"},
		{"Release", asPipeline, "GET", release + "/ID", nil, ""},
		{"Position", asGateway, "GET", gateway + "ledger", nil, ""},
		{"Position", asGateway, "GET", gateway + "grants", nil, "AddGrant"},
		{"SetPosition", asGateway, "GET", gateway + "grants", nil, "AddGrant"},
		{"Open", asGateway, "GET", gateway + "grants", nil, "AddGrant"},
		{"Waiting", asGateway, "GET", gateway + "grants", nil, "AddGrant"},
		{"AddGrant", asGateway, "GET", gateway + "grants", nil, "AddGrant"},
		{"Release", asGateway, "POST", gateway + "results", func(r *store.Release) string { return result(r, "SUCCEEDED") }, "AddResult"},
		{"AddResult", asGateway, "POST", gateway + "results", func(r *store.Release) string { return result(r, "SUCCEEDED") }, "AddResult"},
		{"AddRefusal", asGateway, "POST", gateway + "results", func(r *store.Release) string { return result(r, "REFUSED") }, "AddResult"},
		{"Releases", asPerson, "GET", release, nil, ""},
		{"Events", asPerson, "GET", "/api/v1/audit", nil, ""},
		{"Members", asPerson, "GET", "/api/v1/members", nil, ""},
		{"Connections", asPerson, "GET", "/api/v1/integrations", nil, ""},
		{"Session", asPerson, "GET", "/api/v1/capabilities", nil, ""},
		{"EvidenceOf", asPerson, "GET", release + "/ID", nil, ""},
	} {
		t.Run(c.broken+" "+c.method+" "+c.path, func(t *testing.T) {
			x := newRig(t)
			r := x.pending()
			body := goodRequest
			if c.body != nil {
				if code, out := x.do(asGateway, "GET", gateway+"grants", ""); code != 200 || r.Grant == nil {
					t.Fatal(code, out)
				}
				body = c.body(r)
			}
			x.store.saved, x.store.broken = nil, c.broken
			x.s.recorded.Clear()
			code, out := x.do(c.who, c.method, strings.Replace(c.path, "ID", r.ID, 1), body, "Idempotency-Key", "two")
			if code != 503 || strings.Contains(out, "signature") || strings.Contains(out, errDisk.Error()) {
				t.Error(code, out)
			}
			if c.never != "" && x.store.has(c.never) {
				t.Error("saved:", x.store.saved)
			}
		})
	}
}

func TestOddRequests(t *testing.T) {
	x := newRig(t)
	good := x.pending()
	long := func(n int) string { return strings.Repeat("a", n) }
	many := make([]string, 17)
	for i := range many {
		many[i] = `"p` + long(i+1) + `":"1"`
	}
	with := func(fields string) string { return strings.TrimSuffix(goodRequest, "}") + "," + fields + "}" }
	for name, body := range map[string]string{
		"no project":     strings.Replace(goodRequest, `"pay"`, `""`, 1),
		"no environment": strings.Replace(goodRequest, `"production"`, `"a/b"`, 1),
		"tag":            strings.Replace(goodRequest, "@"+digest, ":latest", 1),
		"commit":         with(`"commit":"a\nb"`),
		"run":            with(`"run_id":"` + long(201) + `"`),
		"parameters":     with(`"params":{` + strings.Join(many, ",") + `}`),
		"parameter name": with(`"params":{"A":"1"}`),
		"long parameter": with(`"params":{"a":"` + long(257) + `"}`),
		"unknown field":  with(`"level":4`),
	} {
		if code, out := x.do(asPipeline, "POST", "/api/v1/release-requests", body); code != 400 || !strings.Contains(out, "INVALID_REQUEST") {
			t.Error(name, code, out)
		}
	}
	if code, _ := x.do(asPipeline, "POST", "/api/v1/release-requests", goodRequest, "Idempotency-Key", long(101)); code != 400 {
		t.Error("long Idempotency-Key:", code)
	}
	for name, head := range map[string][]string{
		"no number":  {"UCG-Ledger-Seq", ""},
		"no epoch":   {"UCG-Ledger-Epoch", ""},
		"long epoch": {"UCG-Ledger-Epoch", long(101)},
		"short head": {"UCG-Ledger-Head", "a"},
		"not text":   {"UCG-Ledger-Epoch", "\xff"},
	} {
		if code, out := x.do(asGateway, "GET", "/api/v1/gateways/gw/grants", "", head...); code != 400 {
			t.Error(name, code, out)
		}
	}
	if good.Grant != nil {
		t.Fatal("an odd request got a grant")
	}
	x.do(asGateway, "GET", "/api/v1/gateways/gw/grants", "")
	result := func(state, reason string) string {
		return `{"request_id":"` + good.ID + `","grant_id":"` + good.Grant.ID + `","state":"` + state + `","reason":"` + reason + `"}`
	}
	for name, body := range map[string]string{"no JSON": "{", "state": result("DENIED", ""), "small letters": result("succeeded", ""), "long reason": result("FAILED", long(1001))} {
		if code, out := x.do(asGateway, "POST", "/api/v1/gateways/gw/results", body); code != 400 {
			t.Error(name, code, out)
		}
	}
	if x.store.has("AddResult") {
		t.Error("an odd result was saved")
	}
	good.Status = store.StatusSucceeded
	if code, out := x.do(asGateway, "POST", "/api/v1/gateways/gw/results", result("SUCCEEDED", "")); code != 200 || x.store.has("AddResult") {
		t.Error("the same report again:", code, out)
	}
	if code, out := x.do(asPerson, "DELETE", "/api/v1/members/"+strings.Repeat("a", 5000), "", "Sec-Fetch-Site", "same-origin"); code != 404 {
		t.Error("an ID that nobody can have:", code, out)
	}
	if got := []rune(short(long(501))); len(got) != 503 || short(long(500)) != long(500) {
		t.Error(len(got))
	}
}

// A policy that allows a release without saying where, or by which version, allows nothing.
func TestIncompleteAnswerOfThePolicy(t *testing.T) {
	for name, change := range map[string]func(*organisation, *policy.Decision){
		"no version": func(_ *organisation, d *policy.Decision) { d.Version = "" },
		"no gateway": func(o *organisation, _ *policy.Decision) { delete(o.Rules.Environments, "production") },
	} {
		x := newRig(t)
		d := policy.Decision{Allow: true, Version: "v"}
		change(x.s.organisations["org"], &d)
		x.s.organisations["org"].Engine = always(d)
		if code, out := x.do(asPipeline, "POST", "/api/v1/release-requests", goodRequest); code != 503 || x.store.has("AddRelease") {
			t.Error(name, code, out)
		}
	}
}

type always policy.Decision

func (d always) Decide(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision(d), nil
}

func TestTurnAndPolicy(t *testing.T) {
	x := newRig(t)
	r := x.pending()
	o := x.s.organisations["org"]
	o.turn <- struct{}{} // another request decides now
	for _, c := range [][3]string{{asPipeline, "POST", "/api/v1/release-requests"}, {asGateway, "GET", "/api/v1/gateways/gw/grants"}, {asGateway, "POST", "/api/v1/gateways/gw/results"}} {
		body := goodRequest
		if strings.HasSuffix(c[2], "results") {
			body = `{"state":"REFUSED"}`
		}
		x.store.saved = nil
		if code, out := x.do(c[0], c[1], c[2], body); code != 503 || len(x.store.saved) > 0 || len(o.turn) != 1 {
			t.Error(c, code, out, x.store.saved, len(o.turn))
		}
	}
	<-o.turn
	o.Rules, o.Problem = nil, errDisk
	x.s.CheckPolicies() // an organisation without a policy must not stop it
	for _, c := range [][3]string{{asPipeline, "GET", "/api/v1/release-requests/" + r.ID}, {asGateway, "GET", "/api/v1/gateways/gw/grants"}} {
		if code, out := x.do(c[0], c[1], c[2], ""); code != 503 {
			t.Error("without a policy:", c, code, out)
		}
	}
}

func TestKeyFile(t *testing.T) {
	k := KeyFile{filepath.Join(t.TempDir(), "keys")}
	for name, c := range map[string]struct {
		org, project, name string
		life               time.Duration
	}{
		"organisation": {"", "p", "n", time.Hour}, "project": {"o", "A", "n", time.Hour}, "name": {"o", "p", "a b", time.Hour},
		"no life": {"o", "p", "n", 0}, "long life": {"o", "p", "n", 367 * 24 * time.Hour},
	} {
		if token, _, err := k.Create(c.org, c.project, c.name, c.life); err == nil || token != "" {
			t.Error("accepted:", name)
		}
	}
	token, _, err := k.Create("o", "p", "n", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "ucgk_", token[len(keyPrefix):], token + "0", strings.ReplaceAll(token, "_", "")} {
		if _, ok, err := k.Check(bad, time.Now()); ok || err != nil {
			t.Errorf("%q %v", bad, err)
		}
	}
	good, _ := os.ReadFile(k.Path)
	os.WriteFile(k.Path, []byte("["), 0o600)
	if _, ok, err := k.Check(token, time.Now()); ok || err == nil {
		t.Error("a damaged file:", ok, err)
	}
	if k.Revoke("x") == nil {
		t.Error("a damaged file was changed")
	}
	if b, _ := os.ReadFile(k.Path); string(b) != "[" {
		t.Error("a damaged file was replaced")
	}
	os.Remove(k.Path)
	os.Mkdir(k.Path, 0o700)
	if _, ok, err := k.Check(token, time.Now()); ok || err == nil {
		t.Error("a file that cannot be read:", ok, err)
	}
	os.Remove(k.Path)
	// A key of a file from before task 1.3 has no organisation.
	os.WriteFile(k.Path, []byte(strings.Replace(string(good), `"organisation": "o"`, `"organisation": ""`, 1)), 0o600)
	if _, ok, err := k.Check(token, time.Now()); ok || err != nil {
		t.Error("a key without an organisation:", ok, err)
	}
	none := KeyFile{filepath.Join(t.TempDir(), "none", "keys")}
	if token, _, err := none.Create("o", "p", "n", time.Hour); err == nil {
		t.Error("a key that was not saved:", token)
	}
}

func TestDamagedKeyFileIsLogged(t *testing.T) {
	x := newRig(t)
	var log strings.Builder
	x.s.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	os.WriteFile(x.keys.Path, []byte("["), 0o600)
	x.store.saved = nil
	x.s.RecordKeys(t.Context())
	if len(x.store.saved) != 0 || !strings.Contains(log.String(), "cannot read pipeline keys") {
		t.Error(x.store.saved, log.String())
	}
	if code, out := x.do(asPipeline, "POST", "/api/v1/release-requests", goodRequest); code != 503 {
		t.Error(code, out)
	}
}

type damagedStore struct {
	*brokenStore
	at  string
	err error
}

func (d damagedStore) SetPolicy(context.Context, store.Policy) error {
	if d.at == "SetPolicy" {
		return d.err
	}
	return nil
}

func (d damagedStore) NotGranted(context.Context) ([]*store.Release, error) {
	if d.at == "NotGranted" {
		return nil, d.err
	}
	return nil, nil
}

// Records that are found damaged while the server starts stop only their organisation. Without the database,
// the server does not start.
func TestDamagedWhileTheServerStarts(t *testing.T) {
	for _, at := range []string{"SetPolicy", "NotGranted"} {
		x := newRig(t)
		good := x.s.organisations["org"].Organisation
		bad := good
		var err error
		if _, bad.SigningKey, err = ed25519.GenerateKey(nil); err != nil {
			t.Fatal(err)
		}
		var log strings.Builder
		cfg := Config{Organisations: map[string]Organisation{"org": good, "bad": bad}, Keys: x.keys, Log: slog.New(slog.NewTextHandler(&log, nil))}
		start := func(err error) (*Server, error) {
			o := cfg.Organisations["bad"]
			o.Store = damagedStore{x.store, at, err}
			cfg.Organisations["bad"] = o
			return New(cfg)
		}
		s, err := start(fmt.Errorf("%w: event 3", store.ErrCorrupt))
		if err != nil {
			t.Fatal(at, err)
		}
		if s.organisations["bad"].Store != nil || s.organisations["org"].Store == nil || !strings.Contains(log.String(), Refused) {
			t.Error(at, log.String())
		}
		if _, err := start(errDisk); !errors.Is(err, errDisk) {
			t.Error(at, "started without the database:", err)
		}
	}
}

func TestFlowThatIsNotOne(t *testing.T) {
	f, err := newFlows()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, ok := f.open("*", now); ok {
		t.Error("not base64")
	}
	if _, ok := f.open("", now); ok {
		t.Error("nothing")
	}
}

// The key of the cookie is only in memory. Still, what is inside must fit.
func TestFlowThatFitsNothing(t *testing.T) {
	x := newRig(t)
	now := x.s.now()
	junk := base64.RawURLEncoding.EncodeToString(x.s.flows.aead.Seal(nil, nil, []byte("[]"), []byte(flowCookie)))
	if _, ok := x.s.flows.open(junk, now); ok {
		t.Error("not a sign-in")
	}
	come := func(name string) (int, string) {
		x.Helper()
		sealed, err := x.s.flows.seal(flow{Organisation: name, Began: now})
		if err != nil {
			t.Fatal(err)
		}
		return x.do("", "GET", "/auth/callback/"+name+"?state=x&code=y", "", "Cookie", flowCookie+"="+sealed)
	}
	refused := func(what, name string) {
		x.Helper()
		if code, out := come(name); code != 403 || !strings.Contains(out, "did not begin in this browser") {
			t.Error(what, code, out)
		}
	}
	refused("an organisation that does not exist", "gone")
	o := x.s.organisations["org"]
	provider := o.provider
	o.provider = nil
	refused("no provider any more", "org")
	o.provider, o.Store = provider, nil
	refused("records that cannot be used", "org")
}

// A read of a release also needs that the audit record has the key.
func TestReadNeedsTheRecordedKey(t *testing.T) {
	x := newRig(t)
	r := x.pending()
	x.s.recorded.Clear()
	x.store.broken = "RecordKey"
	if code, out := x.do(asPipeline, "GET", "/api/v1/release-requests/"+r.ID, ""); code != 503 || strings.Contains(out, r.ID) {
		t.Error(code, out)
	}
}

// Two commands at the same time must not lose a key, or a revocation.
func TestKeysAtOnce(t *testing.T) {
	k := KeyFile{filepath.Join(t.TempDir(), "keys")}
	var wait sync.WaitGroup
	for range 40 {
		wait.Go(func() {
			if _, _, err := k.Create("o", "p", "n", time.Hour); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if l, err := k.load(); err != nil || len(l) != 40 {
		t.Error(len(l), err)
	}
}

// Nobody is told that a release is expired before that is saved.
func TestExpiredIsSavedFirst(t *testing.T) {
	const release = "/api/v1/release-requests"
	for _, c := range []struct{ who, method, path, idem string }{
		{asPipeline, "GET", release + "/ID", ""},
		{asPipeline, "POST", release, "one"},
		{asPerson, "GET", release + "/ID", ""},
		{asPerson, "GET", release, ""},
	} {
		for _, broken := range []string{"", "Expire"} {
			x := newRig(t)
			r := x.pending()
			r.Created = r.Created.Add(-10 * time.Minute)
			x.store.broken = broken
			code, out := x.do(c.who, c.method, strings.Replace(c.path, "ID", r.ID, 1), goodRequest, "Idempotency-Key", c.idem)
			if broken == "" && (code != 200 || !strings.Contains(out, `"status":"expired"`) || !x.store.has("Expire")) {
				t.Error(c, code, out)
			}
			if broken != "" && (code != 503 || strings.Contains(out, "expired") || strings.Contains(out, r.ID)) {
				t.Error(c, broken, code, out)
			}
		}
	}
	x := newRig(t)
	r := x.pending()
	r.Created = r.Created.Add(-10 * time.Minute)
	o := x.s.organisations["org"]
	o.turn <- struct{}{} // another request decides
	if code, out := x.do(asPipeline, "GET", release+"/"+r.ID, ""); code != 503 || x.store.has("Expire") {
		t.Error(code, out)
	}
	o.unlock()
	// It got its grant a moment before: then that is the answer.
	stale := *r
	r.Status, r.Grant = store.StatusDeploying, &store.Grant{Expires: time.Now()}
	if err := expireLate(t.Context(), o, &stale, time.Now()); err != nil || stale.Status != store.StatusDeploying {
		t.Error(stale.Status, err)
	}
}

// Without the stop on record, a gateway gets nothing.
func TestStoppedKeyNeedsTheDatabase(t *testing.T) {
	x := newRig(t)
	x.pending()
	if err := x.keys.Revoke(strings.Split(x.key, "_")[1]); err != nil {
		t.Fatal(err)
	}
	x.store.broken = "Expire"
	if code, out := x.do(asGateway, "GET", "/api/v1/gateways/gw/grants", ""); code != 503 || x.store.has("AddGrant") {
		t.Error(code, out)
	}
	x.store.broken = ""
	if code, out := x.do(asGateway, "GET", "/api/v1/gateways/gw/grants", ""); code != 200 || !strings.Contains(out, `"grants":[]`) || !x.store.has("Expire") {
		t.Error(code, out)
	}
}

// One answer to a gateway has a limit, and only grants for the ledger that asks.
func TestAnswerToGateway(t *testing.T) {
	const grants = "/api/v1/gateways/gw/grants"
	add := func(x *rig, n int, change func(*store.Release)) {
		first := x.pending()
		for i := range n - 1 {
			r := *first
			r.ID = fmt.Sprint("rel_", i)
			change(&r)
			x.store.releases[r.ID] = &r
		}
		change(first)
	}
	x := newRig(t)
	add(x, maxNew+50, func(*store.Release) {})
	for _, want := range []int{maxNew, maxNew + 50} {
		if code, out := x.do(asGateway, "GET", grants, ""); code != 200 || strings.Count(out, `"payload"`) != want+1 { // and the policy
			t.Error(code, strings.Count(out, `"payload"`), want)
		}
	}
	with := func(epoch string) func(*store.Release) {
		return func(r *store.Release) {
			r.Status = store.StatusDeploying
			r.Grant = &store.Grant{Epoch: epoch, Expires: time.Now().Add(time.Minute), Envelope: grant.Envelope{Payload: make([]byte, maxAnswer/8)}}
		}
	}
	x = newRig(t)
	add(x, 20, with("ep_1"))
	if code, out := x.do(asGateway, "GET", grants, ""); code != 200 || len(out) > 15<<20 || strings.Count(out, `"payload"`) != 8+1 {
		t.Error("the answer is too large:", code, len(out), strings.Count(out, `"payload"`))
	}
	x = newRig(t)
	add(x, 3, with("ep_0"))
	if code, out := x.do(asGateway, "GET", grants, ""); code != 200 || !strings.Contains(out, `"grants":[]`) {
		t.Error("grants of an old ledger:", code, len(out))
	}
}

// When it is not known whether a member was changed, the answer says that.
func TestUnsureChangeOfAMember(t *testing.T) {
	x := newRig(t)
	w := httptest.NewRecorder()
	ok := x.s.changed(w, httptest.NewRequest("PUT", "/", nil), caller{o: x.s.organisations["org"]}, store.ErrUnsure)
	if ok || w.Code != 503 || !strings.Contains(w.Body.String(), "OUTCOME_UNKNOWN") {
		t.Error(ok, w.Code, w.Body)
	}
}

// Rule 4 for the answers of people.
func TestAnswerWithoutDatabase(t *testing.T) {
	for _, broken := range []string{"", "Member", "Release", "Expire", "Answer"} {
		x := newRig(t)
		r := x.pending()
		r.Status, r.Decision.ApprovalMinutes = store.StatusWaiting, 60
		if broken == "Expire" {
			r.Created = r.Created.Add(-time.Hour)
		}
		x.store.saved, x.store.broken = nil, broken
		code, out := x.do(asPerson, "POST", "/api/v1/release-requests/"+r.ID+"/approvals", `{"decision":"approve"}`)
		if want := map[bool]int{true: 200, false: 503}[broken == ""]; code != want || strings.Contains(out, errDisk.Error()) {
			t.Error(broken, code, out)
		}
		if x.store.has("Answer") != (broken == "") {
			t.Error(broken, "saved:", x.store.saved)
		}
	}
}

// A grant whose answer was lost is sent again only when the approvals still count.
func TestGrantIsNotSentAgainWithoutTheDatabase(t *testing.T) {
	x := newRig(t)
	r := x.pending()
	r.Decision.Approvals, r.Decision.Obligations = 1, []string{policy.HumanApproval}
	for _, c := range []struct {
		broken string
		code   int
		grant  bool
	}{{"", 200, true}, {"", 200, true}, {"StillApproved", 503, false}} {
		x.store.broken = c.broken
		if code, out := x.do(asGateway, "GET", "/api/v1/gateways/gw/grants", ""); code != c.code || strings.Contains(out, `"payload"`) != c.grant {
			t.Error(c.broken, code, out)
		}
	}
}

func TestAnswerIsRefused(t *testing.T) {
	x := newRig(t)
	r, o := x.pending(), x.s.organisations["org"]
	r.Status, r.Decision.ApprovalMinutes = store.StatusWaiting, 60
	x.store.saved = nil
	is := func(code int, text string) {
		t.Helper()
		if got, out := x.do(asPerson, "POST", "/api/v1/release-requests/"+r.ID+"/approvals", `{"decision":"approve"}`); got != code || !strings.Contains(out, text) {
			t.Error(got, out)
		}
	}
	x.store.broken = "unsure Answer"
	is(503, "OUTCOME_UNKNOWN")
	x.store.broken = ""
	o.turn <- struct{}{} // another request decides
	is(503, "")
	o.unlock()
	rules := o.Rules
	o.Rules = nil
	is(503, "UNAVAILABLE")
	o.Rules = rules
	// The same ID at another identity provider is another person.
	r.Status, r.Approvals = store.StatusPending, []store.Approval{{Time: time.Now(), Issuer: "https://other", Person: "ana"}}
	is(409, "NOT_WAITING")
	r.Approvals[0].Issuer = "https://idp"
	is(200, "")
	r.Status = store.StatusRejected
	is(409, "NOT_WAITING")
	if len(x.store.saved) > 0 {
		t.Error("saved:", x.store.saved)
	}
}
