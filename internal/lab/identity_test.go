//go:build unix

package lab

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/citoken/citokentest"
	"guardian/internal/grant"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

type answered struct {
	server.Release
	ReadToken string `json:"read_token"`
	Error     struct{ Code, Message string }
}

const labAudience = "https://ucg.example/lab-org"

// identityPolicy is the policy of the lab, plus one CI system and its pipeline.
// "sensitive" and "production" need L2.
func identityPolicy(i *citokentest.Issuer, organisation string) string {
	ca, _ := json.Marshal(i.CA())
	return strings.Replace(strings.TrimSuffix(Policy, "}"), `"min_level":1`, `"min_level":2`, 1) + fmt.Sprintf(`,
 "ci_systems":{"gitlab":{"issuer":%q,"audience":"https://ucg.example/%s","ca":%s,"claims":{"project":"project_id","branch":"ref_path","pipeline_file":"config","run":"pipeline_id","commit":"sha"},"require":{"ref_protected":"true"}}},
 "pipelines":{"payments-main":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"42","branch":"refs/heads/main","pipeline_file":"shop//.gitlab-ci.yml@refs/heads/main"}}}}`, i.Web.URL, organisation, ca)
}

func identityLab(t *testing.T) (*Lab, *citokentest.Issuer) {
	t.Helper()
	i := citokentest.New()
	t.Cleanup(i.Web.Close)
	l, _ := build(t)
	l.StopServer()
	l.Policies = map[string]string{"lab-org": identityPolicy(i, "lab-org"), "client-b": identityPolicy(i, "client-b")}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	return l, i
}

func request(env, art string) server.ReleaseRequest {
	return server.ReleaseRequest{Project: "payments", Environment: env, Artifact: art, Commit: "4f2a9c1", RunID: "1001", Params: map[string]string{"replicas": "2"}}
}

func (l *Lab) post(t *testing.T, token string, q server.ReleaseRequest) (answered, int) {
	t.Helper()
	var a answered
	code, err := l.Call("POST", "/api/v1/release-requests", token, q, &a)
	if err != nil {
		t.Fatal(err)
	}
	return a, code
}

// The proof of step 2: a stolen key is refused, because its level is too low. The
// pipeline that proves who it is gets the same file deployed.
func TestStolenKeyIsNotEnough(t *testing.T) {
	l, i := identityLab(t)
	art, err := l.Build("version 1")
	if err != nil {
		t.Fatal(err)
	}
	r, code := l.post(t, l.Key, request("production", art))
	if code != 201 || r.Status != "denied" || r.Level != 1 || !slices.Equal(r.Decision.ReasonCodes, []string{"LEVEL_TOO_LOW"}) || r.Identity != nil || r.ReadToken != "" {
		t.Fatalf("a key: %d %+v", code, r)
	}
	token := i.Token(i.Claims(labAudience, time.Now()))
	r, code = l.post(t, token, request("production", art))
	if code != 201 || r.Status != "pending" || r.Level != 2 || r.KeyID != "ci:payments-main" || r.Identity == nil || r.Identity.Project != "42" || r.Identity.Run != "1001" || r.Identity.Commit != "4f2a9c1" || r.Identity.TokenID != "token-1" {
		t.Fatalf("an identity: %d %+v", code, r)
	}
	if err := l.Gateway.Once(context.Background(), l.Client); err != nil {
		t.Fatal(err)
	}
	if now, n := l.Deployed(); now != "version 1" || n != 1 {
		t.Fatal(now, n)
	}
	for _, credential := range []string{token, r.ReadToken} {
		var got answered
		if code, err := l.Call("GET", "/api/v1/release-requests/"+r.ID, credential, nil, &got); err != nil || code != 200 || got.Status != "succeeded" || got.ReadToken != "" {
			t.Errorf("%d %v %+v", code, err, got)
		}
	}
	// The audit record says who it was, and the token is nowhere in it.
	events, _, err := l.Stores["lab-org"].Events(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("%+v", events)
	for _, want := range []string{"pipeline payments-main", "gitlab", "refs/heads/main", "project 42", "assurance level L2", "token-1"} {
		if !strings.Contains(text, want) {
			t.Error("the audit record does not have", want)
		}
	}
	if strings.Contains(text, token) || strings.Contains(text, r.ReadToken) {
		t.Error("the token is in the audit record")
	}
	// After a restart the records still fit together.
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if l.Stores["lab-org"] == nil {
		t.Error("the records do not verify")
	}
}

// AT-024: a verified token of the wrong pipeline is refused, too.
func TestWrongPipelines(t *testing.T) {
	l, i := identityLab(t)
	art, err := l.Build("version 1")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		claim, value string
		code         int
		error        string
		recorded     bool
	}{
		"another project":       {"project_id", "43", 403, "PIPELINE_NOT_ALLOWED", false},
		"another branch":        {"ref_path", "refs/heads/dev", 403, "PIPELINE_NOT_ALLOWED", true},
		"a tag named main":      {"ref_path", "refs/tags/main", 403, "PIPELINE_NOT_ALLOWED", true},
		"another pipeline file": {"config", "shop//other.yml@refs/heads/main", 403, "PIPELINE_NOT_ALLOWED", true},
		"branch not protected":  {"ref_protected", "false", 403, "PIPELINE_NOT_ALLOWED", true},
		"another run":           {"pipeline_id", "1002", 403, "IDENTITY_MISMATCH", true},
		"another commit":        {"sha", "0000000", 403, "IDENTITY_MISMATCH", true},
		"another issuer":        {"iss", "https://other.example", 401, "UNAUTHENTICATED", false},
		"nobody's audience":     {"aud", "https://ucg.example/nobody", 401, "UNAUTHENTICATED", false},
	} {
		before, _, _ := l.Stores["lab-org"].Events(context.Background(), 0, 1)
		claims := i.Claims(labAudience, time.Now())
		claims[c.claim] = c.value
		r, code := l.post(t, i.Token(claims), request("production", art))
		if code != c.code || r.Error.Code != c.error {
			t.Errorf("%s: %d %+v", name, code, r.Error)
		}
		after, _, _ := l.Stores["lab-org"].Events(context.Background(), 0, 1)
		if recorded := after[0].Seq != before[0].Seq; recorded != c.recorded {
			t.Error(name, "in the audit record:", recorded)
		}
	}
	claims := i.Claims(labAudience, time.Now())
	claims["exp"] = time.Now().Add(-time.Second).Unix()
	if r, code := l.post(t, i.Token(claims), request("production", art)); code != 401 || !strings.Contains(r.Error.Message, "expired") {
		t.Error("expired:", code, r.Error)
	}
	q := request("production", art)
	q.Project = "web"
	if r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), q); code != 403 || r.Error.Code != "WRONG_PROJECT" {
		t.Error("another project of UCG:", code, r.Error)
	}
	if _, n := l.Deployed(); n != 0 {
		t.Error("something was deployed")
	}
}

// The token says the commit and the run. The pipeline does not have to.
func TestTokenFillsCommitAndRun(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	q := request("production", art)
	q.Commit, q.RunID = "", ""
	r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), q)
	if code != 201 || r.Request.Commit != "4f2a9c1" || r.Request.RunID != "1001" {
		t.Error(code, r.Request)
	}
}

// A token for one organisation is nothing for another one, even when both trust
// the same CI system and know the same pipeline.
func TestTokenOfAnotherOrganisation(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art))
	if code != 201 {
		t.Fatal(code)
	}
	b := i.Token(i.Claims("https://ucg.example/client-b", time.Now()))
	if code, _ := l.Call("GET", "/api/v1/release-requests/"+r.ID, b, nil, nil); code != 404 {
		t.Error("client-b reads it:", code)
	}
	if _, err := l.Stores["client-b"].Release(context.Background(), r.ID); err != store.ErrNotFound {
		t.Error(err)
	}
}

// The read ticket shows one release, for some time, and does nothing else.
func TestReadTicket(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	token := i.Token(i.Claims(labAudience, time.Now()))
	a, _ := l.post(t, token, request("production", art))
	b, _ := l.post(t, token, request("production", art))
	read := func(id, ticket string) int {
		code, err := l.Call("GET", "/api/v1/release-requests/"+id, ticket, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	if code := read(a.ID, a.ReadToken); code != 200 {
		t.Fatal(code)
	}
	parts := strings.Split(a.ReadToken, ".")
	for name, c := range map[string]struct{ id, ticket string }{
		"another release":         {b.ID, a.ReadToken},
		"changed release":         {b.ID, strings.Replace(a.ReadToken, a.ID, b.ID, 1)},
		"changed organisation":    {a.ID, strings.Replace(a.ReadToken, "lab-org", "client-b", 1)},
		"unknown organisation":    {a.ID, strings.Replace(a.ReadToken, "lab-org", "nobody", 1)},
		"longer time":             {a.ID, strings.Join([]string{parts[0], parts[1], "9999999999", parts[3]}, ".")},
		"without the proof":       {a.ID, strings.Join(parts[:3], ".")},
		"empty proof":             {a.ID, strings.Join(parts[:3], ".") + "."},
		"something at the end":    {a.ID, a.ReadToken + ".x"},
		"only the beginning":      {a.ID, "ucgr_"},
		"one part":                {a.ID, "ucgr_a.b"},
		"another way to write it": {a.ID, strings.Join(parts[:3], ".") + "." + strings.ToUpper(parts[3])},
	} {
		if code := read(c.id, c.ticket); code != 401 {
			t.Error(name, code)
		}
	}
	if r, code := l.post(t, a.ReadToken, request("production", art)); code != 401 {
		t.Error("a ticket asked for a release:", code, r)
	}
	l.StopServer()
	l.Now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if code := read(a.ID, a.ReadToken); code != 401 {
		t.Error("the ticket never ends:", code)
	}
}

// A repeated request gets the same release and a ticket again.
func TestRepeatedIdentityRequest(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	body, _ := json.Marshal(request("production", art))
	var ids, tickets []string
	for range 2 {
		req, _ := http.NewRequest("POST", l.Web.URL+"/api/v1/release-requests", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+i.Token(i.Claims(labAudience, time.Now())))
		req.Header.Set("Idempotency-Key", "once")
		tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: l.Pool}}
		answer, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		var a answered
		err = json.NewDecoder(answer.Body).Decode(&a)
		answer.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		ids, tickets = append(ids, a.ID), append(tickets, a.ReadToken)
	}
	if ids[0] == "" || ids[0] != ids[1] || tickets[0] == "" || tickets[0] != tickets[1] {
		t.Error(ids, tickets)
	}
}

// Without the keys of the CI system nothing is authorized. Keys of UCG still work.
func TestIssuerAway(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	i.Break(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true })
	if r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art)); code != 503 || r.Error.Code != "UNAVAILABLE" {
		t.Error(code, r.Error)
	}
	if r, code := l.post(t, l.Key, request("trial", art)); code != 201 || r.Status != "pending" {
		t.Error("a key:", code, r)
	}
}

// A pipeline that left the policy gets no grant for what it asked before.
func TestRemovedPipeline(t *testing.T) {
	for name, change := range map[string][2]string{
		"removed":             {`"payments-main"`, `"another-one"`},
		"has another branch":  {`"branch":"refs/heads/main"`, `"branch":"refs/heads/live"`},
		"another CI system":   {`"issuer":"` + "ISSUER", `"issuer":"https://other.example`},
		"has another project": {`"ci_system":"gitlab","projects":["payments"]`, `"ci_system":"gitlab","projects":["web"]`},
	} {
		l, i := identityLab(t)
		art, _ := l.Build("version 1")
		r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art))
		if code != 201 || r.Status != "pending" {
			t.Fatal(code, r)
		}
		l.StopServer()
		doc := strings.Replace(l.Policies["lab-org"], strings.Replace(change[0], "ISSUER", i.Web.URL, 1), change[1], 1)
		if doc == l.Policies["lab-org"] {
			t.Fatal("no change")
		}
		l.Policies = map[string]string{"lab-org": doc, "client-b": l.Policies["client-b"]}
		if err := l.StartServer(); err != nil {
			t.Fatal(err)
		}
		_ = l.Gateway.Once(context.Background(), l.Client)
		var got answered
		if code, _ := l.Call("GET", "/api/v1/release-requests/"+r.ID, r.ReadToken, nil, &got); code != 200 || got.Status != "expired" {
			t.Error(name, code, got.Status, got.Reason)
		}
		if _, n := l.Deployed(); n != 0 {
			t.Error(name, "was deployed")
		}
	}
}

// Settings that cannot work stop the organisation, and the others continue.
func TestUnusableCISystem(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	l.StopServer()
	ca, _ := json.Marshal(i.CA())
	l.Policies = map[string]string{"lab-org": strings.Replace(l.Policies["lab-org"], string(ca), `"x"`, 1), "client-b": l.Policies["client-b"]}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if r, code := l.post(t, l.Key, request("trial", art)); code != 503 {
		t.Error(code, r)
	}
	if n := l.Server.Usable(); n != 1 {
		t.Error("usable organisations:", n)
	}
}

// The gateway believes no level that the policy does not make possible.
func TestGatewayChecksWhoProved(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	for name, change := range map[string]func(*grant.Grant){
		"a key with L2":    func(g *grant.Grant) { g.PipelineKeyID = "0123456789ab" },
		"unknown pipeline": func(g *grant.Grant) { g.PipelineKeyID = "ci:other" },
		"L3":               func(g *grant.Grant) { g.Level = 3 },
		"nothing changed":  func(*grant.Grant) {},
	} {
		r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art))
		if code != 201 {
			t.Fatal(code)
		}
		if _, _, err := l.Client.Grants(context.Background(), l.Gateway.Ledger()); err != nil {
			t.Fatal(err)
		}
		rel, err := l.Stores["lab-org"].Release(context.Background(), r.ID)
		if err != nil || rel.Grant == nil {
			t.Fatal(err)
		}
		var g grant.Grant
		if err := json.Unmarshal(rel.Grant.Envelope.Payload, &g); err != nil {
			t.Fatal(err)
		}
		g.ID += "x"
		change(&g)
		e, err := grant.Sign(g, l.SignKey)
		if err != nil {
			t.Fatal(err)
		}
		_, before := l.Deployed()
		o := l.Gateway.Process(context.Background(), e, l.Signed["lab-org"])
		_, after := l.Deployed()
		if ok := name == "nothing changed"; ok != (after == before+1) {
			t.Error(name, before, after, o)
		}
	}
}

// Jenkins does not say the commit. Then it stays what the pipeline claims.
func TestTokenWithoutCommit(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	l.StopServer()
	doc := l.Policies["lab-org"]
	l.Policies = map[string]string{"lab-org": strings.Replace(doc, `,"commit":"sha"`, "", 1), "client-b": l.Policies["client-b"]}
	if err := l.StartServer(); err != nil || doc == l.Policies["lab-org"] {
		t.Fatal(err)
	}
	r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art))
	if code != 201 || r.Request.Commit != "4f2a9c1" || r.Identity.Commit != "" {
		t.Error(code, r)
	}
}

// With damaged records nothing is decided, for identities as for keys.
func TestIdentityAndDamagedRecords(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	a, _ := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art))
	l.StopServer()
	if err := storetest.Exec(l.Database.Admin, "update ucg.releases set request = '{}'"); err != nil {
		t.Fatal(err)
	}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art)); code != 503 {
		t.Error(code, r)
	}
	if code, err := l.Call("GET", "/api/v1/release-requests/"+a.ID, a.ReadToken, nil, nil); code != 503 {
		t.Error("the ticket:", code, err)
	}
}

// Without a usable policy, a good token is answered like a good key. A stranger with
// a real token of a public CI system must not reach anything either.
func TestIdentityWithoutAPolicy(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	first := l.Signed["lab-org"]
	newer := sign(t, l, "lab-org", l.Policies["lab-org"], time.Now().Add(time.Second), time.Hour)
	restart(t, l, map[string][]byte{"lab-org": newer, "client-b": l.Signed["client-b"]})
	if r, code := l.post(t, i.Token(i.Claims(labAudience, time.Now())), request("production", art)); code != 201 {
		t.Fatal(code, r)
	}
	restart(t, l, map[string][]byte{"lab-org": first, "client-b": l.Signed["client-b"]})
	for _, project := range []string{"42", "9"} {
		claims := i.Claims(labAudience, time.Now())
		claims["project_id"] = project
		if r, code := l.post(t, i.Token(claims), request("production", art)); code != 503 || r.Error.Code != "UNAVAILABLE" {
			t.Error(project, code, r)
		}
	}
}
