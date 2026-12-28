//go:build unix

package lab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"guardian/internal/citoken/citokentest"
	"guardian/internal/server"
)

// postOnce asks with an Idempotency-Key.
func (l *Lab) postOnce(t *testing.T, token, idem string, q server.ReleaseRequest) (answered, int) {
	t.Helper()
	body, _ := json.Marshal(q)
	req, _ := http.NewRequest("POST", l.Web.URL+"/api/v1/release-requests", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", idem)
	res, err := (&http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: l.Pool}}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var a answered
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a, res.StatusCode
}

// A second CI system that the organisation trusts for another pipeline cannot
// speak for the first one, even with the same key names and the same claims.
func TestOneCISystemCannotSpeakForAnother(t *testing.T) {
	l, i := identityLab(t)
	other := citokentest.New()
	t.Cleanup(other.Web.Close)
	art, _ := l.Build("version 1")
	l.StopServer()
	ca, _ := json.Marshal(other.CA())
	doc := strings.Replace(l.Policies["lab-org"], `"ci_systems":{`, fmt.Sprintf(
		`"ci_systems":{"other":{"issuer":%q,"audience":"https://other.example/lab-org","ca":%s,"claims":{"project":"project_id","branch":"ref_path","pipeline_file":"config","run":"pipeline_id"}},`, other.Web.URL, ca), 1)
	doc = strings.Replace(doc, `"pipelines":{`, `"pipelines":{"site":{"ci_system":"other","projects":["payments"],"from":{"project":"7","branch":"main","pipeline_file":"site"}},`, 1)
	l.Policies = map[string]string{"lab-org": doc, "client-b": l.Policies["client-b"]}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for name, c := range map[string]struct {
		claims map[string]any
		code   int
	}{
		"its key, the first one's name and audience": {i.Claims(labAudience, now), 401},
		"its name, the first one's audience":         {other.Claims(labAudience, now), 401},
		"the first one's name, its audience":         {i.Claims("https://other.example/lab-org", now), 401},
		"its own token, the first one's pipeline":    {other.Claims("https://other.example/lab-org", now), 403},
	} {
		if r, code := l.post(t, other.Token(c.claims), request("production", art)); code != c.code {
			t.Error(name, code, r.Error)
		}
	}
}

// The same Idempotency-Key from a registered key and from a pipeline with a token
// must not show one of them the release of the other.
func TestIdempotencyKeyOfSomebodyElse(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	q := request("trial", art)
	mine, code := l.postOnce(t, i.Token(i.Claims(labAudience, time.Now())), "same", q)
	if code != 201 || mine.ReadToken == "" {
		t.Fatal(code, mine)
	}
	theirs, code := l.postOnce(t, l.Key, "same", q)
	if code != 201 || theirs.ID == mine.ID || theirs.ReadToken != "" || theirs.Level != 1 {
		t.Error("the key got:", code, theirs)
	}
}

// The token, not the body, says the run and the commit. So the same body with the
// same Idempotency-Key from another run is another request.
func TestIdempotencyKeyOfAnotherRun(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	q := request("production", art)
	q.Commit, q.RunID = "", ""
	first, code := l.postOnce(t, i.Token(i.Claims(labAudience, time.Now())), "deploy", q)
	if code != 201 {
		t.Fatal(code)
	}
	claims := i.Claims(labAudience, time.Now())
	claims["pipeline_id"], claims["sha"] = "2002", "bbbbbbb"
	second, code := l.postOnce(t, i.Token(claims), "deploy", q)
	if code != 409 && second.Request.RunID != "2002" {
		t.Errorf("run 2002 of commit bbbbbbb was answered %d with release %s of run %s, commit %s (first: %s)", code, second.ID, second.Request.RunID, second.Request.Commit, first.ID)
	}
	// Also when only one of the two is different. The same run still gets its release.
	for run, commit := range map[string]string{"1001": "bbbbbbb", "2002": "4f2a9c1"} {
		claims["pipeline_id"], claims["sha"] = run, commit
		if r, code := l.postOnce(t, i.Token(claims), "deploy", q); code != 409 {
			t.Error(run, commit, code, r)
		}
	}
	if r, code := l.postOnce(t, i.Token(i.Claims(labAudience, time.Now())), "deploy", q); code != 200 || r.ID != first.ID {
		t.Error("the same run:", code, r)
	}
}

// No identity token and no read ticket is written to the log or the audit record,
// whether it is accepted or refused.
func TestTokensAreNotWritten(t *testing.T) {
	l, i := identityLab(t)
	art, _ := l.Build("version 1")
	l.StopServer()
	log := &safeBuffer{}
	l.Log = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	var secrets []string
	send := func(change func(map[string]any), q server.ReleaseRequest) answered {
		claims := i.Claims(labAudience, time.Now())
		change(claims)
		token := i.Token(claims)
		secrets = append(secrets, strings.Split(token, ".")[1:]...)
		r, _ := l.post(t, token, q)
		return r
	}
	good := send(func(map[string]any) {}, request("production", art))
	for claim, value := range map[string]any{"exp": 1, "project_id": "9", "ref_path": "x", "ref_protected": "false", "aud": "https://ucg.example/nobody", "pipeline_id": ""} {
		send(func(c map[string]any) { c[claim] = value }, request("production", art))
	}
	wrong := request("production", art)
	wrong.RunID = "5"
	send(func(map[string]any) {}, wrong)
	wrong.Project = "web"
	send(func(map[string]any) {}, wrong)
	if good.ReadToken == "" {
		t.Fatal(good)
	}
	proof := good.ReadToken[strings.LastIndex(good.ReadToken, ".")+1:]
	secrets = append(secrets, proof)
	_, _ = l.Call("GET", "/api/v1/release-requests/rel_other", good.ReadToken, nil, nil)
	events, _, err := l.Stores["lab-org"].Events(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(events)
	written := log.String() + string(record)
	if !strings.Contains(written, "identity token refused") {
		t.Fatal("the log is not captured")
	}
	for _, s := range secrets {
		if strings.Contains(written, s) {
			t.Error("written:", s[:20])
		}
	}
}

// A key in the key file whose ID imitates a pipeline ("ci:...") is not believed:
// the audit record would call it that pipeline.
func TestKeyNamedAsAPipeline(t *testing.T) {
	l, _ := identityLab(t)
	art, _ := l.Build("version 1")
	const token = "ucgk_ci:payments-main_test-only"
	var keys []server.PipelineKey
	b, err := os.ReadFile(l.Keys.Path)
	if err != nil || json.Unmarshal(b, &keys) != nil {
		t.Fatal(err)
	}
	k := keys[0]
	k.ID, k.Hash = "ci:payments-main", fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	b, _ = json.Marshal(append(keys, k))
	if err := os.WriteFile(l.Keys.Path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	q := request("production", art)
	q.Project = "web"
	code, err := l.Call("POST", "/api/v1/release-requests", token, q, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, _, err := l.Stores["lab-org"].Events(context.Background(), 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Actor == "pipeline payments-main" {
			t.Errorf("answered %d, and the audit record says %q did: %s %s", code, e.Actor, e.Action, e.Detail)
		}
	}
}
