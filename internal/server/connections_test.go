//go:build unix

package server

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/connector/gitlabtest"
	"guardian/internal/policyfile"
	"guardian/internal/store"
)

func connectionRig(t *testing.T) (*rig, *bytes.Buffer) {
	t.Helper()
	x := newRig(t)
	f := gitlabtest.New(nil)
	t.Cleanup(f.Close)
	f.Tokens = []string{"aaaa-canary-aaaa-aaaa"}
	x.gitlab = f
	o := x.s.organisations["org"]
	o.Rules.CISystems = map[string]policyfile.CISystem{"gitlab": {Type: "gitlab", Issuer: f.URL, CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}))}}
	var err error
	if o.Tokens, err = connector.NewBox(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	x.store.connections = []store.Connection{{ID: "c1", Name: "main", Kind: "gitlab", CISystem: "gitlab", Address: f.URL}}
	var log bytes.Buffer
	x.s.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	return x, &log
}

// A failure is never told as a success, and no answer or log has the token.
func TestFailedChangesOfConnections(t *testing.T) {
	const token = "aaaa-canary-aaaa-aaaa"
	calls := map[string][3]string{
		"AddConnection":    {"POST", "/api/v1/integrations", `{"name":"a","ci_system":"gitlab","token":"` + token + `"}`},
		"ReplaceToken":     {"PUT", "/api/v1/integrations/c1/token", `{"token":"` + token + `"}`},
		"RemoveConnection": {"DELETE", "/api/v1/integrations/c1", ""},
	}
	for name, c := range calls {
		for broken, want := range map[string]string{name: "UNAVAILABLE", "unsure " + name: "OUTCOME_UNKNOWN", "Member": "UNAVAILABLE"} {
			x, log := connectionRig(t)
			x.store.broken = broken
			code, out := x.do(asPerson, c[0], c[1], c[2], "Sec-Fetch-Site", "same-origin")
			if code != 503 || !strings.Contains(out, want) || x.store.has(name) || strings.Contains(out+log.String(), token) {
				t.Error(broken, code, out)
			}
		}
		x, _ := connectionRig(t)
		if x.store.broken = "Connections"; true {
			code, out := x.do(asPerson, c[0], c[1], c[2], "Sec-Fetch-Site", "same-origin")
			if want := map[bool]string{true: "OUTCOME_UNKNOWN", false: "UNAVAILABLE"}[name == "AddConnection"]; code != 503 || !strings.Contains(out, want) {
				t.Error("cannot read:", name, code, out)
			}
		}
	}
	// Without a policy nothing can be added, but a token can still be taken away.
	x, _ := connectionRig(t)
	x.s.organisations["org"].Rules, x.s.organisations["org"].Problem = nil, errors.New("no policy")
	for name, c := range calls {
		code, out := x.do(asPerson, c[0], c[1], c[2], "Sec-Fetch-Site", "same-origin")
		if want := map[bool]int{true: 200, false: 503}[name == "RemoveConnection"]; code != want {
			t.Error("without a policy:", name, code, out)
		}
	}
	if code, out := x.do(asPerson, "GET", "/api/v1/integrations", ""); code != 200 || !strings.Contains(out, "needs_token") {
		t.Error(code, out)
	}
}

func TestAnswersAboutConnections(t *testing.T) {
	x, _ := connectionRig(t)
	for err, want := range map[error]string{store.ErrNotAllowed: "403 NOT_ALLOWED", store.ErrName: "409 CONNECTION_CONFLICT", store.ErrTooMany: "409 CONNECTION_CONFLICT", store.ErrTooManyKept: "409 CONNECTION_CONFLICT", store.ErrNotFound: "404 NOT_FOUND", store.ErrUnsure: "503 OUTCOME_UNKNOWN", errDisk: "503 UNAVAILABLE"} {
		w := httptest.NewRecorder()
		code, name, _ := strings.Cut(want, " ")
		if x.s.connected(w, httptest.NewRequest("GET", "/", nil), caller{o: x.s.organisations["org"]}, err) || fmt.Sprint(w.Code) != code || !strings.Contains(w.Body.String(), name) {
			t.Error(err, w.Code, w.Body)
		}
	}
	w := httptest.NewRecorder()
	if x.s.changed(w, httptest.NewRequest("PUT", "/", nil), caller{o: x.s.organisations["org"]}, store.ErrNotAllowed) || w.Code != 403 || !strings.Contains(w.Body.String(), "NOT_ALLOWED") {
		t.Error("a member, after the role was lost:", w.Code, w.Body)
	}
	if !x.store.has("AddRefusal") {
		t.Error("the refusal is not in the audit record")
	}
	const twice = `{"token":"aaaa-canary-aaaa-aaaa","token":"aaaa-canary-aaaa-aaaa"}`
	if code, out := x.do(asPerson, "PUT", "/api/v1/integrations/c1/token", twice, "Sec-Fetch-Site", "same-origin"); code != 400 || !strings.Contains(out, wrongBody) {
		t.Error("two tokens:", code, out)
	}
}

// Tests for what the attack test saw.
func TestTokenInTheAddressIsNotLogged(t *testing.T) {
	const token, good = "aaaa-canary-aaaa-aaaa", "/api/v1/integrations/con_0123456789abcdef0123456789abcdef"
	x, log := connectionRig(t)
	for _, path := range []string{"/api/v1/integrations/" + token, "/api/v1/integrations/" + token + "/token", good + "/" + token, good + token, good + "/repositories/" + token, good + "/repositories/1/" + token, good + "/repositories/1/runs/" + token, good + "/sync/" + token, "/api/v1/integrations/con_" + token} {
		x.do(asPerson, "DELETE", path, "", "Sec-Fetch-Site", "same-origin")
		if got := place(httptest.NewRequest("DELETE", path, nil)); strings.Contains(got, token) {
			t.Error(got)
		}
	}
	if strings.Contains(log.String(), token) || !strings.Contains(log.String(), "/api/v1/integrations/...") {
		t.Error(log)
	}
	for _, path := range []string{good, good + "/token", good + "/sync", good + "/repositories", good + "/repositories/12", good + "/repositories/12/runs", "/api/v1/integrations", "/api/v1/audit"} {
		if got := place(httptest.NewRequest("GET", path, nil)); got != path {
			t.Error(got)
		}
	}
}

func TestExpiredPolicyTakesNoToken(t *testing.T) {
	x, _ := connectionRig(t)
	x.s.organisations["org"].Rules.Expires = time.Now().Add(-time.Second)
	for _, c := range [][3]string{{"POST", "/api/v1/integrations", `{"name":"a","ci_system":"gitlab","token":"aaaa-canary-aaaa-aaaa"}`}, {"PUT", "/api/v1/integrations/c1/token", `{"token":"aaaa-canary-aaaa-aaaa"}`}} {
		if code, out := x.do(asPerson, c[0], c[1], c[2], "Sec-Fetch-Site", "same-origin"); code != 409 || !strings.Contains(out, "POLICY_EXPIRED") {
			t.Error(code, out)
		}
	}
	if x.store.has("AddConnection") || x.store.has("ReplaceToken") {
		t.Error("saved a token")
	}
	if code, out := x.do(asPerson, "DELETE", "/api/v1/integrations/c1", "", "Sec-Fetch-Site", "same-origin"); code != 200 {
		t.Error("disconnect:", code, out)
	}
}

func TestDeleteOldConnections(t *testing.T) {
	x, log := connectionRig(t)
	if x.s.DeleteOldConnections(t.Context()); !x.store.has("DeleteConnections") || !strings.Contains(log.String(), "number=1") {
		t.Error(log)
	}
	x.store.broken = "DeleteConnections"
	if x.s.DeleteOldConnections(t.Context()); !strings.Contains(log.String(), "cannot delete") {
		t.Error(log)
	}
	x.store.saved, x.store.broken = nil, ""
	rules := x.s.organisations["org"].Rules
	x.s.organisations["org"].Rules = nil // nobody knows how long to keep them
	if x.s.DeleteOldConnections(t.Context()); x.store.has("DeleteConnections") {
		t.Error("deleted without a policy")
	}
	x.s.organisations["org"].Rules, x.s.organisations["org"].Store = rules, nil // damaged
	x.s.DeleteOldConnections(t.Context())
}

// A connection that UCG cannot use is not saved.
func TestUselessConnection(t *testing.T) {
	x, o, _, _ := syncRig(t)
	c := x.store.connections[0]
	c.Kind = "github"
	w := httptest.NewRecorder()
	if _, ok := x.s.tryToken(w, httptest.NewRequest("POST", "/", nil), caller{o: o}, c); ok || w.Code != 503 {
		t.Error(ok, w.Code)
	}
}
