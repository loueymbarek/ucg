//go:build unix

package lab

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/grant"
	"guardian/internal/policy"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

func audit(t *testing.T, l *Lab, org, release string) []store.AuditEvent {
	t.Helper()
	_, list, err := store.Audit(ctx, l.Database.Server, org, release)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func find(list []store.AuditEvent, action string) (out []store.AuditEvent) {
	for _, e := range list {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// FR-009, first part of AT-034: every sensitive action appears once.
func TestEverySensitiveActionIsRecorded(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	done := release(t, l, "production", art, "succeeded")
	release(t, l, "production", art, "succeeded") // the key and the policy are not recorded again

	other := `{"project":"website","environment":"production","artifact":"` + art + `"}`
	if code, _ := post(t, l, l.Key, "", other); code != 403 {
		t.Fatal(code)
	}
	mine := `{"project":"payments","environment":"nowhere","artifact":"` + art + `"}`
	if code, _ := post(t, l, l.Key, "job", mine); code != 201 {
		t.Fatal(code)
	}
	if code, _ := post(t, l, l.Key, "job", strings.Replace(mine, "nowhere", "production", 1)); code != 409 {
		t.Fatal(code)
	}
	website, k, err := l.Keys.Create("lab-org", "website", "x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := l.Call("GET", api+"/"+done.ID, website, nil, nil); code != 404 {
		t.Fatal(code)
	}
	if err := l.Keys.Revoke(k.ID); err != nil {
		t.Fatal(err)
	}
	l.Server.RecordKeys(ctx)
	l.Server.RecordKeys(ctx)
	if code, _ := post(t, l, "ucgk_nobody_x", "", mine); code != 401 {
		t.Fatal(code)
	}

	list := audit(t, l, "lab-org", "")
	for action, want := range map[string]int{"key created": 2, "key revoked": 1, "policy in use": 1, "requested": 3, "allowed": 2, "denied": 1, "grant issued": 2, "deployment succeeded": 2, "refused": 3} {
		if got := find(list, action); len(got) != want {
			t.Error(action, len(got), "want", want)
		}
	}
	for _, e := range list {
		if e.Actor == "" || e.Target == "" || time.Since(e.Time) > time.Minute || e.Time.IsZero() {
			t.Errorf("incomplete: %+v", e)
		}
	}
	for _, code := range []string{"WRONG_PROJECT", "IDEMPOTENCY_CONFLICT", "OTHER_PROJECT_RELEASE"} {
		if !slices.ContainsFunc(find(list, "refused"), func(e store.AuditEvent) bool { return strings.HasPrefix(e.Detail, code) }) {
			t.Error("not recorded:", code)
		}
	}
	for _, e := range audit(t, l, "client-b", "") {
		if e.Action != "organisation added" && e.Action != "policy in use" && e.Action != "key created" || strings.Contains(e.Target, "website") {
			t.Error("client-b sees", e)
		}
	}
	_ = b
	raw, _ := json.Marshal(list)
	for _, secret := range []string{l.Key, website, Secret} {
		if strings.Contains(string(raw), secret) {
			t.Error("a secret is in the audit record")
		}
	}
}

// AT-009: the audit record shows a replayed and a forged grant, and neither changes the release.
func TestRefusedGrantsAreRecorded(t *testing.T) {
	l, art := build(t)
	g := grants(t, l, art)
	id, gid := requestID(t, g)
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if o := l.Gateway.Process(ctx, g, l.Signed["lab-org"]); o.Refused == nil {
			t.Fatal("used twice")
		} else if err := l.Gateway.ReportRefusal(ctx, l.Client, g, o); err != nil {
			t.Fatal(err)
		}
	}
	forged := g
	forged.Signature = []byte("x")
	for _, payload := range []string{string(g.Payload), "other"} {
		forged.Payload = []byte(payload)
		if err := l.Gateway.ReportRefusal(ctx, l.Client, forged, l.Gateway.Process(ctx, forged, l.Signed["lab-org"])); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := l.Status(id); err != nil || r.Status != "succeeded" {
		t.Fatal(r.Status, err)
	}
	if n := len(find(audit(t, l, "lab-org", ""), "refused")); n != 3 {
		t.Error(n, "refused grants, want 1 replayed and 2 forged")
	}
	list := audit(t, l, "lab-org", id)
	if got := find(list, "refused"); len(got) != 1 || got[0].Actor != "gateway gw-a" || got[0].Target != "grant "+gid {
		t.Error(list)
	}
	deployments(t, l, 1)
	// Another gateway cannot write in this timeline.
	c, err := l.GatewayClient("lab-org", "gw-b")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Report(ctx, id, gid, gateway.Refused, "x"); err == nil {
		t.Error("gw-b reported about a grant of gw-a")
	}
}

// A grant that was refused before use still ends the release, so the pipeline does not wait.
func TestOtherRefusalsStillEndTheRelease(t *testing.T) {
	l, art := build(t)
	r := release(t, l, "production", strings.Replace(art, "payments.tar", "unknown.tar", 1), "failed")
	if got := find(audit(t, l, "lab-org", r.ID), "deployment failed"); len(got) != 1 || !strings.Contains(got[0].Detail, "refused by the gateway") {
		t.Error(got)
	}
}

// What cannot be recorded does not happen.
func TestNoRecordNoAction(t *testing.T) {
	l, art := build(t)
	body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
	key, _, err := l.Keys.Create("lab-org", "payments", "new", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stop := func(typ string) {
		if err := storetest.Exec(l.Database.Admin, `create or replace function public.stop() returns trigger language plpgsql as $$ begin if new.data->>'type' = '`+typ+`' then raise exception 'full'; end if; return new; end $$;
			create or replace trigger stop before insert on ucg.audit_events for each row execute function public.stop()`); err != nil {
			t.Fatal(err)
		}
	}
	stop("key_created")
	if code, err := l.Call("POST", api, key, body, nil); err != nil || code != 503 {
		t.Error("a key that is not recorded:", code, err)
	}
	stop("refused")
	if code, err := l.Call("POST", api, l.Key, server.ReleaseRequest{Project: "website", Environment: "production", Artifact: art}, nil); err != nil || code != 403 {
		t.Error("refusal that cannot be recorded:", code, err)
	}
	stop("nothing")
	if code, err := l.Call("POST", api, key, body, nil); err != nil || code != 201 {
		t.Error(code, err)
	}
	// New policy, not recorded: the server does not start.
	l.StopServer()
	l.Policy = strings.Replace(Policy, `"min_level":2`, `"min_level":3`, 1)
	stop("policy")
	if err := l.StartServer(); err == nil {
		t.Error("started with a policy that is not recorded")
		l.StopServer()
	}
	stop("nothing")
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if n := len(find(audit(t, l, "lab-org", ""), "policy in use")); n != 2 {
		t.Error(n, "policies recorded")
	}
}

func TestEditedKeyFile(t *testing.T) {
	l, art := build(t)
	body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
	key, k, err := l.Keys.Create("lab-org", "payments", "old", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(want int) {
		t.Helper()
		if code, err := l.Call("POST", api, key, body, nil); err != nil || code != want {
			t.Error(code, "want", want, err)
		}
	}
	ask(201)
	before, err := os.ReadFile(l.Keys.Path)
	if err != nil {
		t.Fatal(err)
	}
	longer := strings.ReplaceAll(string(before), k.Expires.Format(time.RFC3339), k.Expires.Add(time.Hour).Format(time.RFC3339))
	if longer == string(before) {
		t.Fatal("nothing edited")
	}
	write := func(s string) {
		if err := os.WriteFile(l.Keys.Path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(longer)
	ask(401)
	write(string(before))
	ask(201)
	if err := l.Keys.Revoke(k.ID); err != nil {
		t.Fatal(err)
	}
	ask(401)
	l.Server.RecordKeys(ctx)
	write(string(before)) // for example a restored backup
	ask(401)
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	ask(401)
	if err := l.Keys.Revoke("none"); err == nil {
		t.Error(errors.New("revoked an unknown key"))
	}
}

// A server, or someone who controls it, sends a used and a forged grant. The gateway reports both
// as REFUSED, goes on with its work, and accepts that an older server does not know this state.
func TestGatewayReportsRefusedGrants(t *testing.T) {
	l, art := build(t)
	used := grants(t, l, art)
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	forged := used
	forged.Signature = []byte("x")
	for _, answer := range []int{200, 400} {
		var got []server.Result
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				_ = json.NewEncoder(w).Encode(map[string]any{"grants": []grant.Envelope{used, forged}})
				return
			}
			var res server.Result
			_ = json.NewDecoder(r.Body).Decode(&res)
			got = append(got, res)
			w.WriteHeader(answer)
			_, _ = w.Write([]byte("{}"))
		}))
		err := l.Gateway.Once(ctx, &gateway.Client{Base: fake.URL, ID: "gw-a", HTTP: fake.Client()})
		fake.Close()
		id, gid := requestID(t, used)
		if err != nil || len(got) != 2 || got[0].State != "REFUSED" || got[0].RequestID != id || got[0].GrantID != gid || got[1].State != "REFUSED" || got[1].RequestID != "" {
			t.Errorf("answer %d: %+v %v", answer, got, err)
		}
	}
	deployments(t, l, 1)
}

// An edited entry must not stop the revocation from being recorded.
func TestRevocationOfAnEditedKey(t *testing.T) {
	for _, field := range []string{"expires", "organisation"} {
		l, art := build(t)
		body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
		l.Server.RecordKeys(ctx)
		original, err := os.ReadFile(l.Keys.Path)
		if err != nil {
			t.Fatal(err)
		}
		var id string
		editKeys(t, l, func(list []map[string]any) []map[string]any {
			id = list[0]["id"].(string)
			list[0][field] = map[string]string{"expires": "2099-01-01T00:00:00Z", "organisation": "client-b"}[field]
			return list
		})
		l.Server.RecordKeys(ctx)
		if err := l.Keys.Revoke(id); err != nil {
			t.Fatal(err)
		}
		l.Server.RecordKeys(ctx)
		if n := len(find(audit(t, l, "lab-org", ""), "key revoked")); n != 1 {
			t.Error(field, n, "revocations")
		}
		if err := os.WriteFile(l.Keys.Path, original, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, err := l.Call("POST", api, l.Key, body, nil); err != nil || code != 401 {
			t.Error(field, "the key came back:", code, err)
		}
	}
}

func TestRefusedReportsAreRecorded(t *testing.T) {
	l, art := build(t)
	id, gid := requestID(t, grants(t, l, art))
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	other, err := l.GatewayClient("lab-org", "gw-b")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if other.Report(ctx, id, gid, "SUCCEEDED", "") == nil || l.Client.Report(ctx, id, gid, "FAILED", "really") == nil {
			t.Fatal("accepted")
		}
	}
	timeline := find(audit(t, l, "lab-org", id), "report refused")
	if len(timeline) != 1 || timeline[0].Actor != "gateway gw-a" || !strings.HasPrefix(timeline[0].Detail, "RESULT_CONFLICT: reported FAILED, but succeeded is recorded") {
		t.Error(timeline)
	}
	if all := find(audit(t, l, "lab-org", ""), "report refused"); len(all) != 2 || all[0].Actor != "gateway gw-b" || !strings.Contains(all[0].Detail, gid) {
		t.Error(all)
	}
	if r, err := l.Status(id); err != nil || r.Status != "succeeded" {
		t.Error(r.Status, err)
	}
}

// A broken policy engine denies, even if it says "allow" together with its error.
type brokenEngine struct{}

func (brokenEngine) Decide(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision{Allow: true, WouldDeny: true, Version: "v", Reasons: []string{"broken"}}, errors.New("broken")
}

func TestBrokenPolicyDeniesAndIsRecorded(t *testing.T) {
	l, art := build(t)
	l.Engine = brokenEngine{}
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	r := release(t, l, "production", art, "denied")
	deployments(t, l, 0)
	if got := audit(t, l, "lab-org", r.ID); len(find(got, "denied")) != 1 || len(find(got, "allowed")) != 0 {
		t.Error(got)
	}
}
