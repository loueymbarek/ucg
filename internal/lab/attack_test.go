//go:build unix

package lab

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/ed25519"
	"fmt"
	"guardian/internal/gateway"
	"guardian/internal/ledger"
	"guardian/internal/policy"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
	"reflect"
)

// as sends a request with the certificate of a gateway and, if given, a pipeline key.
func as(t *testing.T, l *Lab, hc *http.Client, method, path string, head map[string]string, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, l.Web.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// AT-001, FR-008: only the key or the certificate that belongs to an endpoint counts,
// and nothing else in a request can change the organisation.
func TestAttackMixedIdentities(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	mine := grants(t, l, art)
	id, gid := requestID(t, mine)

	// A pipeline key of lab-org sent with the certificate of client-b's gateway.
	auth := map[string]string{"Authorization": "Bearer " + l.Key, "X-Organisation": "client-b", "X-Tenant-ID": "client-b"}
	body := `{"project":"payments","environment":"production","artifact":"` + art + `","params":{"replicas":"1"}}`
	code, out := as(t, l, b.conn.HTTP, "POST", api+"?organisation=client-b&tenant_id=client-b", auth, body)
	if code != 201 {
		t.Fatal(code, out)
	}
	made := out[strings.Index(out, "rel_") : strings.Index(out, "rel_")+36]
	if code, _ := as(t, l, b.conn.HTTP, "GET", api+"/"+made, map[string]string{"Authorization": "Bearer " + b.key}, ""); code != 404 {
		t.Error("the certificate chose the organisation of a pipeline request:", code)
	}
	if code, _ := as(t, l, l.Client.HTTP, "GET", api+"/"+id, map[string]string{"Authorization": "Bearer " + b.key}, ""); code != 404 {
		t.Error("lab-org's certificate opened a release to client-b's key:", code)
	}

	// client-b's gateway with lab-org's key and every other hint.
	head := map[string]string{"Authorization": "Bearer " + l.Key, "X-Organisation": "lab-org",
		"UCG-Ledger-Epoch": "e", "UCG-Ledger-Seq": "1", "UCG-Ledger-Head": strings.Repeat("a", 64)}
	code, out = as(t, l, b.conn.HTTP, "GET", "/api/v1/gateways/gw-a/grants?organisation=lab-org", head, "")
	if code != 200 || strings.TrimSpace(out) != `{"grants":[]}` {
		t.Error("client-b's gateway got:", code, out)
	}
	for _, p := range []string{"lab-org%2Fgw-a", "..%2Flab-org%2Fgw-a", "gw-a%00"} {
		if code, _ := as(t, l, b.conn.HTTP, "GET", "/api/v1/gateways/"+p+"/grants", head, ""); code != 403 {
			t.Error(p, code)
		}
	}

	// Results with ids of the other organisation, alone or mixed with own ids.
	if _, code, err := l.askAs(b.key, art); err != nil || code != 201 {
		t.Fatal(code, err)
	}
	own, err := b.conn.Grants(ctx, b.gateway.Ledger())
	if err != nil || len(own) != 1 {
		t.Fatal(len(own), err)
	}
	bid, bgid := requestID(t, own[0])
	for _, c := range [][2]string{{id, gid}, {bid, gid}, {id, bgid}} {
		if err := b.conn.Report(ctx, c[0], c[1], ledger.Succeeded, ""); err == nil {
			t.Error("client-b reported", c)
		}
	}
	if r, err := l.Status(id); err != nil || r.Status != "deploying" {
		t.Error(r.Status, err)
	}

	// Revoking one organisation's key leaves the other one working.
	if err := l.Keys.Revoke(strings.Split(l.Key, "_")[1]); err != nil {
		t.Fatal(err)
	}
	if _, code, _ := l.Ask("production", art, nil); code != 401 {
		t.Error("revoked key:", code)
	}
	if _, code, err := l.askAs(b.key, art); err != nil || code != 201 {
		t.Error("client-b after lab-org's key was revoked:", code, err)
	}
}

func (l *Lab) askAs(key, art string) (server.Release, int, error) {
	var r server.Release
	code, err := l.Call("POST", api, key, server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art, Params: map[string]string{"replicas": "1"}}, &r)
	return r, code, err
}

// Ledger positions of gateways with the same name are separate, and records that
// are damaged while the server runs stop only their own organisation.
func TestAttackRollbackAndDamageStayInOneOrganisation(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	show := func(hc *http.Client, seq int) int {
		code, _ := as(t, l, hc, "GET", "/api/v1/gateways/gw-a/grants", map[string]string{
			"UCG-Ledger-Epoch": "same", "UCG-Ledger-Seq": strconv.Itoa(seq), "UCG-Ledger-Head": strings.Repeat("a", 64)}, "")
		return code
	}
	for i, c := range []struct {
		hc        *http.Client
		seq, want int
	}{{l.Client.HTTP, 10, 200}, {b.conn.HTTP, 2, 200}, {l.Client.HTTP, 5, 409}, {b.conn.HTTP, 3, 200}, {l.Client.HTTP, 10, 200}, {b.conn.HTTP, 1, 409}} {
		if got := show(c.hc, c.seq); got != c.want {
			t.Error("step", i, got, "want", c.want)
		}
	}

	if err := storetest.Exec(l.Database.Admin, "alter table ucg.audit_events disable trigger all; update ucg.audit_events set hash = repeat('0', 64) where tenant_id = 'client-b'; alter table ucg.audit_events enable trigger all"); err != nil {
		t.Fatal(err)
	}
	if _, code, err := l.askAs(b.key, art); err != nil || code != 503 {
		t.Error("damaged while running:", code, err)
	}
	if _, code, err := l.askAs(l.Key, art); err != nil || code != 201 {
		t.Error("lab-org after damage in client-b:", code, err)
	}
}

// SEC-001: a gateway must be in the policy of its own organisation. That another
// organisation's policy names it does not help.
func TestAttackGatewayNotInOwnPolicy(t *testing.T) {
	l, _ := build(t)
	orgs := map[string]server.Organisation{}
	for name, gw := range map[string]string{"lab-org": "gw-a", "client-b": "gw-c"} {
		rules, err := policy.Load([]byte(`{"environments":{"production":{"gateway":"` + gw + `","projects":["payments"],"min_level":1,"mode":"enforce"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		key := l.SignKey
		if name == "client-b" {
			key = l.SignKeyB
		}
		// No store: a gateway that passed would be answered 503.
		orgs[name] = server.Organisation{Rules: rules, SigningKey: key}
	}
	s, err := server.New(server.Config{Organisations: orgs, Keys: l.Keys})
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewUnstartedServer(s)
	web.TLS = l.Web.TLS.Clone()
	web.StartTLS()
	defer web.Close()
	for _, c := range []struct {
		org, gw string
		want    int
	}{{"client-b", "gw-a", 403}, {"lab-org", "gw-c", 403}, {"client-c", "gw-a", 403}, {"client-b", "gw-c", 503}} {
		conn, err := l.GatewayClient(c.org, c.gw)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range [][2]string{{"GET", "ledger"}, {"GET", "grants"}, {"POST", "results"}} {
			req, _ := http.NewRequest(e[0], web.URL+"/api/v1/gateways/"+c.gw+"/"+e[1], strings.NewReader("{}"))
			res, err := conn.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != c.want {
				t.Error(c.org, c.gw, e[1], res.StatusCode, "want", c.want)
			}
		}
	}
}

// Signing keys that ended up under the other name authorize nothing.
func TestAttackSwappedOrganisationFolders(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	l.StopServer()
	l.SignKey, l.SignKeyB = l.SignKeyB, l.SignKey
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	b.conn.Base = l.Web.URL
	for _, key := range []string{l.Key, b.key} {
		if _, code, err := l.askAs(key, art); err != nil || code != 201 {
			t.Fatal(code, err)
		}
	}
	_ = l.Gateway.Once(ctx, l.Client)
	_ = b.gateway.Once(ctx, b.conn)
	deployments(t, l, 0)
	if b.deployments() != 0 || l.Secrets.Reads.Load() != 0 {
		t.Fatal(b.deployments(), l.Secrets.Reads.Load())
	}
}

// editKeys changes the key file the way a person with an editor can.
func editKeys(t *testing.T, l *Lab, change func([]map[string]any) []map[string]any) {
	t.Helper()
	b, err := os.ReadFile(l.Keys.Path)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	if b, err = json.Marshal(change(list)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Keys.Path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// An entry that lost its id must not make the server write what it calls damage at the next start.
func TestAttackKeyEntryWithoutID(t *testing.T) {
	l, _ := build(t)
	editKeys(t, l, func(list []map[string]any) []map[string]any {
		c := map[string]any{}
		for k, v := range list[0] {
			c[k] = v
		}
		delete(c, "id")
		return append(list, c)
	})
	l.Server.RecordKeys(ctx)
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Audit(ctx, l.Database.Server, "lab-org", ""); err != nil {
		t.Error("the record is damaged:", err)
	}
	if code, b := post(t, l, l.Key, "", `{}`); code == 503 {
		t.Error("the organisation is refused after a restart:", b)
	}
}

// docs/audit.md: the server refuses a key whose entry in the key file was edited.
func TestAttackKeyMovedToOtherOrganisation(t *testing.T) {
	l, art := build(t)
	release(t, l, "production", art, "succeeded") // the key is recorded for lab-org
	editKeys(t, l, func(list []map[string]any) []map[string]any {
		list[0]["organisation"] = "client-b"
		return list
	})
	body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
	if code, err := l.Call("POST", api, l.Key, body, nil); err != nil || code != 401 {
		t.Error("a key moved to another organisation was accepted:", code, err)
	}
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if code, err := l.Call("POST", api, l.Key, body, nil); err != nil || code != 401 {
		t.Error("accepted after a restart:", code, err)
	}
}

// AT-009, FR-009: the record shows each refused attempt of a valid key.
func TestAttackInvalidAttemptsAreRecorded(t *testing.T) {
	l, art := build(t)
	for name, body := range map[string]string{
		"another operation": `{"project":"payments","environment":"production","artifact":"` + art + `","operation":"delete"}`,
		"not JSON":          `x`, "too large": `{"project":"` + strings.Repeat("a", 200<<10) + `"}`,
		"unpinned artifact": `{"project":"payments","environment":"production","artifact":"registry/app:latest"}`,
	} {
		before := len(find(audit(t, l, "lab-org", ""), "refused"))
		if code, _ := post(t, l, l.Key, "", body); code != 400 && code != 413 {
			t.Fatal(name, code)
		}
		if len(find(audit(t, l, "lab-org", ""), "refused")) == before {
			t.Error("not in the audit record:", name)
		}
	}
}

// Many first uses of a new key together with RecordKeys and a revocation, then
// strange text of a gateway, then a restart.
func TestAttackKeyRaceAndStrangeText(t *testing.T) {
	l, art := build(t)
	key, k, err := l.Keys.Create("lab-org", "payments", "race", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			switch {
			case i == 15:
				if err := l.Keys.Revoke(k.ID); err != nil {
					t.Error(err)
				}
				l.Server.RecordKeys(context.Background())
			case i%10 == 0:
				l.Server.RecordKeys(context.Background())
			default:
				post(t, l, key, "", `{"project":"other","environment":"production","artifact":"`+art+`"}`)
			}
		})
	}
	wg.Wait()
	l.Server.RecordKeys(ctx)
	for _, reason := range []string{"a\x00b", "a\xffb", "</\u2028>\x1b[2J", strings.Repeat("e", 1000)} {
		if err := l.Client.Report(ctx, "", "", gateway.Refused, reason); err != nil {
			t.Error(err)
		}
	}
	for _, ids := range [][2]string{{"rel_x", ""}, {"", "gr_x"}, {"rel_\x00", "gr_x"}} {
		if err := l.Client.Report(ctx, ids[0], ids[1], gateway.Refused, "x"); err == nil {
			t.Error("accepted", ids)
		}
	}
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	created, revoked := 0, 0
	for _, e := range audit(t, l, "lab-org", "") {
		if strings.HasSuffix(e.Target, k.ID) {
			switch e.Action {
			case "key created":
				created++
			case "key revoked":
				revoked++
			}
		}
	}
	if created != 1 || revoked != 1 {
		t.Error("created", created, "revoked", revoked)
	}
}

// send calls a server without a network. The pipeline API needs no certificate.
func send(t *testing.T, h http.Handler, method, path, key, idem, body string) (int, server.Release) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Idempotency-Key", idem)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	var r server.Release
	if err := json.Unmarshal(res.Body.Bytes(), &r); err != nil {
		t.Error(err)
	}
	return res.Code, r
}

// Two organisations with opposite policies, 20 requests at once: every decision
// comes from the own policy, and answer, status and audit timeline agree.
func TestAttackTwoPoliciesAtOnce(t *testing.T) {
	l, art := build(t)
	keyB, _, err := l.Keys.Create("client-b", "payments", "b", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l.StopServer() // only one server can use the database
	db, err := store.Open(ctx, l.Database.Server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		if err := l.StartServer(); err != nil { // for Close
			t.Error(err)
		}
	})
	organisations := map[string]server.Organisation{}
	for name, c := range map[string]struct {
		level int
		mode  string
		key   ed25519.PrivateKey
	}{"lab-org": {2, "enforce", l.SignKey}, "client-b": {1, "enforce", l.SignKeyB}} {
		rules, err := policy.Load(fmt.Appendf(nil, `{"environments":{"production":{"gateway":"gw-a","projects":["payments"],"min_level":%d,"mode":"%s"},"trial":{"gateway":"gw-a","projects":["payments"],"min_level":2,"mode":"observe"}}}`, c.level, c.mode))
		if err != nil {
			t.Fatal(err)
		}
		records, err := db.Organisation(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		organisations[name] = server.Organisation{Rules: rules, SigningKey: c.key, Store: records}
	}
	s, err := server.New(server.Config{Organisations: organisations, Keys: l.Keys})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ids := map[string]bool{}
	for i := range 20 {
		wg.Go(func() {
			org, key := "lab-org", l.Key
			if i%2 == 1 {
				org, key = "client-b", keyB
			}
			env := []string{"production", "trial"}[i/2%2]
			code, r := send(t, s, "POST", "/api/v1/release-requests", key, fmt.Sprint("job-", i),
				`{"project":"payments","environment":"`+env+`","artifact":"`+art+`"}`)
			status, action, reasons := store.StatusPending, "allowed", 0
			if org == "lab-org" && env == "production" {
				status, action, reasons = store.StatusDenied, "denied", 1
			}
			would := env == "trial"
			if would {
				reasons = 1 // recorded as allowed, with a note
			}
			d := r.Decision
			if code != 201 || r.Status != status || d.WouldDeny != would || len(d.ReasonCodes) != reasons || d.Version != organisations[org].Rules.Version() {
				t.Error(org, env, code, r.Status, d)
			}
			_, again := send(t, s, "GET", "/api/v1/release-requests/"+r.ID, key, "", "")
			if again.Status != r.Status || !reflect.DeepEqual(again.Decision, d) {
				t.Error("status differs:", again.Decision, d)
			}
			list := audit(t, l, org, r.ID)
			if len(find(list, action)) != 1 || len(find(list, "requested")) != 1 || len(list) != 2 {
				t.Error(org, env, "audit:", list)
			}
			mu.Lock()
			defer mu.Unlock()
			ids[r.ID] = true
		})
	}
	wg.Wait()
	if len(ids) != 20 {
		t.Error(len(ids), "releases")
	}
}

// After a restart with a stricter policy, an old Idempotency-Key still shows the
// recorded decision, and a new request is decided by the new policy.
func TestAttackStricterPolicyAfterRestart(t *testing.T) {
	l, art := build(t)
	body := `{"project":"payments","environment":"production","artifact":"` + art + `"}`
	_, first := send(t, l.Server, "POST", "/api/v1/release-requests", l.Key, "old", body)
	l.StopServer()
	l.Policy = strings.Replace(Policy, `"min_level":1`, `"min_level":2`, 1)
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	code, old := send(t, l.Server, "POST", "/api/v1/release-requests", l.Key, "old", body)
	if code != 200 || old.ID != first.ID || !reflect.DeepEqual(old.Decision, first.Decision) {
		t.Error(code, old.Decision, first.Decision)
	}
	_, fresh := send(t, l.Server, "POST", "/api/v1/release-requests", l.Key, "new", body)
	if fresh.Status != store.StatusDenied || fresh.Decision.Version == first.Decision.Version {
		t.Error(fresh.Status, fresh.Decision)
	}
	// Recorded behaviour, from before task 1.5: the pending release is not decided again.
	g, err := l.Client.Grants(ctx, l.Gateway.Ledger())
	t.Log("grants for the release that was pending before the restart:", len(g), err)
}
