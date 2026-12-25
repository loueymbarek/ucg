//go:build unix

package lab

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"guardian/internal/ledger"
	"guardian/internal/policy"
	"guardian/internal/server"
	"guardian/internal/store/storetest"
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
