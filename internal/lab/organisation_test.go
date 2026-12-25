//go:build unix

package lab

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/grant"
	"guardian/internal/ledger"
	"guardian/internal/server"
	"guardian/internal/store/storetest"
)

// client is organisation client-b in a lab: the same project, environment and
// gateway names as lab-org, but its own key, gateway and production.
type client struct {
	key        string
	conn       *gateway.Client
	gateway    *gateway.Gateway
	production string
}

func second(t *testing.T, l *Lab) client {
	t.Helper()
	c := client{production: filepath.Join(l.Dir, "production-b")}
	var err error
	if c.key, _, err = l.Keys.Create("client-b", "payments", "lab", time.Hour); err != nil {
		t.Fatal(err)
	}
	if c.conn, err = l.GatewayClient("client-b", "gw-a"); err != nil {
		t.Fatal(err)
	}
	cfg := l.Config
	cfg.Organisation, cfg.StateDir, cfg.Commands = "client-b", filepath.Join(l.Dir, "gateway-client-b"), nil
	for _, m := range l.Config.Commands {
		m.Argv = append([]string{}, m.Argv...)
		m.Argv[2] = c.production
		cfg.Commands = append(cfg.Commands, m)
	}
	if err := os.Mkdir(c.production, 0o700); err != nil {
		t.Fatal(err)
	}
	if c.gateway, err = gateway.New(cfg, []ed25519.PublicKey{l.SignKeyB.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.gateway.Close() })
	return c
}

func (c client) deployments() int {
	b, _ := os.ReadFile(filepath.Join(c.production, "log"))
	return strings.Count(string(b), "\n")
}

func grantOf(t *testing.T, e grant.Envelope) (g grant.Grant) {
	t.Helper()
	if err := json.Unmarshal(e.Payload, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func requestID(t *testing.T, e grant.Envelope) (id, grantID string) {
	t.Helper()
	g := grantOf(t, e)
	return g.RequestID, g.ID
}

const api = "/api/v1/release-requests"

// AT-001 through the API: pipelines.
func TestPipelinesOfTwoOrganisations(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	mine, _, err := l.Ask("production", art, map[string]string{"replicas": "1"})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := l.Call("GET", api+"/"+mine.ID, b.key, nil, nil); err != nil || code != 404 {
		t.Error("client-b reads a release of lab-org:", code, err)
	}
	// The same idempotency key in both is two requests.
	body := `{"project":"payments","environment":"production","artifact":"` + art + `","params":{"replicas":"1"}}`
	if code, _ := post(t, l, l.Key, "job-1", body); code != 201 {
		t.Fatal(code)
	}
	if code, b := post(t, l, b.key, "job-1", body); code != 201 {
		t.Error("idempotency key shared between organisations:", code, b)
	}
	if err := b.gateway.Once(ctx, b.conn); err != nil {
		t.Fatal(err)
	}
	if b.deployments() != 1 {
		t.Error(b.deployments(), "deployments at client-b")
	}
	deployments(t, l, 0)
	// Nobody can name an organisation in the request.
	for _, field := range []string{"organisation", "tenant", "tenant_id"} {
		if code, _ := post(t, l, b.key, "", strings.Replace(body, "{", `{"`+field+`":"lab-org",`, 1)); code != 400 {
			t.Error(field, code)
		}
	}
}

// AT-001 through the API: gateways with the same name.
func TestGatewaysOfTwoOrganisations(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	g := grants(t, l, art)
	if own, _, err := b.conn.Grants(ctx, b.gateway.Ledger()); err != nil || len(own) != 0 {
		t.Fatal("client-b's gateway received", len(own), err)
	}
	if o := b.gateway.Process(ctx, g, l.Signed["client-b"]); o.Refused == nil {
		t.Fatal("client-b's gateway used a grant of lab-org")
	}
	// The signature alone is enough to refuse it, even if the organisation were not compared.
	epoch := l.Gateway.Ledger().Epoch()
	key := l.SignKeyB.Public().(ed25519.PublicKey)
	if _, err := grant.Verify(g, grant.Expected{Keys: map[string]ed25519.PublicKey{grant.KeyID(key): key}, Organisation: "lab-org", GatewayID: "gw-a", Epoch: epoch}, time.Now()); !errors.Is(err, grant.ErrSignature) {
		t.Fatal(err)
	}
	id, gid := requestID(t, g)
	if err := b.conn.Report(ctx, id, gid, ledger.Succeeded, ""); err == nil {
		t.Fatal("client-b reported a result for lab-org")
	}
	if r, err := l.Status(id); err != nil || r.Status != "deploying" {
		t.Fatal(r.Status, err)
	}
	// The ledger positions are separate too: b was at the start of its own ledger.
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	deployments(t, l, 1)
	if b.deployments() != 0 {
		t.Fatal("client-b deployed")
	}
}

func TestIdentityWithoutKnownOrganisation(t *testing.T) {
	l, art := build(t)
	body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
	unknown, _, err := l.Keys.Create("client-c", "payments", "x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if code, err := l.Call("POST", api, unknown, body, nil); err != nil || code != 401 {
		t.Error("key of an unknown organisation:", code, err)
	}
	if _, _, err := l.Keys.Create("", "payments", "x", time.Hour); err == nil {
		t.Error("made a key without an organisation")
	}
	// A key file from before task 1.3.
	raw, err := os.ReadFile(l.Keys.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Keys.Path, []byte(strings.ReplaceAll(string(raw), `"organisation"`, `"note"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := l.Call("POST", api, l.Key, body, nil); err != nil || code != 401 {
		t.Error("key without an organisation:", code, err)
	}
	c, err := l.GatewayClient("client-c", "gw-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Grants(ctx, l.Gateway.Ledger()); err == nil {
		t.Error("gateway of an unknown organisation accepted")
	}
}

func TestDamagedOrganisationDoesNotStopTheOthers(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	l.StopServer()
	if err := storetest.Exec(l.Database.Admin, "alter table ucg.audit_events disable trigger all; update ucg.audit_events set hash = 'x' where tenant_id = 'client-b'; alter table ucg.audit_events enable trigger all"); err != nil {
		t.Fatal(err)
	}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	b.conn.Base = l.Web.URL
	release(t, l, "production", art, "succeeded")
	body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
	if code, err := l.Call("POST", api, b.key, body, nil); err != nil || code != 503 {
		t.Error("damaged organisation:", code, err)
	}
	if _, _, err := b.conn.Grants(ctx, b.gateway.Ledger()); err == nil {
		t.Error("grants from a damaged organisation")
	}
}

func TestBothOrganisationsAtOnce(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := map[string][]string{} // by key
	for i := range 20 {
		key := []string{l.Key, b.key}[i%2]
		wg.Go(func() {
			var r server.Release
			code, err := l.Call("POST", api, key, server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art, Params: map[string]string{"replicas": "1"}}, &r)
			if err != nil || code != 201 {
				t.Error(code, err)
			}
			mu.Lock()
			made[key] = append(made[key], r.ID)
			mu.Unlock()
		})
	}
	wg.Wait()
	wg.Go(func() {
		if err := l.Gateway.Once(ctx, l.Client); err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		if err := b.gateway.Once(ctx, b.conn); err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	deployments(t, l, 10)
	if b.deployments() != 10 {
		t.Error(b.deployments(), "deployments at client-b")
	}
	for key, list := range made {
		for other := range made {
			want := 200
			if other != key {
				want = 404
			}
			for _, id := range list {
				if code, err := l.Call("GET", api+"/"+id, other, nil, nil); err != nil || code != want {
					t.Error(id, code, "want", want, err)
				}
			}
		}
	}
}
