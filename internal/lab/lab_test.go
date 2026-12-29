//go:build unix

package lab

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/grant"
	"guardian/internal/ledger"
	"guardian/internal/server"
)

var ctx = context.Background()

func build(t *testing.T) (*Lab, string) {
	t.Helper()
	l, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	art, err := l.Build("v1")
	if err != nil {
		t.Fatal(err)
	}
	return l, art
}

func release(t *testing.T, l *Lab, env, art, status string) server.Release {
	t.Helper()
	r, err := l.Release(env, art)
	if err != nil || r.Status != status {
		t.Fatalf("status %q (%s), want %q; error %v", r.Status, r.Reason, status, err)
	}
	return r
}

func deployments(t *testing.T, l *Lab, want int) {
	t.Helper()
	if _, n := l.Deployed(); n != want {
		t.Fatalf("%d deployments, want %d", n, want)
	}
}

// grants asks for a release and returns the signed grant without processing it.
func grants(t *testing.T, l *Lab, art string) grant.Envelope {
	t.Helper()
	if _, code, err := l.Ask("production", art, map[string]string{"replicas": "1"}); err != nil || code != 201 {
		t.Fatal(code, err)
	}
	g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger())
	if err != nil || len(g) == 0 {
		t.Fatal(len(g), err)
	}
	return g[len(g)-1]
}

func TestValidRelease(t *testing.T) {
	l, art := build(t)
	release(t, l, "production", art, "succeeded")
	if app, n := l.Deployed(); app != "v1" || n != 1 {
		t.Fatal(app, n)
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil { // nothing more to do
		t.Fatal(err)
	}
	deployments(t, l, 1)
	left, _ := filepath.Glob(filepath.Join(l.Dir, "gateway", "staging", "*"))
	if len(left) != 0 {
		t.Fatal("copies left behind:", left)
	}
}

func TestSwappedArtifact(t *testing.T) {
	l, art := build(t)
	if _, err := l.Build("v1 with a backdoor"); err != nil {
		t.Fatal(err)
	}
	r := release(t, l, "production", art, "failed")
	if !strings.HasPrefix(r.Reason, "artifact swapped") || l.Secrets.Reads.Load() != 0 {
		t.Fatal(r.Reason, l.Secrets.Reads.Load())
	}
	deployments(t, l, 0)
	// Putting the right artifact back does not revive the grant.
	if _, err := l.Build("v1"); err != nil {
		t.Fatal(err)
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	deployments(t, l, 0)
}

func TestSymlinkCannotLeaveArtifactDirectory(t *testing.T) {
	l, art := build(t)
	p := filepath.Join(l.Artifacts, "payments.tar")
	outside := filepath.Join(l.Dir, "outside")
	if err := errors.Join(os.Rename(p, outside), os.Symlink(outside, p)); err != nil {
		t.Fatal(err)
	}
	release(t, l, "production", art, "failed")
	deployments(t, l, 0)
}

// AT-018: 20 simultaneous uses of one grant.
func TestReusedGrant(t *testing.T) {
	l, art := build(t)
	g := grants(t, l, art)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, used := 0, 0
	for range 20 {
		wg.Go(func() {
			o := l.Gateway.Process(ctx, g, l.Signed["lab-org"])
			mu.Lock()
			defer mu.Unlock()
			if o.State == ledger.Succeeded {
				done++
			} else if errors.Is(o.Refused, ledger.ErrUsed) {
				used++
			}
		})
	}
	wg.Wait()
	if done != 1 || used != 19 || l.Secrets.Reads.Load() != 1 {
		t.Fatal(done, used, l.Secrets.Reads.Load())
	}
	deployments(t, l, 1)
}

func reopen(t *testing.T, l *Lab) {
	t.Helper()
	g, err := gateway.New(l.Config, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Gateway = g
}

// A gateway that stops between reservation and result never deploys again.
func TestCrashAfterReservation(t *testing.T) {
	l, art := build(t)
	g := grants(t, l, art)
	v, err := grant.Verify(g, grant.Expected{Keys: map[string]ed25519.PublicKey{g.KeyID: l.SignKey.Public().(ed25519.PublicKey)}, Organisation: "lab-org", GatewayID: "gw-a", Epoch: l.Gateway.Ledger().Epoch()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Gateway.Ledger().Reserve(v.ID, v.RequestID, v.Digest); err != nil {
		t.Fatal(err)
	}
	l.Gateway.Close()
	reopen(t, l)
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	if r, err := l.Status(v.RequestID); err != nil || r.Status != "unknown" {
		t.Fatal(r.Status, err)
	}
	deployments(t, l, 0)
}

// A ledger restored from a backup is noticed before anything is deployed.
func TestRestoredLedger(t *testing.T) {
	l, art := build(t)
	path := gateway.LedgerPath(l.Config)
	backup := func() []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	empty := backup()
	release(t, l, "production", art, "succeeded")
	// This copy was taken in the middle of a deployment. Opening it adds a line, so its
	// length alone would look right.
	mid := strings.Join(strings.SplitAfter(string(backup()), "\n")[:2], "")
	pending := grants(t, l, art)
	for name, b := range map[string][]byte{"before": empty, "during": []byte(mid)} {
		l.Gateway.Close()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		reopen(t, l)
		if err := l.Gateway.Once(ctx, l.Client); !errors.Is(err, gateway.ErrRollback) {
			t.Fatalf("%s: %v", name, err)
		}
		deployments(t, l, 1)
	}
	l.Gateway.Close()
	if _, _, _, err := ledger.NewEpoch(path); err != nil {
		t.Fatal(err)
	}
	reopen(t, l)
	if o := l.Gateway.Process(ctx, pending, l.Signed["lab-org"]); !errors.Is(o.Refused, grant.ErrEpoch) {
		t.Fatalf("old grant: %+v", o)
	}
	release(t, l, "production", art, "succeeded") // work continues in the new epoch
	deployments(t, l, 2)
}

// AT-019: a gateway cannot act for another one, and a pipeline cannot act as a gateway.
func TestGatewayIdentity(t *testing.T) {
	l, art := build(t)
	g := grants(t, l, art)
	b, err := l.GatewayClient("lab-org", "gw-b")
	if err != nil {
		t.Fatal(err)
	}
	own, _, err := b.Grants(ctx, l.Gateway.Ledger())
	if err != nil || len(own) != 0 {
		t.Fatal("gateway B received", len(own), err)
	}
	b.ID = "gw-a"
	if _, _, err := b.Grants(ctx, l.Gateway.Ledger()); err == nil {
		t.Fatal("gateway B read the grants of gateway A")
	}
	other := l.Config
	other.ID, other.StateDir = "gw-b", filepath.Join(l.Dir, "gateway-b")
	gb, err := gateway.New(other, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gb.Close()
	if o := gb.Process(ctx, g, l.Signed["lab-org"]); !errors.Is(o.Refused, grant.ErrGateway) {
		t.Fatalf("gateway B: %+v", o)
	}
	for _, path := range []string{"/api/v1/gateways/gw-a/grants", "/api/v1/gateways/gw-a/ledger"} {
		if code, err := l.Call("GET", path, l.Key, nil, nil); err != nil || code != 403 {
			t.Fatal(path, code, err)
		}
	}
	if code, err := l.Call("POST", "/api/v1/gateways/gw-a/results", l.Key, server.Result{}, nil); err != nil || code != 403 {
		t.Fatal(code, err)
	}
}

// AT-025: hostile parameters never reach the command.
func TestHostileParameters(t *testing.T) {
	l, art := build(t)
	for _, v := range []string{"1; id", "$(id)", "`id`", "-1", "--force", "1\n2", "", "123", "1 2", "{param.replicas}", "١"} {
		r, code, err := l.Ask("production", art, map[string]string{"replicas": v})
		if err != nil || code != 201 {
			t.Fatal(v, code, err)
		}
		if err := l.Gateway.Once(ctx, l.Client); err != nil {
			t.Fatal(err)
		}
		if r, err = l.Status(r.ID); err != nil || r.Status != "failed" {
			t.Errorf("%q: %s %v", v, r.Status, err)
		}
	}
	for _, p := range []map[string]string{nil, {"replicas": "1", "extra": "1"}} {
		r, _, err := l.Ask("production", art, p)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Gateway.Once(ctx, l.Client); err != nil {
			t.Fatal(err)
		}
		if r, _ = l.Status(r.ID); r.Status != "failed" {
			t.Errorf("%v: %s", p, r.Status)
		}
	}
	deployments(t, l, 0)
	if l.Secrets.Reads.Load() != 0 {
		t.Fatal("credential was read")
	}
}

func TestPipelineKeys(t *testing.T) {
	l, art := build(t)
	other, _, err := l.Keys.Create("lab-org", "website", "x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expired, _, err := l.Keys.Create("lab-org", "payments", "x", time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	revoked, k, err := l.Keys.Create("lab-org", "payments", "y", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body := server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art}
	if code, _ := l.Call("POST", "/api/v1/release-requests", revoked, body, nil); code != 201 {
		t.Fatal("before revocation:", code)
	}
	if err := l.Keys.Revoke(k.ID); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key  string
		code int
	}{"none": {"", 401}, "invented": {"ucgk_000000000000_00", 401}, "changed": {l.Key[:len(l.Key)-1] + "x", 401}, "expired": {expired, 401}, "revoked": {revoked, 401}, "other project": {other, 403}} {
		if code, err := l.Call("POST", "/api/v1/release-requests", c.key, body, nil); err != nil || code != c.code {
			t.Errorf("%s: %d %v", name, code, err)
		}
	}
	r, _, _ := l.Ask("production", art, nil)
	if code, _ := l.Call("GET", "/api/v1/release-requests/"+r.ID, other, nil, nil); code != 404 {
		t.Error("another project can read the release:", code)
	}
	raw, _ := os.ReadFile(l.Keys.Path)
	if strings.Contains(string(raw), l.Key) {
		t.Error("the key itself is stored")
	}
}

func TestPolicyLevels(t *testing.T) {
	l, art := build(t)
	if r, _, err := l.Ask("sensitive", art, nil); err != nil || r.Status != "denied" || len(r.Decision.Reasons) == 0 {
		t.Fatal(r.Status, err)
	}
	// FR-100: what the pipeline says about itself is not even accepted.
	for _, claim := range []string{`"assurance_level":4`, `"level":4`, `"status":"success"`, `"decision":{"allow":true}`} {
		if code, _ := post(t, l, l.Key, "", `{"project":"payments","environment":"sensitive","artifact":"`+art+`",`+claim+`}`); code != 400 {
			t.Error(claim, code)
		}
	}
	if r := release(t, l, "trial", art, "succeeded"); !r.Decision.WouldDeny || !slices.Equal(r.Decision.ReasonCodes, []string{"LEVEL_TOO_LOW"}) {
		t.Fatal("observe mode did not record the problem")
	} else if r.Decision.Mode != "observe" || r.Decision.MinLevel != 2 || r.Level != 1 {
		t.Error(r.Decision)
	}
	if _, code, err := l.Ask("production", "registry.example.tn/app:latest", nil); err != nil || code != 400 {
		t.Fatal("tag accepted:", code, err)
	}
}

// The gateway's own list holds even if the server signs something else (SEC-022).
func TestCompromisedServer(t *testing.T) {
	l, art := build(t)
	now := time.Now().UTC()
	good := grant.Grant{SchemaVersion: 1, ID: "gr_x", Nonce: "n", Organisation: "lab-org", Project: "payments", RequestID: "rel_x", Artifact: art, Digest: art[strings.Index(art, "@")+1:],
		Environment: "production", Operation: "deploy", Params: map[string]string{"replicas": "1"}, GatewayID: "gw-a", GatewayEpoch: l.Gateway.Ledger().Epoch(), PolicyVersion: "p", NotBefore: now, ExpiresAt: now.Add(time.Minute)}
	for name, change := range map[string]func(*grant.Grant){
		"project":     func(g *grant.Grant) { g.Project = "website" },
		"environment": func(g *grant.Grant) { g.Environment = "sensitive" },
		"artifact":    func(g *grant.Grant) { g.Artifact = strings.Replace(g.Artifact, "payments.tar", "other.tar", 1) },
		"kind":        func(g *grant.Grant) { g.Artifact = strings.Replace(g.Artifact, "file:payments.tar", "payments", 1) },
	} {
		g := good
		change(&g)
		e, err := grant.Sign(g, l.SignKey)
		if err != nil {
			t.Fatal(err)
		}
		if o := l.Gateway.Process(ctx, e, l.Signed["lab-org"]); o.Refused == nil {
			t.Errorf("%s: %+v", name, o)
		}
	}
	deployments(t, l, 0)
}

func TestServerRestartAndIdempotency(t *testing.T) {
	l, art := build(t)
	done := release(t, l, "production", art, "succeeded")
	waiting, _, err := l.Ask("production", art, map[string]string{"replicas": "1"})
	if err != nil {
		t.Fatal(err)
	}
	l.StopServer()
	if err := l.Gateway.Once(ctx, l.Client); err == nil {
		t.Fatal("no error while the server is down")
	}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if r, err := l.Status(done.ID); err != nil || r.Status != "succeeded" {
		t.Fatal(r.Status, err)
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	if r, err := l.Status(waiting.ID); err != nil || r.Status != "succeeded" {
		t.Fatal(r.Status, err)
	}
	deployments(t, l, 2)
}

func TestCommandTimeoutIsUnknown(t *testing.T) {
	l, art := build(t)
	l.Gateway.Close()
	script := filepath.Join(l.Dir, "slow.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n(sleep 3; echo late >> \"$1/log\") &\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	l.Config.Commands[0].Argv, l.Config.Commands[0].TimeoutSeconds = []string{script, l.Production}, 1
	reopen(t, l)
	start := time.Now()
	release(t, l, "production", art, "unknown")
	if time.Since(start) > 10*time.Second {
		t.Fatal("the command was not stopped")
	}
	time.Sleep(3 * time.Second)
	deployments(t, l, 0) // the background child was stopped too
}

// FR-141: without a line in the ledger there is no deployment, and nobody reads the password.
func TestLedgerThatCannotBeWritten(t *testing.T) {
	l, art := build(t)
	release(t, l, "production", art, "succeeded")
	reads := l.Secrets.Reads.Load()
	e := grants(t, l, art)
	l.Gateway.Ledger().Close()
	if o := l.Gateway.Process(ctx, e, l.Signed["lab-org"]); o.Refused == nil || errors.Is(o.Refused, ledger.ErrUsed) {
		t.Errorf("%+v", o)
	}
	deployments(t, l, 1)
	if n := l.Secrets.Reads.Load(); n != reads {
		t.Error("the password was read")
	}
}
