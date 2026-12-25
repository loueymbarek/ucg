//go:build unix

package lab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/grant"
	"guardian/internal/ids"
	"guardian/internal/ledger"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
)

// hacked signs what a hacked server could sign: any grant, but no policy.
func hacked(t *testing.T, l *Lab, art, version string, change func(*grant.Grant)) grant.Envelope {
	t.Helper()
	now := time.Now()
	_, digest, _ := strings.Cut(art, "@")
	g := grant.Grant{SchemaVersion: grant.SchemaVersion, ID: ids.New("gr_"), Nonce: "n", Organisation: "lab-org", Project: "payments", RequestID: ids.New("rel_"),
		Artifact: art, Digest: digest, Environment: "production", Operation: grant.OperationDeploy, Params: map[string]string{"replicas": "2"},
		GatewayID: "gw-a", GatewayEpoch: l.Gateway.Ledger().Epoch(), PolicyVersion: version, Level: 1, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(5 * time.Minute)}
	if change != nil {
		change(&g)
	}
	e, err := grant.Sign(g, l.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func signFor(t *testing.T, l *Lab, org, doc string, at time.Time, life time.Duration) (file []byte, version string) {
	t.Helper()
	file, err := policyfile.Sign([]byte(doc), org, l.PolicyKey, at, life)
	if err != nil {
		t.Fatal(err)
	}
	r, err := policy.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return file, r.Version()
}

// FR-102, AT-009: the gateway checks the policy itself. A hacked server signs
// every grant here, and nothing reaches production.
func TestGatewayChecksThePolicy(t *testing.T) {
	l, art := build(t)
	ctx, now := context.Background(), time.Now()
	good, version := signFor(t, l, "lab-org", l.Policy, now, time.Hour)
	otherOrg, _ := signFor(t, l, "client-b", l.Policy, now, time.Hour)
	expired, _ := signFor(t, l, "lab-org", l.Policy, now.Add(-48*time.Hour), 24*time.Hour)
	closed := strings.ReplaceAll(l.Policy, `"projects":["payments"]`, `"projects":["website"]`)
	noProject, closedVersion := signFor(t, l, "lab-org", closed, now, time.Hour)
	elsewhere := strings.ReplaceAll(l.Policy, `"gateway":"gw-a"`, `"gateway":"gw-c"`)
	otherGateway, elsewhereVersion := signFor(t, l, "lab-org", elsewhere, now, time.Hour)
	stricter := strings.ReplaceAll(l.Policy, `"min_level":1`, `"min_level":3`)
	level, strictVersion := signFor(t, l, "lab-org", stricter, now, time.Hour)
	_, serverKey, _ := ed25519.GenerateKey(rand.Reader)
	own, err := policyfile.Sign([]byte(l.Policy), "lab-org", serverKey, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	byGrantKey, err := policyfile.Sign([]byte(l.Policy), "lab-org", l.SignKey, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file    []byte
		version string
		change  func(*grant.Grant)
		want    string
	}{
		"no policy":                {nil, version, nil, "no policy"},
		"null":                     {[]byte("null"), version, nil, "no policy"},
		"changed":                  {[]byte(strings.Replace(string(good), `"payload": "ey`, `"payload": "ez`, 1)), version, nil, "signature"},
		"signed by the server":     {own, version, nil, "signature"},
		"signed with a grant key":  {byGrantKey, version, nil, "signature"},
		"of another organisation":  {otherOrg, version, nil, "another organisation"},
		"expired":                  {expired, version, nil, "expired"},
		"another version":          {good, "sha256:" + strings.Repeat("0", 64), nil, "another policy version"},
		"version of a softer one":  {level, version, nil, "another policy version"},
		"project is not allowed":   {noProject, closedVersion, nil, "project"},
		"another gateway":          {otherGateway, elsewhereVersion, nil, "another gateway"},
		"level is too low":         {level, strictVersion, nil, "level"},
		"environment is not there": {good, version, func(g *grant.Grant) { g.Environment = "moon" }, "environment"},
	} {
		t.Run(name, func(t *testing.T) {
			state := l.Config
			state.StateDir = t.TempDir()
			g, err := gateway.New(state, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			epoch := func(x *grant.Grant) {
				x.GatewayEpoch = g.Ledger().Epoch()
				if c.change != nil {
					c.change(x)
				}
			}
			if o := g.Process(ctx, hacked(t, l, art, c.version, epoch), c.file); o.Refused == nil || !strings.Contains(o.Refused.Error(), c.want) {
				t.Error(o.Refused, "want:", c.want)
			}
			if len(g.Ledger().Records()) != 0 {
				t.Error("a grant was reserved")
			}
		})
	}
	if _, n := l.Deployed(); n != 0 || l.Secrets.Reads.Load() != 0 {
		t.Fatal("something was deployed", n, l.Secrets.Reads.Load())
	}
	// The same grant with the right policy works, so the reasons above are the real ones.
	e := hacked(t, l, art, version, nil)
	if o := l.Gateway.Process(ctx, e, good); o.State != ledger.Succeeded {
		t.Fatal(o.Refused, o.Reason)
	}
	// A used grant is reported as used, whatever policy comes with it.
	for _, file := range [][]byte{good, nil, own, level} {
		if o := l.Gateway.Process(ctx, e, file); !errors.Is(o.Refused, ledger.ErrUsed) {
			t.Error(o.Refused)
		}
	}
}

// The gateway does not go back to an older policy, also after a restart and in a new epoch.
func TestGatewayRemembersTheNewestPolicy(t *testing.T) {
	l, art := build(t)
	ctx, now := context.Background(), time.Now()
	old, oldVersion := signFor(t, l, "lab-org", l.Policy, now.Add(-time.Hour), 24*time.Hour)
	strict := strings.ReplaceAll(l.Policy, `"min_level":1`, `"min_level":3`)
	newer, newVersion := signFor(t, l, "lab-org", strict, now, time.Hour)
	twin, twinVersion := signFor(t, l, "lab-org", l.Policy, now, time.Hour) // the same second, another content
	try := func(file []byte, version, want string) {
		t.Helper()
		if o := l.Gateway.Process(ctx, hacked(t, l, art, version, nil), file); o.Refused == nil || !strings.Contains(o.Refused.Error(), want) {
			t.Error(o.Refused, o.State, "want:", want)
		}
	}
	if o := l.Gateway.Process(ctx, hacked(t, l, art, oldVersion, nil), old); o.State != ledger.Succeeded {
		t.Fatal(o.Refused)
	}
	try(newer, newVersion, "level")
	try(old, oldVersion, "older")
	try(twin, twinVersion, "older")
	reopen := func() {
		t.Helper()
		var err error
		if l.Gateway, err = gateway.New(l.Config, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil); err != nil {
			t.Fatal(err)
		}
	}
	l.Gateway.Close()
	reopen()
	try(old, oldVersion, "older")
	l.Gateway.Close()
	if _, _, _, err := ledger.NewEpoch(gateway.LedgerPath(l.Config)); err != nil {
		t.Fatal(err)
	}
	reopen()
	try(old, oldVersion, "older")
	try(newer, newVersion, "level")
}

// A release that the old policy allowed is refused after a stricter one, and the
// pipeline hears why.
func TestStricterPolicyWorksAtOnce(t *testing.T) {
	l, art := build(t)
	params := map[string]string{"replicas": "2"}
	waiting, code, err := l.Ask("production", art, params)
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	issued, code, err := l.Ask("trial", art, params)
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	if list, _, err := l.Client.Grants(context.Background(), l.Gateway.Ledger()); err != nil || len(list) != 2 { // on the way when the policy changes
		t.Fatal(list, err)
	}
	l.StopServer()
	l.Policy = strings.ReplaceAll(l.Policy, `"min_level":1`, `"min_level":2`)
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if err := l.Gateway.Once(context.Background(), l.Client); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{waiting.ID, issued.ID} {
		if r, err := l.Status(id); err != nil || r.Status != "failed" || !strings.Contains(r.Reason, "policy version") {
			t.Error(r.Status, r.Reason, err)
		}
	}
	if _, n := l.Deployed(); n != 0 {
		t.Error("deployed")
	}
}

func TestServerSendsThePolicyWithGrants(t *testing.T) {
	l, art := build(t)
	list, file, err := l.Client.Grants(context.Background(), l.Gateway.Ledger())
	if err != nil || len(list) != 0 || file != nil {
		t.Fatal(list, string(file), err)
	}
	if _, code, err := l.Ask("production", art, map[string]string{"replicas": "2"}); err != nil || code != 201 {
		t.Fatal(code, err)
	}
	list, file, err = l.Client.Grants(context.Background(), l.Gateway.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	var got, want grant.Envelope
	if json.Unmarshal(file, &got) != nil || json.Unmarshal(l.Signed["lab-org"], &want) != nil || string(got.Payload) != string(want.Payload) || string(got.Signature) != string(want.Signature) {
		t.Error("not the signed policy of this organisation:", string(file))
	}
}

func TestGatewayNeedsAPolicyKey(t *testing.T) {
	l, _ := build(t)
	pub := l.SignKey.Public().(ed25519.PublicKey)
	c := l.Config
	c.StateDir = t.TempDir()
	for name, key := range map[string]ed25519.PublicKey{"none": nil, "too short": pub[:5], "the key for grants": pub} {
		if g, err := gateway.New(c, []ed25519.PublicKey{pub}, key, l.Secrets, nil); err == nil {
			g.Close()
			t.Error("accepted:", name)
		}
	}
}
