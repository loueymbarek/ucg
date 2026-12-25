//go:build unix

package lab

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"guardian/internal/policyfile"
	"guardian/internal/server"
)

// restart starts the server again, with these policy files instead of the ones that the lab signs.
func restart(t *testing.T, l *Lab, files map[string][]byte) {
	t.Helper()
	l.StopServer()
	l.Signed = files
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
}

func ask(t *testing.T, l *Lab, key, art string) (int, server.Release) {
	t.Helper()
	var r server.Release
	code, err := l.Call("POST", api, key, server.ReleaseRequest{Project: "payments", Environment: "production", Artifact: art, Params: map[string]string{"replicas": "1"}}, &r)
	if err != nil {
		t.Fatal(err)
	}
	return code, r
}

func sign(t *testing.T, l *Lab, org, doc string, at time.Time, life time.Duration) []byte {
	t.Helper()
	b, err := policyfile.Sign([]byte(doc), org, l.PolicyKey, at, life)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// AT-015: a policy that is not right is not activated. Only that organisation stops.
func TestBadPolicyStopsOneOrganisation(t *testing.T) {
	l, art := build(t)
	b := second(t, l)
	good := l.Signed["lab-org"]
	changed := bytes.Replace(good, []byte(`"payload": "`), []byte(`"payload": "AAAA`), 1)
	if bytes.Equal(good, changed) {
		t.Fatal("nothing changed")
	}
	for name, file := range map[string][]byte{"unsigned": []byte(Policy), "changed": changed, "of client-b": l.Signed["client-b"], "missing": {}} {
		restart(t, l, map[string][]byte{"lab-org": file, "client-b": l.Signed["client-b"]})
		b.conn.Base = l.Web.URL
		if code, _ := ask(t, l, l.Key, art); code != 503 {
			t.Error(name, code)
		}
		if _, _, err := l.Client.Grants(ctx, l.Gateway.Ledger()); err == nil {
			t.Error(name, "grants")
		}
		if code, _ := ask(t, l, b.key, art); code != 201 {
			t.Error("client-b with", name, code)
		}
	}
	restart(t, l, map[string][]byte{"lab-org": good, "client-b": l.Signed["client-b"]})
	release(t, l, "production", art, "succeeded")
}

func TestOldPolicyDoesNotComeBack(t *testing.T) {
	l, art := build(t)
	b := l.Signed["client-b"]
	now := time.Now()
	weak, strict := Policy, strings.Replace(Policy, `"min_level":1`, `"min_level":2`, 1)
	first := l.Signed["lab-org"]
	second := sign(t, l, "lab-org", strict, now.Add(time.Second), time.Hour)
	restart(t, l, map[string][]byte{"lab-org": second, "client-b": b})
	if code, r := ask(t, l, l.Key, art); code != 201 || r.Status != "denied" {
		t.Fatal(code, r.Status)
	}
	for name, file := range map[string][]byte{"older": first, "same time": sign(t, l, "lab-org", weak, now.Add(time.Second), time.Hour), "same time, longer": sign(t, l, "lab-org", strict, now.Add(time.Second), 2*time.Hour)} {
		for range 2 {
			restart(t, l, map[string][]byte{"lab-org": file, "client-b": b})
			if code, _ := ask(t, l, l.Key, art); code != 503 {
				t.Error(name, code)
			}
		}
	}
	// The newest one again, then the old content with a new signature.
	restart(t, l, map[string][]byte{"lab-org": second, "client-b": b})
	restart(t, l, map[string][]byte{"lab-org": sign(t, l, "lab-org", weak, now.Add(2*time.Second), time.Hour), "client-b": b})
	release(t, l, "production", art, "succeeded")
	list := find(audit(t, l, "lab-org", ""), "policy in use")
	if len(list) != 3 {
		t.Fatal(list)
	}
	for _, e := range list {
		if !strings.Contains(e.Detail, "signed with key ") || !strings.Contains(e.Detail, "valid until 20") {
			t.Error(e.Detail)
		}
	}
}

func TestPolicyExpiresWhileTheServerRuns(t *testing.T) {
	l, art := build(t)
	var ahead time.Duration
	l.Now = func() time.Time { return time.Now().Add(ahead) }
	now := time.Now().Add(time.Second)
	var err error
	if l.Key, _, err = l.Keys.Create("lab-org", "payments", "long", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	restart(t, l, map[string][]byte{"lab-org": sign(t, l, "lab-org", Policy, now, time.Hour), "client-b": l.Signed["client-b"]})

	ahead = 59*time.Minute + 50*time.Second // the grant must not live longer than the policy
	ask(t, l, l.Key, art)
	ask(t, l, l.Key, art)
	g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger())
	if err != nil || len(g) != 2 {
		t.Fatal(len(g), err)
	}
	if grantOf(t, g[0]).ExpiresAt.After(now.Add(time.Hour + time.Second)) {
		t.Error("the grant lives longer than the policy:", grantOf(t, g[0]).ExpiresAt)
	}
	_, late := ask(t, l, l.Key, art)
	if late.Status != "pending" {
		t.Fatal(late.Status)
	}

	ahead = time.Hour + time.Minute
	code, r := ask(t, l, l.Key, art)
	if code != 201 || r.Status != "denied" || strings.Join(r.Decision.ReasonCodes, ",") != "POLICY_EXPIRED" || r.Decision.Version == "" {
		t.Error(code, r)
	}
	if g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger()); err != nil || len(g) != 0 {
		t.Error("grants after the end of the policy:", len(g), err)
	}
	// No grant was made for it, not even one that is already too old.
	if n := len(find(audit(t, l, "lab-org", late.ID), "grant issued")); n != 0 {
		t.Error(n, "grants issued after the end of the policy")
	}
	// A deployment that began in time can still report.
	x := grantOf(t, g[0])
	if err := l.Client.Report(ctx, x.RequestID, x.ID, "SUCCEEDED", ""); err != nil {
		t.Error(err)
	}
	if n := len(find(audit(t, l, "lab-org", r.ID), "denied")); n != 1 {
		t.Error(n, "denials recorded")
	}
	// Also when the server starts with an expired policy.
	restart(t, l, l.Signed)
	if _, r := ask(t, l, l.Key, art); r.Status != "denied" {
		t.Error(r.Status)
	}
	y := grantOf(t, g[1])
	if err := l.Client.Report(ctx, y.RequestID, y.ID, "FAILED", ""); err != nil {
		t.Error("report after a restart:", err)
	}
}

// The key that signs grants is on the server, so it must not sign policies.
func TestGrantKeyCannotSignPolicies(t *testing.T) {
	l, art := build(t)
	file, err := policyfile.Sign([]byte(Policy), "lab-org", l.SignKey, time.Now().Add(time.Second), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	old := l.PolicyKey
	l.PolicyKey = l.SignKey // also as the public key that the server trusts
	restart(t, l, map[string][]byte{"lab-org": file, "client-b": sign(t, l, "client-b", Policy, time.Now().Add(time.Second), time.Hour)})
	if code, _ := ask(t, l, l.Key, art); code != 503 {
		t.Error(code)
	}
	// Also not the grant key of another organisation.
	if n := l.Server.Usable(); n != 0 {
		t.Error(n, "organisations use a policy signed with a grant key")
	}
	l.PolicyKey = old
}

func TestNoOrganisationHasAPolicy(t *testing.T) {
	l, _ := build(t)
	l.StopServer()
	l.Signed = map[string][]byte{"lab-org": []byte(Policy), "client-b": []byte(Policy)}
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if n := l.Server.Usable(); n != 0 {
		t.Error(n, "organisations are usable")
	}
}
