//go:build unix

package lab

import (
	"crypto/ed25519"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The exact end of a policy: one microsecond before it there is a grant, which
// ends with the policy; at the end there is nothing, also when asked again.
func TestAttackExactEndOfPolicy(t *testing.T) {
	l, art := build(t)
	var clock atomic.Pointer[time.Time]
	now := time.Now().Add(time.Second).UTC().Truncate(time.Microsecond)
	end := now.Add(time.Hour)
	set := func(at time.Time) { clock.Store(&at) }
	set(end.Add(-time.Minute))
	l.Now = func() time.Time { return *clock.Load() }
	var err error
	if l.Key, _, err = l.Keys.Create("lab-org", "payments", "long", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	restart(t, l, map[string][]byte{"lab-org": sign(t, l, "lab-org", Policy, now, time.Hour), "client-b": l.Signed["client-b"]})
	body := fmt.Sprintf(`{"project":"payments","environment":"production","artifact":%q,"params":{"replicas":"1"}}`, art)
	code, first := send(t, l.Server, "POST", api, l.Key, "again", body)
	if code != 201 || first.Status != "pending" {
		t.Fatal(code, first.Status)
	}
	set(end.Add(-time.Microsecond))
	g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger())
	if err != nil || len(g) != 1 {
		t.Fatal(len(g), err)
	}
	if e := grantOf(t, g[0]).ExpiresAt; !e.Equal(end) {
		t.Error("the grant ends at", e, "the policy at", end)
	}
	_, pending := ask(t, l, l.Key, art)
	if pending.Status != "pending" {
		t.Fatal(pending.Status)
	}
	set(end)
	if g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger()); err != nil || len(g) != 0 {
		t.Error("grants at the end:", len(g), err)
	}
	if _, r := ask(t, l, l.Key, art); r.Status != "denied" {
		t.Error("at the end:", r.Status)
	}
	if code, r := send(t, l.Server, "POST", api, l.Key, "again", body); code != 200 || r.ID != first.ID {
		t.Error("repeat:", code, r.ID)
	}
	if n := len(find(audit(t, l, "lab-org", pending.ID), "grant issued")); n != 0 {
		t.Error(n, "grants for the pending release")
	}
}

// A new policy key does not bring an older policy back, and neither does the
// same time of signing with another key.
func TestAttackOldPolicyWithAnotherKey(t *testing.T) {
	l, art := build(t)
	now := time.Now().UTC()
	used := sign(t, l, "lab-org", Policy, now.Add(2*time.Second), time.Hour)
	restart(t, l, map[string][]byte{"lab-org": used, "client-b": l.Signed["client-b"]})
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	l.PolicyKey = key
	b := sign(t, l, "client-b", Policy, now.Add(3*time.Second), time.Hour)
	for name, at := range map[string]time.Time{"older": now.Add(time.Second), "same time": now.Add(2 * time.Second)} {
		restart(t, l, map[string][]byte{"lab-org": sign(t, l, "lab-org", Policy, at, time.Hour), "client-b": b})
		if code, _ := ask(t, l, l.Key, art); code != 503 {
			t.Error(name, code)
		}
	}
}

// Requests and collections at the same time as the policy ends. Run with -race.
func TestAttackRequestsWhileThePolicyEnds(t *testing.T) {
	l, art := build(t)
	var ahead atomic.Int64
	l.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	now := time.Now().UTC().Truncate(time.Microsecond)
	end := now.Add(time.Hour)
	var err error
	if l.Key, _, err = l.Keys.Create("lab-org", "payments", "long", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	restart(t, l, map[string][]byte{"lab-org": sign(t, l, "lab-org", Policy, now, time.Hour), "client-b": l.Signed["client-b"]})
	ahead.Store(int64(time.Hour - time.Second))
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 8 {
				_, r := ask(t, l, l.Key, art)
				if r.Status == "pending" && !r.Created.Before(end) {
					t.Error("allowed at", r.Created, "after", end)
				}
				g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger())
				if err != nil {
					continue // waited too long for its turn
				}
				for _, e := range g {
					if x := grantOf(t, e); x.ExpiresAt.After(end) || !x.IssuedAt.Before(end) {
						t.Error("grant from", x.IssuedAt, "until", x.ExpiresAt, "policy until", end)
					}
				}
			}
		})
	}
	wg.Wait()
	time.Sleep(time.Second)
	if g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger()); err != nil || len(g) != 0 {
		t.Error("after the end:", len(g), err)
	}
}
