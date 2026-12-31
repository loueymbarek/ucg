//go:build unix

package lab

import (
	"strings"
	"testing"
	"time"

	"guardian/internal/evidence"
)

// The night scan fails, the next one does not finish. The release must not go on with the older
// passed result of its own run: not at the request and not at the gateway (ADR-0041, AT-004).
func TestAttackChecksSkippedScanHidesAFailure(t *testing.T) {
	p := newProving(t)
	p.requiring(t, "trial", secretsCheck, evidenceKeys(p.scanner, p.build))
	send := func(run, status string, ago time.Duration) {
		t.Helper()
		r := p.result(func(r *evidence.Result) { r.Run, r.Status, r.Finished = run, status, p.clock().Add(-ago) })
		if a, code := p.sends(t, p.Key, "payments", p.signed(t, r, p.art, p.scanner)); code != 201 {
			t.Fatal(a, code)
		}
	}
	send("lab-1", "passed", 30*time.Minute)
	send("night-1", "failed", 20*time.Minute)
	p.wants(t, "trial", "denied", "FAILED (CHECK_FAILED)")
	send("night-2", "incomplete", 10*time.Minute)
	p.wants(t, "trial", "denied", "FAILED (CHECK_FAILED)")
	p.once(t, 0)
}

// People approve while the evidence turns bad: there is no grant.
func TestAttackChecksEvidenceTurnsBadWhileAPersonDecides(t *testing.T) {
	p := newProving(t)
	keys := evidenceKeys(p.scanner, p.build)
	p.requiring(t, "production", secretsCheck, keys)
	send := func(status string, ago time.Duration) {
		t.Helper()
		r := p.result(func(r *evidence.Result) { r.Run, r.Status, r.Finished = "1001", status, p.clock().Add(-ago) })
		p.sends(t, p.Key, "payments", p.signed(t, r, p.art, p.scanner))
	}
	send("passed", time.Hour)
	a := p.asks(t, "production", "42")
	if a.Status != "waiting_approval" {
		t.Fatalf("%+v", a)
	}
	send("failed", time.Minute)
	p.says("owner", a.ID, "approve")
	p.says("admin", a.ID, "approve")
	p.deploys(t, 0)
	if s := p.state(t, a.ID); s.Status != "expired" || !strings.Contains(s.Reason, "FAILED") {
		t.Error(s.Status, s.Reason)
	}
}

// A grant that was handed out is not sent again after a bad result.
func TestAttackChecksGrantAskedForAgain(t *testing.T) {
	p := newProving(t)
	p.requiring(t, "trial", secretsCheck, evidenceKeys(p.scanner, p.build))
	p.sends(t, p.Key, "payments", p.signed(t, p.result(nil), p.art, p.scanner))
	p.wants(t, "trial", "pending", "")
	if list, _, err := p.Client.Grants(ctx, p.Gateway.Ledger()); err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	p.later(time.Second)
	p.sends(t, p.Key, "payments", p.signed(t, p.result(func(r *evidence.Result) { r.Status = "failed" }), p.art, p.scanner))
	if list, _, err := p.Client.Grants(ctx, p.Gateway.Ledger()); err != nil || len(list) != 0 {
		t.Error(len(list), err)
	}
}
