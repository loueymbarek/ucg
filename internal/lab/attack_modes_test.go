//go:build unix

package lab

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"guardian/internal/policyfile"
	"guardian/internal/roles"
)

// A release that waits while the policy gets stricter is not deployed. After that,
// a hacked server cannot bring the softer policy back to the gateway.
func TestAttackStricterPolicyWhileAReleaseWaits(t *testing.T) {
	for name, soft := range map[string]string{
		"observe":           `"mode":"observe"`,
		"warn":              `"mode":"warn"`,
		"canary for others": `"mode":"canary","canary":["web"]`,
	} {
		t.Run(name, func(t *testing.T) {
			l, art := build(t)
			l.StopServer()
			l.Policy = with(soft)
			if err := l.StartServer(); err != nil {
				t.Fatal(err)
			}
			old := l.Signed["lab-org"]
			rules, err := l.Rules("lab-org", l.Policy)
			if err != nil {
				t.Fatal(err)
			}
			r, code, err := l.Ask("production", art, map[string]string{"replicas": "1"})
			if err != nil || code != 201 || r.Status != "pending" || !r.Decision.WouldDeny {
				t.Fatal(code, r, err)
			}
			l.StopServer()
			l.Policy = with(`"mode":"enforce"`)
			if err := l.StartServer(); err != nil {
				t.Fatal(err)
			}
			if err := l.Gateway.Once(ctx, l.Client); err != nil {
				t.Fatal(err)
			}
			got, err := l.Status(r.ID)
			if err != nil || got.Status != "failed" || !strings.Contains(got.Reason, "another policy version") {
				t.Error(got.Status, got.Reason, err)
			}
			deployments(t, l, 0)
			o := l.Gateway.Process(context.Background(), hacked(t, l, art, rules.Version(), nil), old)
			if o.Refused == nil || !strings.Contains(o.Refused.Error(), "older than one that this gateway already used") {
				t.Error("the softer policy came back:", o.Refused, o.State)
			}
			deployments(t, l, 0)
		})
	}
}

// Documents that two programs could read in two ways, or that name canary projects
// wrongly, are not signed. Those that are signed block what they say.
func TestAttackOddCanaryDocuments(t *testing.T) {
	for name, mode := range map[string]string{
		"a string":            `"mode":"canary","canary":"payments"`,
		"null":                `"mode":"canary","canary":null`,
		"a null name":         `"mode":"canary","canary":["payments",null]`,
		"a number":            `"mode":"canary","canary":[1]`,
		"other letters":       `"mode":"canary","canary":["Payments"]`,
		"a space":             `"mode":"canary","canary":["payments "]`,
		"two lists":           `"mode":"canary","canary":["payments"],"canary":["web"]`,
		"two lists, letters":  `"mode":"canary","canary":["payments"],"CANARY":["web"]`,
		"two modes":           `"mode":"enforce","Mode":"observe"`,
		"mode null":           `"mode":null`,
		"mode true":           `"mode":true`,
		"mode with a space":   `"mode":"observe "`,
		"empty with observe":  `"mode":"observe","canary":[]`,
		"an object as canary": `"mode":"canary","canary":{"payments":true}`,
	} {
		l := `{"environments":{"production":{"gateway":"gw-a","projects":["payments","web"],"min_level":2,` + mode + `}}}`
		if p, err := policyfile.Load([]byte(l)); err == nil {
			t.Error(name, "was accepted:", p.Environments["production"])
		}
	}
	// The same field in other letters is the same field for the server and for the gateway.
	p, err := policyfile.Load([]byte(with(`"MODE":"canary","Canary":["pay\u006dents"]`)))
	if err != nil || p.Permits("payments", "production", "gw-a", 1) == nil || p.Permits("web", "production", "gw-a", 1) != nil {
		t.Error(err)
	}
}

// Somebody who may only read the audit record does not get the signed file or the text of the policy.
func TestAttackAuditDoesNotGiveThePolicyAway(t *testing.T) {
	s := newStaff(t)
	file := s.Signed["lab-org"]
	code, body := s.who["all "+string(roles.Auditor)].get("/api/v1/audit?limit=100")
	if code != 200 || !strings.Contains(body, "policy in use") {
		t.Fatal(code, body)
	}
	lines := ""
	for _, e := range audit(t, s.Lab, "lab-org", "") {
		lines += e.Detail + "\n"
	}
	for name, secret := range map[string]string{
		"the file":            string(file[:40]),
		"the file as base64":  base64.StdEncoding.EncodeToString(file)[:40],
		"the payload":         `"payload"`,
		"the signature":       `"signature"`,
		"the text":            "environments",
		"the time of signing": time.Now().Format("2006-01-02T15:04:05.000000"),
	} {
		if strings.Contains(body, secret) || strings.Contains(lines, secret) {
			t.Error("in the audit record:", name)
		}
	}
}
