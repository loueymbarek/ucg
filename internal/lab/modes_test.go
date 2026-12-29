//go:build unix

package lab

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/grant"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

// with is the policy of the lab with another mode for "production", which needs L2.
func with(mode string) string {
	return `{"environments":{"production":{"gateway":"gw-a","projects":["payments","web"],"min_level":2,` + mode + `}}}`
}

// AT-020: an L1 request where L2 is needed, in every mode, on the server and then on
// the gateway alone, as if the server allowed everything.
func TestModes(t *testing.T) {
	for name, c := range map[string]struct {
		mode    string
		blocked bool
		text    string
	}{
		"observe":           {`"mode":"observe"`, false, "allowed only by observe mode"},
		"warn":              {`"mode":"warn"`, false, "allowed only by warn mode"},
		"canary for others": {`"mode":"canary","canary":["web"]`, false, "allowed only by canary mode"},
		"canary for this":   {`"mode":"canary","canary":["payments"]`, true, "mode canary"},
		"enforce":           {`"mode":"enforce"`, true, "mode enforce"},
	} {
		t.Run(name, func(t *testing.T) {
			l, art := build(t)
			l.StopServer()
			l.Policy = with(c.mode)
			log := &safeBuffer{}
			l.Log = slog.New(slog.NewTextHandler(log, nil))
			if err := l.StartServer(); err != nil {
				t.Fatal(err)
			}
			mode, _, _ := strings.Cut(name, " ")
			want := "succeeded"
			if c.blocked {
				want = "denied"
			}
			r := release(t, l, "production", art, want)
			if d := r.Decision; d.Allow == c.blocked || d.WouldDeny == c.blocked || d.Mode != mode || d.MinLevel != 2 || r.Level != 1 || !slices.Equal(d.ReasonCodes, []string{"LEVEL_TOO_LOW"}) {
				t.Errorf("%+v", d)
			}
			lines := ""
			for _, e := range audit(t, l, "lab-org", r.ID) {
				lines += e.Action + ": " + e.Detail + "\n"
			}
			for _, text := range []string{"assurance level L1, needed L2, mode " + mode, c.text} {
				if !strings.Contains(lines, text) {
					t.Errorf("not in the audit record: %s\n%s", text, lines)
				}
			}
			if !c.blocked && !strings.Contains(lines, "grant issued: for gateway gw-a, assurance level L1") {
				t.Error(lines)
			}
			if !c.blocked && !strings.Contains(lines, "deployment succeeded: assurance level L1") {
				t.Error(lines)
			}
			events, _, err := l.Stores["lab-org"].Events(context.Background(), 0, 100) // what people see
			if err != nil {
				t.Fatal(err)
			}
			seen := ""
			for _, e := range events {
				if e.Target == "release "+r.ID || strings.HasPrefix(e.Target, "grant ") {
					seen += e.Action + ": " + e.Detail + "\n"
				}
			}
			if seen != lines {
				t.Errorf("the API shows\n%s\nand the audit command\n%s", seen, lines)
			}
			if !strings.Contains(log.String(), "level=1 needed_level=2 mode="+mode) {
				t.Error("the server's log:", log.String())
			}

			_, before := l.Deployed()
			file, version := signFor(t, l, "lab-org", l.Policy, time.Now().Add(time.Second), time.Hour)
			o := l.Gateway.Process(context.Background(), hacked(t, l, art, version, nil), file)
			_, after := l.Deployed()
			if (o.Refused != nil) != c.blocked || (after == before+1) == c.blocked || c.blocked && !strings.Contains(o.Refused.Error(), "needs level L2") {
				t.Error("the gateway:", o.Refused, o.Reason, before, after)
			}
			// No mode opens the environment for a project that is not in it.
			o = l.Gateway.Process(context.Background(), hacked(t, l, art, version, func(g *grant.Grant) { g.Project = "website" }), file)
			if o.Refused == nil {
				t.Error("the gateway let another project in")
			}
		})
	}
}

// With enough proof, the mode makes no difference, and nothing is reported.
func TestModesWithEnoughProof(t *testing.T) {
	l, art := build(t)
	l.StopServer()
	l.Policy = strings.Replace(with(`"mode":"canary","canary":["payments"]`), `"min_level":2`, `"min_level":1`, 1)
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if r := release(t, l, "production", art, "succeeded"); r.Decision.WouldDeny || len(r.Decision.Reasons) != 0 || r.Decision.Mode != "canary" || r.Decision.MinLevel != 1 {
		t.Error(r.Decision)
	}
	r, code, err := l.Ask("moon", art, nil)
	if err != nil || code != 201 || r.Status != "denied" || r.Decision.Mode != "" || r.Decision.MinLevel != 0 {
		t.Error(code, r.Decision, err)
	}
}

// FR-038: the audit record has every policy that was used, and an old one comes back
// only with a new signature. Then it works like before.
func TestPolicyHistory(t *testing.T) {
	l, art := build(t)
	b := l.Signed["client-b"]
	first, now := l.Signed["lab-org"], time.Now()
	second := sign(t, l, "lab-org", with(`"mode":"enforce"`), now.Add(time.Second), time.Hour)
	restart(t, l, map[string][]byte{"lab-org": second, "client-b": b})
	if code, r := ask(t, l, l.Key, art); code != 201 || r.Status != "denied" {
		t.Fatal(code, r.Status)
	}
	list, err := store.Policies(ctx, l.Database.Server, "lab-org")
	if err != nil || len(list) != 2 || string(list[0].File) != string(first) || string(list[1].File) != string(second) || list[0].From.After(list[1].From) {
		t.Fatal(len(list), err)
	}
	if other, err := store.Policies(ctx, l.Database.Server, "client-b"); err != nil || len(other) != 1 || string(other[0].File) != string(b) {
		t.Error("client-b:", len(other), err)
	}
	restart(t, l, map[string][]byte{"lab-org": list[0].File, "client-b": b})
	if code, _ := ask(t, l, l.Key, art); code != 503 {
		t.Error("the old file came back by itself:", code)
	}
	restart(t, l, map[string][]byte{"lab-org": sign(t, l, "lab-org", l.Policy, now.Add(2*time.Second), time.Hour), "client-b": b})
	release(t, l, "production", art, "succeeded")
	again, err := store.Policies(ctx, l.Database.Server, "lab-org")
	if err != nil || len(again) != 3 || again[2].Version != list[0].Version || again[2].Content == list[0].Content {
		t.Error(len(again), err)
	}
	// A damaged record shows nothing.
	if err := storetest.Exec(l.Database.Admin, "alter table ucg.audit_events disable trigger all; update ucg.audit_events set hash = repeat('0', 64) where tenant_id = 'lab-org' and seq = 1; alter table ucg.audit_events enable trigger all"); err != nil {
		t.Fatal(err)
	}
	if list, err := store.Policies(ctx, l.Database.Server, "lab-org"); err == nil || list != nil {
		t.Error("damaged:", len(list), err)
	}
}

// The mode does not weaken who may ask and who may read.
func TestModesDoNotOpenTheDoor(t *testing.T) {
	l, art := build(t)
	l.StopServer()
	l.Policy = with(`"mode":"observe"`)
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	q := server.ReleaseRequest{Project: "web", Environment: "production", Artifact: art}
	if code, err := l.Call("POST", api, l.Key, q, nil); err != nil || code != http.StatusForbidden {
		t.Error("the project of somebody else:", code, err)
	}
	if code, err := l.Call("POST", api, "", q, nil); err != nil || code != http.StatusUnauthorized {
		t.Error("nobody:", code, err)
	}
}
