//go:build unix

package lab

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/grant"
	"guardian/internal/ledger"
)

func attackNothing(t *testing.T, l *Lab) {
	t.Helper()
	if _, n := l.Deployed(); n != 0 || l.Secrets.Reads.Load() != 0 || len(l.Gateway.Ledger().Records()) != 0 {
		t.Fatal("deployed, read or reserved:", n, l.Secrets.Reads.Load(), l.Gateway.Ledger().Records())
	}
}

func TestAttackOddPolicyEnvelopesAndGrants(t *testing.T) {
	l, art := build(t)
	ctx, now := context.Background(), time.Now()
	good, version := signFor(t, l, "lab-org", l.Policy, now, time.Hour)
	s := string(good)
	e := hacked(t, l, art, version, nil)
	asPolicy, _ := json.Marshal(e)
	deep := strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000)
	for name, file := range map[string]string{
		"payload twice":    strings.Replace(s, `"payload":`, `"payload": "e30=", "payload":`, 1),
		"folded name":      strings.Replace(s, `"payload":`, `"Payload": "e30=", "payload":`, 1),
		"long s name":      strings.Replace(s, `"signature":`, `"ſignature": "", "signature":`, 1),
		"two documents":    s + s,
		"trailing bracket": s + "]",
		"deep":             deep,
		"deep field":       strings.Replace(s, `{`, `{"x":`+deep+`,`, 1),
		"huge":             s + strings.Repeat(" ", 5<<20),
		"grant type":       strings.Replace(s, "vnd.ucg.policy", "vnd.ucg.grant", 1),
		"a grant":          string(asPolicy),
		"array":            "[" + s + "]",
		"a string":         `"` + base64.StdEncoding.EncodeToString(good) + `"`,
		"empty object":     "{}",
	} {
		if o := l.Gateway.Process(ctx, e, []byte(file)); o.Refused == nil {
			t.Error("accepted:", name, o.State)
		}
	}
	var asGrant grant.Envelope
	if err := json.Unmarshal(good, &asGrant); err != nil {
		t.Fatal(err)
	}
	if o := l.Gateway.Process(ctx, asGrant, good); o.Refused == nil {
		t.Error("a policy was used as a grant")
	}
	for name, change := range map[string]func(*grant.Grant){
		"level 0":      func(g *grant.Grant) { g.Level = 0 },
		"level min":    func(g *grant.Grant) { g.Level = math.MinInt },
		"project case": func(g *grant.Grant) { g.Project = "Payments" },
		"env space":    func(g *grant.Grant) { g.Environment = "production " },
		"other org":    func(g *grant.Grant) { g.Organisation = "client-b" },
		"no version":   func(g *grant.Grant) { g.PolicyVersion = "" },
	} {
		if o := l.Gateway.Process(ctx, hacked(t, l, art, version, change), good); o.Refused == nil {
			t.Error("accepted:", name, o.State)
		}
	}
	future, _ := signFor(t, l, "lab-org", l.Policy, now.Add(6*time.Minute), time.Hour)
	ended, _ := signFor(t, l, "lab-org", l.Policy, now.Add(-time.Hour), time.Hour-2*time.Minute)
	for name, file := range map[string][]byte{"future": future, "ended": ended} {
		if o := l.Gateway.Process(ctx, e, file); o.Refused == nil {
			t.Error("accepted:", name)
		}
	}
	attackNothing(t, l)
	// The refusals did not block the good policy.
	if o := l.Gateway.Process(ctx, e, good); o.State != ledger.Succeeded {
		t.Fatal(o.Refused, o.Reason)
	}
}

func TestAttackHostileAnswers(t *testing.T) {
	l, art := build(t)
	good, version := signFor(t, l, "lab-org", l.Policy, time.Now(), time.Hour)
	env, _ := json.Marshal(hacked(t, l, art, version, nil))
	list := `{"grants":[` + string(env) + `]`
	var answer atomic.Value
	var reports atomic.Int64
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/grants"):
			io.WriteString(w, answer.Load().(string))
		case r.Method == "POST":
			reports.Add(1)
			io.WriteString(w, `{}`)
		default:
			io.WriteString(w, `{}`)
		}
	}))
	defer fake.Close()
	client := &gateway.Client{Base: fake.URL, ID: "gw-a", HTTP: &http.Client{Timeout: 20 * time.Second}}
	for name, c := range map[string]struct {
		answer  string
		reports int64 // refusals that the server hears about
		fails   bool
	}{
		"null":        {`null`, 0, false},
		"empty":       {`{}`, 0, false},
		"nulls":       {`{"grants":null,"policy":null}`, 0, false},
		"old server":  {list + `}`, 1, false},
		"null policy": {list + `,"policy":null}`, 1, false},
		"number":      {list + `,"policy":1e999}`, 1, false},
		"deep":        {list + `,"policy":` + strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + `}`, 0, true},
		"10 MB":       {list + `,"policy":"` + strings.Repeat("A", 10<<20) + `"}`, 1, false},
		"over 16 MB":  {list + `,"policy":"` + strings.Repeat("A", 17<<20) + `"}`, 0, true},
		"null grants": {`{"grants":[null,{},null]}`, 3, false},
	} {
		answer.Store(c.answer)
		reports.Store(0)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := l.Gateway.Once(ctx, client)
		if ctx.Err() != nil {
			t.Error("did not end:", name)
		}
		cancel()
		if (err != nil) != c.fails || reports.Load() != c.reports {
			t.Error(name, "reports:", reports.Load(), err)
		}
	}
	attackNothing(t, l)
	// The same grant from the same server works with the real policy.
	answer.Store(list + `,"policy":` + string(good) + `}`)
	if err := l.Gateway.Once(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	if _, n := l.Deployed(); n != 1 {
		t.Error("deployments:", n)
	}
}

// Outcomes are lost, the policy becomes stricter, and both sides restart.
func TestAttackLostReportsAndPolicyChange(t *testing.T) {
	var lose atomic.Bool
	before := wrap
	wrap = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if lose.Load() && r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/results") {
				http.Error(w, "lost", 500)
				return
			}
			before(next).ServeHTTP(w, r)
		})
	}
	defer func() { wrap = before }()
	l, art := build(t)
	ctx := context.Background()
	lose.Store(true)
	r, code, err := l.Ask("production", art, map[string]string{"replicas": "2"})
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	list, file, err := l.Client.Grants(ctx, l.Gateway.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	if err := l.Gateway.Once(ctx, l.Client); err == nil {
		t.Fatal("the report was not lost")
	}
	l.StopServer()
	l.Policy = strings.ReplaceAll(l.Policy, `"min_level":1`, `"min_level":3`)
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	newer := l.Signed["lab-org"]
	l.Gateway.Close()
	if l.Gateway, err = gateway.New(l.Config, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{newer, file, nil} {
		if o := l.Gateway.Process(ctx, list[0], p); o.Refused == nil || !strings.Contains(o.Refused.Error(), "already used") {
			t.Error(o.Refused)
		}
	}
	lose.Store(false)
	for range 3 {
		if err := l.Gateway.Once(ctx, l.Client); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := l.Status(r.ID); err != nil || got.Status != "succeeded" {
		t.Error(got.Status, got.Reason, err)
	}
	if _, n := l.Deployed(); n != 1 {
		t.Error("deployments:", n)
	}
}

func TestAttackConcurrentOldAndNewPolicy(t *testing.T) {
	l, art := build(t)
	now := time.Now()
	old, oldVersion := signFor(t, l, "lab-org", l.Policy, now.Add(-time.Hour), 24*time.Hour)
	strict := strings.ReplaceAll(l.Policy, `"min_level":1`, `"min_level":3`)
	newer, newVersion := signFor(t, l, "lab-org", strict, now, time.Hour)
	// After the newer one was seen once, the old one never works.
	if o := l.Gateway.Process(context.Background(), hacked(t, l, art, newVersion, nil), newer); o.Refused == nil {
		t.Fatal(o.State)
	}
	var wg sync.WaitGroup
	for i := range 30 {
		e := hacked(t, l, art, oldVersion, nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if o := l.Gateway.Process(context.Background(), e, [][]byte{old, newer}[i%2]); o.Refused == nil {
				t.Error("deployed", o.State)
			}
		}()
	}
	wg.Wait()
	attackNothing(t, l)
	if n, _ := l.Gateway.Ledger().Position(); n != 2 {
		t.Error("ledger entries:", n)
	}
}

// Only the gateway with a grant gets the policy.
func TestAttackWhoGetsThePolicy(t *testing.T) {
	l, art := build(t)
	if _, code, err := l.Ask("production", art, map[string]string{"replicas": "2"}); err != nil || code != 201 {
		t.Fatal(code, err)
	}
	ctx := context.Background()
	for _, who := range [][2]string{{"client-b", "gw-a"}, {"lab-org", "gw-b"}, {"lab-org", "gw-zzz"}} {
		c, err := l.GatewayClient(who[0], who[1])
		if err != nil {
			t.Fatal(err)
		}
		list, file, err := c.Grants(ctx, l.Gateway.Ledger())
		if len(list) != 0 || file != nil {
			t.Error(who, "got", len(list), string(file), err)
		}
		c.ID = "gw-a" // the path of another gateway
		if who[1] != "gw-a" {
			if list, file, err = c.Grants(ctx, l.Gateway.Ledger()); err == nil || len(list) != 0 || file != nil {
				t.Error(who, "read the path of gw-a")
			}
		}
	}
	var out json.RawMessage
	code, err := l.Call("GET", "/api/v1/gateways/gw-a/grants", l.Key, nil, &out)
	if code != 401 && code != 403 || strings.Contains(string(out), "payload") {
		t.Error("a pipeline key got", code, string(out), err)
	}
}
