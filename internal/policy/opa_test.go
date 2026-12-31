package policy

import (
	"context"
	"fmt"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/policyfile"
)

// before is the engine that decided until task 1.5. OPA must agree with it.
func before(r *Rules, in Input) Decision {
	env, ok := r.Environments[in.Environment]
	d := Decision{Version: r.Version(), Mode: env.Mode, MinLevel: env.MinLevel}
	if !ok {
		d.Reasons = []string{"environment is not defined in the policy"}
		return d
	}
	if !slices.Contains(env.Projects, in.Project) {
		d.Reasons = []string{"project is not allowed in this environment"}
		return d
	}
	if in.Level < env.MinLevel {
		d.Reasons = []string{fmt.Sprintf("this environment needs assurance level L%d, the request has L%d", env.MinLevel, in.Level)}
		relaxed := env.Mode == "observe" || env.Mode == "warn" || env.Mode == "canary" && in.Project != "a" // only "a" is named below
		d.Allow, d.WouldDeny = relaxed, relaxed
		return d
	}
	d.Allow = true
	return d
}

func everything(t *testing.T) *Rules {
	t.Helper()
	var envs []string
	for level := 1; level <= 4; level++ {
		for _, mode := range []string{"enforce", "observe", "warn", "canary"} {
			for i, projects := range []string{`[]`, `["a"]`, `["a","b"]`} {
				canary := ""
				if mode == "canary" {
					if i == 0 {
						continue // it needs a project
					}
					canary = `,"canary":["a"]`
				}
				envs = append(envs, fmt.Sprintf(`"%s-%d-%d":{"gateway":"g","projects":%s,"min_level":%d,"mode":"%s"%s}`, mode, level, i, projects, level, mode, canary))
			}
		}
	}
	r, err := Load([]byte(`{"environments":{` + strings.Join(envs, ",") + `}}`))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSameDecisionsAsBefore(t *testing.T) {
	r := everything(t)
	names := []string{"", "nowhere", "environments", "enforce-1", `x"]`}
	for n := range r.Environments {
		names = append(names, n)
	}
	n := 0
	for _, env := range names {
		for _, project := range []string{"", "a", "b", "c", "A", "a "} {
			for level := -1; level <= 6; level++ {
				in := Input{Project: project, Environment: env, Level: level}
				got, err := r.Decide(context.Background(), in)
				if err != nil {
					t.Fatal(in, err)
				}
				if len(got.ReasonCodes) != len(got.Reasons) || got.Obligations != nil {
					t.Fatalf("%+v: %+v", in, got)
				}
				got.ReasonCodes = nil
				if want := before(r, in); !reflect.DeepEqual(got, want) {
					t.Fatalf("%+v\n got %+v\nwant %+v", in, got, want)
				}
				n++
			}
		}
	}
	if n != (5+36+8)*6*8 {
		t.Fatal(n, "combinations")
	}
}

// Required checks: only VERIFIED and NOT_APPLICABLE are good, and silence is not.
func TestChecksInTheRules(t *testing.T) {
	doc := `{"environments":{%s},"evidence_keys":{"k":{"public_key":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n","signer":"independent","projects":["a"],"checks":["sast","secrets"]}}}`
	envs := []string{}
	for _, mode := range []string{"enforce", "warn"} {
		for approvals := range 2 {
			envs = append(envs, fmt.Sprintf(`"%s-%d":{"gateway":"g","projects":["a"],"min_level":2,"approvals":%d,"mode":"%s","checks":{"secrets":{"tool":"x"},"sast":{"tool":"y"}}}`, mode, approvals, approvals, mode))
		}
	}
	r, err := Load(fmt.Appendf(nil, doc, strings.Join(envs, ",")))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		states string
		level  int
		bad    int
	}{{"VERIFIED VERIFIED", 2, 0}, {"VERIFIED NOT_APPLICABLE", 2, 0}, {"VERIFIED FAILED", 2, 1}, {"MISSING UNTRUSTED", 2, 2}, {"VERIFIED INCOMPLETE", 2, 1}, {"VERIFIED", 2, 1}, {"", 2, 2}, {"VERIFIED verified", 2, 1}, {"VERIFIED FAILED", 1, 1}, {"VERIFIED VERIFIED", 1, 0}} {
		in := Input{Project: "a", Level: c.level, StarterKnown: true}
		for i, s := range strings.Fields(c.states) {
			in.Checks = append(in.Checks, Check{Name: []string{"secrets", "sast"}[i], State: s, Reason: "WHY"})
		}
		for _, env := range []string{"enforce-0", "enforce-1", "warn-0", "warn-1"} {
			in.Environment = env
			d, err := r.Decide(t.Context(), in)
			if err != nil {
				t.Fatal(c, env, err)
			}
			warn, person := strings.HasPrefix(env, "warn"), strings.HasSuffix(env, "1")
			weak := c.bad > 0 || c.level < 2
			n := 0
			for i, code := range d.ReasonCodes {
				if code == "CHECK_NOT_VERIFIED" {
					n++
					if !strings.Contains(d.Reasons[i], "WHY") && !strings.Contains(d.Reasons[i], "MISSING") {
						t.Error(d.Reasons[i])
					}
				}
			}
			if d.Allow != (warn || !weak) || d.WouldDeny != (warn && (weak || person)) || d.Waits() != (!warn && !weak && person) || n != c.bad || len(d.Checks) != len(in.Checks) {
				t.Errorf("%+v %s: %+v", c, env, d)
			}
		}
	}
	for _, twice := range [][]Check{{{Name: "sast", State: "FAILED"}, {Name: "sast", State: "VERIFIED"}}, {{Name: "sast", State: "VERIFIED"}, {Name: "sast", State: "MISSING"}}} {
		if d, _ := r.Decide(t.Context(), Input{Project: "a", Environment: "enforce-0", Level: 2, StarterKnown: true, Checks: append(twice, Check{Name: "secrets", State: "VERIFIED"})}); d.Allow {
			t.Error("two states:", d)
		}
	}
	// A project that is not in the list gets no other reason.
	if d, err := r.Decide(t.Context(), Input{Project: "b", Environment: "warn-0", Level: 4}); err != nil || d.Allow || !slices.Equal(d.ReasonCodes, []string{"PROJECT_NOT_ALLOWED"}) {
		t.Error(d, err)
	}
}

func TestReasonCodes(t *testing.T) {
	r := everything(t)
	for want, in := range map[string]Input{
		"ENVIRONMENT_UNKNOWN": {Project: "a", Environment: "nowhere", Level: 4}, "PROJECT_NOT_ALLOWED": {Project: "c", Environment: "enforce-1-2", Level: 4}, "LEVEL_TOO_LOW": {Project: "a", Environment: "observe-2-1", Level: 1}, "": {Project: "a", Environment: "enforce-1-1", Level: 1},
	} {
		if d, err := r.Decide(context.Background(), in); err != nil || strings.Join(d.ReasonCodes, ",") != want {
			t.Error(want, d, err)
		}
	}
}

// with replaces the Rego text of a small policy.
func with(rego string) (*Rules, error) {
	p, err := policyfile.Load([]byte(`{"environments":{"production":{"gateway":"g","projects":["a"],"min_level":1,"mode":"enforce"}}}`))
	if err != nil {
		return nil, err
	}
	r := &Rules{Policy: *p}
	return r, r.prepare(rego)
}

const header = "package ucg.release\n"

// Whatever OPA answers, only a complete and consistent answer can allow.
func TestStrangeAnswersAreDenied(t *testing.T) {
	good := `{"allow": true, "would_deny": false, "reasons": [], "approvals": 0, "obligations": []}`
	for name, c := range map[string]struct {
		rego string
		ok   bool
	}{
		"control":               {"decision := " + good, true},
		"undefined":             {"decision := " + good + " if input.level < 1", false},
		"other name":            {"decisions := " + good, false},
		"true":                  {"decision := true", false},
		"null":                  {"decision := null", false},
		"only allow":            {`decision := {"allow": true}`, false},
		"no allow":              {`decision := {"would_deny": false, "reasons": [], "approvals": 0, "obligations": []}`, false},
		"no would_deny":         {`decision := {"allow": true, "reasons": [], "approvals": 0, "obligations": []}`, false},
		"no reasons":            {`decision := {"allow": true, "would_deny": false, "approvals": 0, "obligations": []}`, false},
		"no obligations":        {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 0}`, false},
		"allow is text":         {`decision := {"allow": "true", "would_deny": false, "reasons": [], "approvals": 0, "obligations": []}`, false},
		"unknown field":         {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 0, "obligations": [], "but": "no"}`, false},
		"null reasons":          {`decision := {"allow": true, "would_deny": false, "reasons": null, "approvals": 0, "obligations": []}`, false},
		"allowed with a reason": {`decision := {"allow": true, "would_deny": false, "reasons": [{"code": "X", "text": "x"}], "approvals": 0, "obligations": []}`, false},
		"denied without reason": {`decision := {"allow": false, "would_deny": false, "reasons": [], "approvals": 0, "obligations": []}`, false},
		"denied and would deny": {`decision := {"allow": false, "would_deny": true, "reasons": [{"code": "X", "text": "x"}], "approvals": 0, "obligations": []}`, false},
		"would deny, no reason": {`decision := {"allow": true, "would_deny": true, "reasons": [], "approvals": 0, "obligations": []}`, false},
		"reason without code":   {`decision := {"allow": true, "would_deny": true, "reasons": [{"code": "", "text": "x"}], "approvals": 0, "obligations": []}`, false},
		"reason without text":   {`decision := {"allow": true, "would_deny": true, "reasons": [{"code": "X", "text": ""}], "approvals": 0, "obligations": []}`, false},
		"no approvals":          {`decision := {"allow": true, "would_deny": false, "reasons": [], "obligations": []}`, false},
		"waits for nobody":      {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 0, "obligations": ["HUMAN_APPROVAL"]}`, false},
		"does not wait":         {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 1, "obligations": []}`, false},
		"waits without end":     {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 1, "obligations": ["HUMAN_APPROVAL"]}`, false},
		"too many approvals":    {`decision := {"allow": false, "would_deny": false, "reasons": [{"code": "X", "text": "x"}], "approvals": 3, "obligations": []}`, false},
		"negative approvals":    {`decision := {"allow": false, "would_deny": false, "reasons": [{"code": "X", "text": "x"}], "approvals": -1, "obligations": []}`, false},
		"denied, but waits":     {`decision := {"allow": false, "would_deny": false, "reasons": [{"code": "X", "text": "x"}], "approvals": 1, "obligations": ["HUMAN_APPROVAL"]}`, false},
		"two obligations":       {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 1, "obligations": ["HUMAN_APPROVAL", "CALL_SOMEONE"]}`, false},
		"unknown obligation":    {`decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 0, "obligations": ["CALL_SOMEONE"]}`, false},
		"two different answers": {"decision := " + good + "\ndecision := " + strings.Replace(good, "[]", `[{"code": "X", "text": "x"}]`, 1), false},
		"error in a function": {"decision := " + good + ` if not blocked
blocked if sprintf(input.level, []) == "x"`, false},
	} {
		r, err := with(header + c.rego)
		if err != nil {
			t.Error(name, err)
			continue
		}
		d, err := r.Decide(context.Background(), Input{Project: "a", Environment: "production", Level: 1})
		if d.Allow != c.ok || (err == nil) != c.ok || d.Version != r.Version() {
			t.Errorf("%s: %+v %v", name, d, err)
		}
		if !c.ok && (!slices.Equal(d.ReasonCodes, []string{"POLICY_ERROR"}) || len(d.Reasons) != 1 || d.WouldDeny) {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if d, err := (&Rules{}).Decide(context.Background(), Input{}); d.Allow || err == nil {
		t.Error("a policy that was not loaded:", d)
	}
}

func TestForbiddenFunctionsDoNotLoad(t *testing.T) {
	for _, call := range []string{
		`http.send({"method": "get", "url": "http://127.0.0.1"})`, `net.lookup_ip_addr("localhost")`, `time.now_ns()`, `rand.intn("x", 2)`, `uuid.rfc4122("x")`,
		`opa.runtime()`, `trace("x")`, `rego.parse_module("a", "b")`, `io.jwt.decode("x")`, `crypto.sha256("x")`,
	} {
		if _, err := with(header + "decision := " + call); err == nil {
			t.Error("loaded:", call)
		}
	}
	for _, text := range []string{"", "package other\ndecision := 1 if", header + "decision := missing"} {
		if _, err := with(text); err == nil {
			t.Error("loaded:", text)
		}
	}
	// The real policy does not need more than the list allows, and the list has nothing else.
	for name := range allowed {
		fewer := map[string]bool{}
		for n := range allowed {
			fewer[n] = n != name
		}
		if _, err := compile(policyfile.Rego, map[string]any{}, fewer); err == nil {
			t.Error("not needed:", name)
		}
	}
}

func TestSlowPolicyIsDenied(t *testing.T) {
	r, err := with(header + `n := [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
slow if { some a in n; some b in n; some c in n; some d in n; some e in n; some f in n; some g in n; [a,b,c,d,e,f,g] == [2,1,1,1,1,1,2] }
decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 0, "obligations": []} if not slow`)
	if err != nil {
		t.Fatal(err)
	}
	r.limit = 50 * time.Millisecond
	start := time.Now()
	d, err := r.Decide(context.Background(), Input{Project: "a", Environment: "production", Level: 1})
	if d.Allow || err == nil || time.Since(start) > 5*time.Second {
		t.Error(d, err, time.Since(start))
	}
}

// A pipeline that disappears must not change what is decided.
func TestDecisionWithoutTheSender(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Long enough to notice the cancelled context.
	r, err := with(header + `n := [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
slow if { some a in n; some b in n; some c in n; some d in n; [a,b,c,d] == [2,1,1,2] }
decision := {"allow": true, "would_deny": false, "reasons": [], "approvals": 0, "obligations": []} if not slow`)
	if err != nil {
		t.Fatal(err)
	}
	r.limit = 30 * time.Second
	if d, err := r.Decide(ctx, Input{Project: "a", Environment: "production", Level: 1}); err != nil || !d.Allow {
		t.Error(d, err)
	}
}

func TestManyDecisionsAtOnce(t *testing.T) {
	r := everything(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			for level := range 6 {
				in := Input{Project: []string{"a", "b", "c"}[i%3], Environment: fmt.Sprintf("observe-%d-%d", i%4+1, i%3), Level: level}
				if d, err := r.Decide(context.Background(), in); err != nil || d.Allow != before(r, in).Allow || d.WouldDeny != before(r, in).WouldDeny {
					t.Error(in, d, err)
				}
			}
		})
	}
	wg.Wait()
}

func TestVersionCoversBothFiles(t *testing.T) {
	doc := []byte(`{"environments":{"p":{"gateway":"g","projects":[],"min_level":1,"mode":"enforce"}}}`)
	a, b, c, d := policyfile.Version("x", doc), policyfile.Version("y", doc), policyfile.Version("x", append(doc, '\n')), policyfile.Version("x"+string(doc[:1]), doc[1:])
	if a == b || a == c || a == d || a != policyfile.Version("x", doc) {
		t.Error(a, b, c, d)
	}
	if r, err := Load(doc); err != nil || r.Version() != policyfile.Version(policyfile.Rego, doc) {
		t.Error(err)
	}
}

// OPA, sign-in and the database bring many libraries. Only the server may have them.
func TestOnlyTheServerHasLibraries(t *testing.T) {
	for program, want := range map[string]bool{"ucg": false, "ucg-gateway": false, "ucg-server": true} {
		out, err := exec.Command("go", "list", "-buildvcs=false", "-deps", "guardian/cmd/"+program).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		for _, library := range []string{"open-policy-agent", "go-oidc", "oauth2", "go-jose", "pgx"} {
			if got := strings.Contains(string(out), library); got != want {
				t.Error(program, "has", library, got)
			}
		}
	}
}

func BenchmarkDecide(b *testing.B) {
	r, err := Load([]byte(`{"environments":{"p":{"gateway":"g","projects":["a"],"min_level":1,"mode":"enforce"}}}`))
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		_, _ = r.Decide(context.Background(), Input{Project: "a", Environment: "p", Level: 1})
	}
}

// The gateway checks a policy without OPA. Both must always agree.
func TestPermitsAgreesWithTheRules(t *testing.T) {
	r := everything(t)
	n := 0
	for name, e := range r.Environments {
		for _, project := range []string{"a", "b", "c", ""} {
			for level := range 6 {
				d, err := r.Decide(context.Background(), Input{Project: project, Environment: name, Level: level})
				if err != nil {
					t.Fatal(err)
				}
				if err := r.Permits(project, name, e.Gateway, level); (err == nil) != d.Allow {
					t.Error(project, name, level, d, err)
				}
				if r.Permits(project, name, e.Gateway+"x", level) == nil {
					t.Error("another gateway", name)
				}
				n++
			}
		}
	}
	if d, err := r.Decide(context.Background(), Input{Project: "a", Environment: "nowhere", Level: 4}); err != nil || d.Allow || r.Permits("a", "nowhere", "g", 4) == nil || n < 100 {
		t.Error("an unknown environment, or too few cases", n)
	}
}
