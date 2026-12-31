package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/policyfile"
)

var (
	now   = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	file  = "sha256:" + strings.Repeat("ab", 32)
	other = "sha256:" + strings.Repeat("cd", 32)
)

func public(t *testing.T, k crypto.Signer) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type keys struct {
	scanner, build, stranger crypto.Signer
	policy                   *policyfile.Policy
}

func setUp(t *testing.T) keys {
	t.Helper()
	_, scanner, _ := ed25519.GenerateKey(nil)
	_, stranger, _ := ed25519.GenerateKey(nil)
	build, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // what cosign makes
	if err != nil {
		t.Fatal(err)
	}
	k := keys{scanner: scanner, build: build, stranger: stranger}
	doc, _ := json.Marshal(map[string]any{
		"environments": map[string]any{"production": map[string]any{"gateway": "gw", "projects": []string{"pay"}, "min_level": 1, "mode": "enforce"}},
		"evidence_keys": map[string]any{
			"scanner": map[string]any{"public_key": public(t, scanner), "signer": "independent", "projects": []string{"pay"}, "checks": []string{"secrets", "sast"}},
			"build":   map[string]any{"public_key": public(t, build), "signer": "build_job", "projects": []string{"pay", "shop"}, "checks": []string{"secrets", "tests"}},
		},
	})
	if k.policy, err = policyfile.Load(doc); err != nil {
		t.Fatal(err)
	}
	return k
}

func good() Result {
	return Result{Check: "secrets", Tool: Tool{"gitleaks", "8.30.1"}, Commit: "c0ffee", Run: "7", Status: "passed", Finished: now.Add(-time.Minute),
		Report: &Report{URI: "https://ci.example/7/report", SHA256: strings.Repeat("0", 64)}}
}

func sign(t *testing.T, r Result, digests []string, by ...crypto.Signer) []byte {
	t.Helper()
	s, err := Statement(r, digests)
	if err != nil {
		t.Fatal(err)
	}
	return seal(t, s, by...)
}

func seal(t *testing.T, payload []byte, by ...crypto.Signer) []byte {
	t.Helper()
	b, err := Seal(payload, by...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGoodEvidence(t *testing.T) {
	k := setUp(t)
	e, err := Read(sign(t, good(), []string{file}, k.scanner), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	if e.Type != CheckResult || e.Check != "secrets" || *e.Tool != (Tool{"gitleaks", "8.30.1"}) || e.Commit != "c0ffee" || e.Run != "7" || e.Status != "passed" || !e.Finished.Equal(now.Add(-time.Minute)) ||
		!slices.Equal(e.Digests, []string{file}) || e.SelfAttested || len(e.Signers) != 1 || e.Signers[0].Name != "scanner" || e.Report.SHA256 == "" || e.Content == "" {
		t.Errorf("%+v", e)
	}
	if p := e.Problems(k.policy, "pay", "c0ffee", "7"); len(p) != 0 {
		t.Error(p)
	}
}

// FR-138: what only the build job signed is marked.
func TestSelfAttested(t *testing.T) {
	k := setUp(t)
	e, err := Read(sign(t, good(), []string{file}, k.build), k.policy, "pay", now)
	if err != nil || !e.SelfAttested || !slices.Equal(e.Problems(k.policy, "pay", "c0ffee", "7"), []string{SelfAttested}) {
		t.Fatal(e, err)
	}
	both, err := Read(sign(t, good(), []string{file}, k.build, k.scanner), k.policy, "pay", now)
	if err != nil || both.SelfAttested || len(both.Signers) != 1 {
		t.Fatal(both, err)
	}
	// The build job cannot make an old result new by adding its signature.
	if alone, err := Read(sign(t, good(), []string{file}, k.scanner), k.policy, "pay", now); err != nil || alone.Content != both.Content {
		t.Error("the build job made it look new:", err)
	}
	if both.Content == e.Content {
		t.Error("the same text with another signature must be saved again")
	}
	// The signature of a stranger adds nothing, and is not kept.
	noise, err := Read(sign(t, good(), []string{file}, k.build, k.stranger), k.policy, "pay", now)
	if err != nil || !noise.SelfAttested || len(noise.Signers) != 1 || noise.Content != e.Content {
		t.Error(noise, err)
	}
	var kept envelope
	if err := json.Unmarshal(noise.Envelope, &kept); err != nil || len(kept.Signatures) != 1 {
		t.Error(kept, err)
	}
	// What is kept can be checked again.
	if again, err := Read(noise.Envelope, k.policy, "pay", now); err != nil || again.Content != noise.Content {
		t.Error(again, err)
	}
}

func TestNotTrusted(t *testing.T) {
	k := setUp(t)
	valid := sign(t, good(), []string{file}, k.scanner)
	var env envelope
	json.Unmarshal(valid, &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	change := func(f func(*envelope)) []byte {
		e := env
		e.Signatures = slices.Clone(env.Signatures)
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	sast := good()
	sast.Check = "tests"
	for name, c := range map[string]struct {
		raw     []byte
		project string
	}{
		"a stranger":      {sign(t, good(), []string{file}, k.stranger), "pay"},
		"another project": {valid, "shop"},
		"another check":   {sign(t, sast, []string{file}, k.scanner), "pay"},
		"changed text": {change(func(e *envelope) {
			e.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), "8.30.1", "8.30.2", 1)))
		}), "pay"},
		"another type":      {change(func(e *envelope) { e.PayloadType = "application/vnd.ucg.policy.v1+json" }), "pay"},
		"no signature":      {change(func(e *envelope) { e.Signatures = nil }), "pay"},
		"an empty one":      {change(func(e *envelope) { e.Signatures[0].Sig = "" }), "pay"},
		"many signatures":   {change(func(e *envelope) { e.Signatures = slices.Repeat(e.Signatures, 11) }), "pay"},
		"text, not base64":  {change(func(e *envelope) { e.Payload = "%%%" }), "pay"},
		"a name twice":      {[]byte(strings.Replace(string(valid), `{`, `{"payload":"AA==",`, 1)), "pay"},
		"something after":   {append(slices.Clone(valid), "{}"...), "pay"},
		"not JSON":          {[]byte("x"), "pay"},
		"nothing":           {nil, "pay"},
		"a very large file": {append(slices.Clone(valid), strings.Repeat(" ", MaxFile)...), "pay"},
		"a very large text": {seal(t, append(payload, strings.Repeat(" ", MaxPayload)...), k.scanner), "pay"},
	} {
		e, err := Read(c.raw, k.policy, c.project, now)
		if !errors.Is(err, ErrFormat) && !errors.Is(err, ErrUntrusted) || e.Content != "" || e.Check != "" {
			t.Errorf("%s: %+v %v", name, e, err)
		}
	}
}

// The content is read only after the signature. Even a trusted key cannot say everything.
func TestSignedNonsense(t *testing.T) {
	k := setUp(t)
	text, err := Statement(good(), []string{file})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"a long result":       {`{"_type"`, strings.Repeat(" ", maxResult) + `{"_type"`},
		"no statement":        {"https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v9"},
		"no type":             {CheckResult, ""},
		"no digest":           {file[7:], ""},
		"a short digest":      {file[7:], "abcd"},
		"capital letters":     {file[7:], strings.ToUpper(file[7:])},
		"no check":            {`"check":"secrets"`, `"check":""`},
		"no tool":             {`"gitleaks"`, `""`},
		"no version":          {`"8.30.1"`, `""`},
		"an escape sequence":  {`"8.30.1"`, `"\u001b[2J"`},
		"another status":      {`"passed"`, `"PASSED"`},
		"from the future":     {"2026-12-31T11:59:00Z", "2026-12-31T12:06:00Z"},
		"no time":             {`"2026-12-31T11:59:00Z"`, `"0001-01-01T00:00:00Z"`},
		"an odd commit":       {"c0ffee", "c0ffee\\n"},
		"an odd run":          {`"run":"7"`, `"run":"7 8"`},
		"an odd address":      {"https://ci.example", "javascript://ci.example"},
		"an odd report":       {strings.Repeat("0", 64), "00"},
		"an unknown setting":  {`"check":`, `"chek":"x","check":`},
		"a name twice":        {`"check":`, `"Check":"sast","check":`},
		"more than one value": {`{"_type"`, `{} {"_type"`},
	} {
		if strings.Count(string(text), change[0]) < 1 {
			t.Fatal(name, "changes nothing in", string(text))
		}
		raw := seal(t, []byte(strings.Replace(string(text), change[0], change[1], 1)), k.scanner)
		if e, err := Read(raw, k.policy, "pay", now); !errors.Is(err, ErrFormat) || e.Content != "" {
			t.Errorf("%s: %+v %v", name, e, err)
		}
	}
	many := []string{}
	for i := range maxSubjects + 1 {
		many = append(many, fmt.Sprintf("sha256:%064x", i))
	}
	if _, err := Statement(good(), many); err == nil {
		t.Error("too many files")
	}
	if e, err := Read(sign(t, good(), many[1:], k.scanner), k.policy, "pay", now); err != nil || len(e.Digests) != maxSubjects {
		t.Error(e, err)
	}
	if _, err := Statement(good(), nil); err == nil {
		t.Error("no file")
	}
}

// Evidence of any producer is accepted. What UCG cannot read yet counts for nothing.
func TestOtherProducers(t *testing.T) {
	k := setUp(t)
	text := `{"_type":"https://in-toto.io/Statement/v0.1","new":1,"subject":[{"name":"a","digest":{"sha256":"` + file[7:] + `","sha512":"00"}},{"name":"src","digest":{"gitCommit":"c0ffee"}}],
		"predicateType":"https://slsa.dev/provenance/v1","predicate":{"check":"secrets","status":"passed","anything":[1,{"a":null}]}}`
	e, err := Read(seal(t, []byte(text), k.scanner), k.policy, "pay", now)
	if err != nil || e.Type != "https://slsa.dev/provenance/v1" || !slices.Equal(e.Digests, []string{file}) || e.Check != "" || e.Status != "" || e.Tool != nil {
		t.Fatal(e, err)
	}
	if p := e.Problems(k.policy, "pay", "c0ffee", "7"); !slices.Contains(p, NotRead) {
		t.Error(p)
	}
	// Some tools write base64 for addresses.
	var env envelope
	json.Unmarshal(seal(t, []byte(text), k.scanner), &env)
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	env.Payload, env.Signatures[0].Sig = base64.URLEncoding.EncodeToString([]byte(text)), base64.URLEncoding.EncodeToString(sig)
	b, _ := json.Marshal(env)
	if again, err := Read(b, k.policy, "pay", now); err != nil || again.Content != e.Content {
		t.Error(again, err)
	}
}

func TestProblems(t *testing.T) {
	k := setUp(t)
	e, err := Read(sign(t, good(), []string{file}, k.scanner), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	loose := good()
	loose.Commit, loose.Run = "", ""
	unbound, err := Read(sign(t, loose, []string{file}, k.scanner), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	later := *k.policy
	later.EvidenceKeys = map[string]policyfile.EvidenceKey{"build": k.policy.EvidenceKeys["build"]}
	swapped := *k.policy // the same name, another key
	swapped.EvidenceKeys = map[string]policyfile.EvidenceKey{"scanner": k.policy.EvidenceKeys["build"]}
	moved := *k.policy // the scanner's key belongs to the build job now
	key := k.policy.EvidenceKeys["scanner"]
	key.Signer = "build_job"
	moved.EvidenceKeys = map[string]policyfile.EvidenceKey{"scanner": key}
	built, err := Read(sign(t, good(), []string{file}, k.build), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	promoted := *k.policy // and the other way round: old evidence does not become better
	key = k.policy.EvidenceKeys["build"]
	key.Signer = "independent"
	promoted.EvidenceKeys = map[string]policyfile.EvidenceKey{"build": key}
	narrow := *k.policy
	key = k.policy.EvidenceKeys["scanner"]
	key.Checks = []string{"sast"}
	narrow.EvidenceKeys = map[string]policyfile.EvidenceKey{"scanner": key}
	for name, c := range map[string]struct {
		e           Evidence
		p           *policyfile.Policy
		project     string
		commit, run string
		want        []string
	}{
		"fits":                   {e, k.policy, "pay", "c0ffee", "7", nil},
		"another commit":         {e, k.policy, "pay", "decade", "7", []string{OtherCommit}},
		"another run":            {e, k.policy, "pay", "c0ffee", "8", []string{OtherRun}},
		"release says nothing":   {e, k.policy, "pay", "", "", []string{NoCommit, NoRun}},
		"evidence says nothing":  {unbound, k.policy, "pay", "c0ffee", "7", []string{NoCommit, NoRun}},
		"both say nothing":       {unbound, k.policy, "pay", "", "", []string{NoCommit, NoRun}},
		"key gone":               {e, &later, "pay", "c0ffee", "7", []string{KeyGone}},
		"key replaced":           {e, &swapped, "pay", "c0ffee", "7", []string{KeyGone}},
		"key of the build job":   {e, &moved, "pay", "c0ffee", "7", []string{SelfAttested}},
		"key became independent": {built, &promoted, "pay", "c0ffee", "7", []string{SelfAttested}},
		"check taken away":       {e, &narrow, "pay", "c0ffee", "7", []string{KeyGone}},
		"another project":        {e, k.policy, "shop", "c0ffee", "7", []string{KeyGone}},
	} {
		if got := c.e.Problems(c.p, c.project, c.commit, c.run); !slices.Equal(got, c.want) {
			t.Error(name, got)
		}
	}
}

func TestSealNeedsAKeyThatUCGCanCheck(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := Seal([]byte("{}"), p384); err == nil {
		t.Error("P-384")
	}
	old, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := Seal([]byte("{}"), old); err == nil {
		t.Error("RSA")
	}
	if _, err := Seal([]byte("{}")); err == nil {
		t.Error("no key")
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"","sig":"AA=="}]}`))
	p, err := policyfile.Load([]byte(`{"environments":{"p":{"gateway":"g","projects":["pay"],"min_level":1,"mode":"enforce"}}}`))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if e, err := Read(b, p, "pay", now); err == nil {
			t.Errorf("trusted without a key: %+v", e)
		}
	})
}
