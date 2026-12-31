//go:build unix

package lab

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/evidence"
	"guardian/internal/store"
)

const evidenceAPI = "/api/v1/evidence"

// proving is a lab whose policy believes a scanner and the build job.
type proving struct {
	*desk
	scanner, build crypto.Signer
	base           string // the policy without evidence keys
}

func publicPEM(k crypto.Signer) string {
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func evidenceKeys(scanner, build crypto.Signer) string {
	b, _ := json.Marshal(map[string]any{
		"scanner": map[string]any{"public_key": publicPEM(scanner), "signer": "independent", "projects": []string{"payments"}, "checks": []string{"secrets", "sast"}},
		"build":   map[string]any{"public_key": publicPEM(build), "signer": "build_job", "projects": []string{"payments"}, "checks": []string{"secrets"}},
	})
	return `,"evidence_keys":` + string(b) + "}"
}

func newProving(t *testing.T) *proving {
	t.Helper()
	p := &proving{desk: newDesk(t, enforce)}
	p.base = p.Policies["lab-org"]
	_, p.scanner, _ = ed25519.GenerateKey(nil)
	var err error
	if p.build, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	p.believes(t, evidenceKeys(p.scanner, p.build))
	return p
}

// believes starts the server with these evidence keys.
func (p *proving) believes(t *testing.T, keys string) {
	t.Helper()
	p.StopServer()
	p.Policies["lab-org"] = strings.TrimSuffix(p.base, "}") + keys
	if err := p.StartServer(); err != nil {
		t.Fatal(err)
	}
}

func (p *proving) result(change func(*evidence.Result)) evidence.Result {
	r := evidence.Result{Check: "secrets", Tool: evidence.Tool{Name: "gitleaks", Version: "8.30.1"}, Commit: "4f2a9c1", Run: "lab-1", Status: "passed", Finished: p.clock()}
	if change != nil {
		change(&r)
	}
	return r
}

func (p *proving) signed(t *testing.T, r evidence.Result, art string, by ...crypto.Signer) json.RawMessage {
	t.Helper()
	ref, err := artifact.Parse(art)
	if err != nil {
		t.Fatal(err)
	}
	s, err := evidence.Statement(r, []string{ref.Digest})
	if err != nil {
		t.Fatal(err)
	}
	b, err := evidence.Seal(s, by...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type proved struct {
	store.Evidence
	Problems []string
	Error    struct{ Code, Message string }
}

func (p *proving) sends(t *testing.T, key, project string, e json.RawMessage) (a proved, code int) {
	t.Helper()
	code, err := p.Call("POST", evidenceAPI, key, map[string]any{"project": project, "evidence": e}, &a)
	if err != nil {
		t.Fatal(err)
	}
	return a, code
}

type withEvidence struct {
	store.Release
	Evidence []proved
	More     bool `json:"more_evidence"`
}

func (p *proving) shows(t *testing.T, name, release string) (r withEvidence) {
	t.Helper()
	code, text := p.who[name].get("/api/v1/release-requests/" + release)
	if code != 200 || json.Unmarshal([]byte(text), &r) != nil {
		t.Fatal(code, text)
	}
	return r
}

func (p *proving) asked(t *testing.T) string {
	t.Helper()
	r, code, err := p.Ask("trial", p.art, nil)
	if err != nil || code != 201 {
		t.Fatal(r, code, err)
	}
	return r.ID
}

func TestEvidenceOfARelease(t *testing.T) {
	p := newProving(t)
	good := p.signed(t, p.result(nil), p.art, p.scanner)
	first, code := p.sends(t, p.Key, "payments", good)
	if code != 201 || first.ID == "" || first.SelfAttested || first.Check != "secrets" || first.Signers[0].Name != "scanner" {
		t.Fatal(first, code)
	}
	if again, code := p.sends(t, p.Key, "payments", good); code != 200 || again.ID != first.ID {
		t.Error(again, code)
	}
	if a, code := p.sends(t, p.Key, "payments", p.signed(t, p.result(nil), p.art, p.build)); code != 201 || !a.SelfAttested {
		t.Error(a, code)
	}
	p.sends(t, p.Key, "payments", p.signed(t, p.result(func(r *evidence.Result) { r.Commit, r.Check = "decade", "sast" }), p.art, p.scanner))
	elsewhere, err := p.Build("version 2")
	if err != nil {
		t.Fatal(err)
	}
	if _, code := p.sends(t, p.Key, "payments", p.signed(t, p.result(nil), elsewhere, p.scanner)); code != 201 {
		t.Error(code)
	}
	r := p.shows(t, "admin", p.asked(t))
	got := []string{}
	for _, e := range r.Evidence {
		got = append(got, fmt.Sprint(e.Check, " ", e.Status, " ", e.Problems))
	}
	want := []string{"sast passed [OTHER_COMMIT]", "secrets passed []", "secrets passed [SELF_ATTESTED]"}
	if !slices.Equal(got, want) || r.More {
		t.Errorf("%q", got)
	}
	// The pipeline sees only its release.
	var plain map[string]any
	if code, err := p.Call("GET", "/api/v1/release-requests/"+r.ID, p.Key, nil, &plain); err != nil || code != 200 || plain["evidence"] != nil {
		t.Error(plain, code, err)
	}
	// The key is not in the policy any more. What it signed stays in the record, and does not count.
	_, stranger, _ := ed25519.GenerateKey(nil)
	p.believes(t, evidenceKeys(stranger, p.build))
	for _, e := range p.shows(t, "admin", r.ID).Evidence {
		if e.Signers[0].Name == "scanner" && !slices.Contains(e.Problems, evidence.KeyGone) {
			t.Error(e)
		}
	}
	if _, code := p.sends(t, p.Key, "payments", good); code != 403 {
		t.Error("evidence of a key that is gone:", code)
	}
}

func TestRefusedEvidence(t *testing.T) {
	p := newProving(t)
	_, stranger, _ := ed25519.GenerateKey(nil)
	good := p.signed(t, p.result(nil), p.art, p.scanner)
	foreign, _, err := p.Keys.Create("client-b", "payments", "ci", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	future := p.result(nil)
	future.Finished = future.Finished.Add(time.Hour)
	for name, c := range map[string]struct {
		key, project string
		e            json.RawMessage
		code         int
		want         string
	}{
		"no key":                  {"", "payments", good, 401, "UNAUTHENTICATED"},
		"another project":         {p.Key, "website", good, 403, "WRONG_PROJECT"},
		"no project":              {p.Key, "", good, 400, "INVALID_REQUEST"},
		"a stranger":              {p.Key, "payments", p.signed(t, p.result(nil), p.art, stranger), 403, "EVIDENCE_NOT_TRUSTED"},
		"another check":           {p.Key, "payments", p.signed(t, p.result(func(r *evidence.Result) { r.Check = "sast" }), p.art, p.build), 403, "EVIDENCE_NOT_TRUSTED"},
		"from the future":         {p.Key, "payments", p.signed(t, future, p.art, p.scanner), 400, "INVALID_EVIDENCE"},
		"changed":                 {p.Key, "payments", json.RawMessage(strings.Replace(string(good), `"payload":"`, `"payload":"AAAA`, 1)), 403, "EVIDENCE_NOT_TRUSTED"},
		"not an envelope":         {p.Key, "payments", json.RawMessage(`{"a":1}`), 400, "INVALID_EVIDENCE"},
		"nothing":                 {p.Key, "payments", json.RawMessage(`null`), 400, "INVALID_EVIDENCE"},
		"too large":               {p.Key, "payments", json.RawMessage(`"` + strings.Repeat("a", 2<<20) + `"`), 413, "TOO_LARGE"},
		"of another organisation": {foreign, "payments", good, 403, "EVIDENCE_NOT_TRUSTED"},
	} {
		if a, code := p.sends(t, c.key, c.project, c.e); code != c.code || a.Error.Code != c.want {
			t.Error(name, code, a.Error)
		}
	}
	if code, err := p.Call("POST", evidenceAPI, p.Key, map[string]any{"project": "payments", "evidence": good, "trusted": true}, nil); err != nil || code != 400 {
		t.Error(code, err)
	}
	if r := p.shows(t, "admin", p.asked(t)); len(r.Evidence) != 0 {
		t.Error(r.Evidence)
	}
	_, text := p.who["admin"].get("/api/v1/audit?limit=100")
	for _, want := range []string{"EVIDENCE_NOT_TRUSTED", "INVALID_EVIDENCE"} {
		if !strings.Contains(text, want) {
			t.Error("not in the audit record:", want)
		}
	}
	// When the policy has expired, nobody knows which keys are good.
	p.later(25 * time.Hour)
	if a, code := p.sends(t, p.i.Token(p.i.Claims(labAudience, p.clock())), "payments", good); code != 403 || a.Error.Code != "POLICY_EXPIRED" {
		t.Error(a, code)
	}
}

func TestTooMuchEvidence(t *testing.T) {
	p := newProving(t)
	for i := range 101 {
		a, code := p.sends(t, p.Key, "payments", p.signed(t, p.result(func(r *evidence.Result) { r.Run = fmt.Sprint(i) }), p.art, p.scanner))
		if i < 100 && code != 201 || i == 100 && (code != 429 || a.Error.Code != "TOO_MUCH_EVIDENCE") {
			if time.Now().Minute() == 0 {
				t.Skip("a new hour began")
			}
			t.Fatal(i, code, a.Error)
		}
	}
	// Releases go on.
	p.asked(t)
}

// A pipeline that proved who it is can send evidence, too.
func TestEvidenceFromAnIdentity(t *testing.T) {
	p := newProving(t)
	token := p.i.Token(p.i.Claims(labAudience, p.clock()))
	if a, code := p.sends(t, token, "payments", p.signed(t, p.result(nil), p.art, p.scanner)); code != 201 || a.KeyID != "ci:payments-main" {
		t.Error(a, code)
	}
}

// Evidence that cannot be saved is not accepted.
func TestEvidenceWithoutDatabase(t *testing.T) {
	p := newProving(t)
	p.asked(t)
	good := p.signed(t, p.result(nil), p.art, p.scanner)
	connections(t, p.Lab, "false")
	a, code := p.sends(t, p.Key, "payments", good)
	connections(t, p.Lab, "true")
	if code != 503 || a.ID != "" {
		t.Error(a, code)
	}
	if a, code := p.sends(t, p.Key, "payments", good); code != 201 {
		t.Error(a, code)
	}
}
