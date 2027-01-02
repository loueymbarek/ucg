//go:build unix

package lab

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/evidence"
	"guardian/internal/report"
	"guardian/internal/server"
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

// requiring adds required checks to an environment of the policy.
func (p *proving) requiring(t *testing.T, env, checks, keys string) {
	t.Helper()
	old := p.base
	mark := `"` + env + `":{`
	if strings.Count(old, mark) != 1 {
		t.Fatal(old)
	}
	p.base = strings.Replace(old, mark, mark+`"checks":`+checks+`,`, 1)
	p.believes(t, keys)
	p.base = old
}

func (p *proving) wants(t *testing.T, env, status, reason string) server.Release {
	t.Helper()
	r, code, err := p.Ask(env, p.art, map[string]string{"replicas": "2"})
	if err != nil || code != 201 || r.Status != status || !strings.Contains(strings.Join(r.Decision.Reasons, "; "), reason) {
		t.Errorf("want %s %q: %d %s %+v %v", status, reason, code, r.Status, r.Decision, err)
	}
	return r
}

func (p *proving) once(t *testing.T, want int) {
	t.Helper()
	if err := p.Gateway.Once(ctx, p.Client); err != nil {
		t.Fatal(err)
	}
	deployments(t, p.Lab, want)
}

const secretsCheck = `{"secrets":{"tool":"gitleaks","max_age_hours":2,"not_for":["website"]}}`

// AT-004: without good evidence there is no release, and the gateway checks it again.
func TestRequiredCheck(t *testing.T) {
	p := newProving(t)
	p.requiring(t, "trial", secretsCheck, evidenceKeys(p.scanner, p.build))
	send := func(change func(*evidence.Result), by crypto.Signer) {
		t.Helper()
		if a, code := p.sends(t, p.Key, "payments", p.signed(t, p.result(change), p.art, by)); code != 201 {
			t.Fatal(a, code)
		}
	}
	at := func(ago time.Duration, status string) func(*evidence.Result) {
		return func(r *evidence.Result) { r.Finished, r.Status = p.clock().Add(-ago), status }
	}
	p.wants(t, "trial", "denied", `"secrets" is MISSING (NO_EVIDENCE)`)
	send(nil, p.build)
	p.wants(t, "trial", "denied", `UNTRUSTED (SELF_ATTESTED)`)
	send(at(3*time.Hour, "passed"), p.scanner)
	p.wants(t, "trial", "denied", `INCOMPLETE (TOO_OLD)`)
	send(at(119*time.Minute, "skipped"), p.scanner)
	p.wants(t, "trial", "denied", `INCOMPLETE (CHECK_SKIPPED)`)
	p.once(t, 0)
	send(at(118*time.Minute, "passed"), p.scanner)
	r := p.wants(t, "trial", "pending", "")
	if c := r.Decision.Checks; len(c) != 1 || c[0].State != "VERIFIED" || c[0].Evidence == "" {
		t.Error(c)
	}
	p.once(t, 1)
	// It gets too old, or a bad result comes, before the grant.
	old := p.wants(t, "trial", "pending", "")
	p.later(3 * time.Minute)
	p.once(t, 1)
	if r, err := p.Status(old.ID); err != nil || r.Status != "expired" || !strings.Contains(r.Reason, "TOO_OLD") {
		t.Error(r.Status, r.Reason, err)
	}
	send(at(20*time.Minute, "passed"), p.scanner)
	bad := p.wants(t, "trial", "pending", "")
	send(at(10*time.Minute, "failed"), p.scanner)
	p.once(t, 1)
	if r, err := p.Status(bad.ID); err != nil || r.Status != "expired" || !strings.Contains(r.Reason, "FAILED (CHECK_FAILED)") {
		t.Error(r.Status, r.Reason, err)
	}
	p.wants(t, "trial", "denied", "FAILED (CHECK_FAILED)")
	// Another file does not have this evidence.
	other, err := p.Build("version 2")
	if err != nil {
		t.Fatal(err)
	}
	if r, _, err := p.Ask("trial", other, map[string]string{"replicas": "2"}); err != nil || r.Status != "denied" {
		t.Error(r.Status, err)
	}
	p.once(t, 1)
}

// A server that lies cannot make the gateway deploy without good evidence.
func TestGatewayChecksEvidence(t *testing.T) {
	p := newProving(t)
	p.requiring(t, "trial", secretsCheck, evidenceKeys(p.scanner, p.build))
	good := p.signed(t, p.result(nil), p.art, p.scanner)
	p.sends(t, p.Key, "payments", good)
	p.wants(t, "trial", "pending", "")
	list, policy, err := p.Client.Grants(ctx, p.Gateway.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	elsewhere, err := p.Build("version 2")
	if err != nil {
		t.Fatal(err)
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	for name, proof := range map[string][]json.RawMessage{
		"nothing":        nil,
		"self attested":  {p.signed(t, p.result(nil), p.art, p.build)},
		"a stranger":     {p.signed(t, p.result(nil), p.art, stranger)},
		"another file":   {p.signed(t, p.result(nil), elsewhere, p.scanner)},
		"another commit": {p.signed(t, p.result(func(r *evidence.Result) { r.Commit = "x" }), p.art, p.scanner)},
		"failed":         {p.signed(t, p.result(func(r *evidence.Result) { r.Status = "failed" }), p.art, p.scanner)},
		"another run":    {p.signed(t, p.result(func(r *evidence.Result) { r.Run = "x" }), p.art, p.scanner)},
		"another tool":   {p.signed(t, p.result(func(r *evidence.Result) { r.Tool.Name = "x" }), p.art, p.scanner)},
		"skipped":        {p.signed(t, p.result(func(r *evidence.Result) { r.Status = "skipped" }), p.art, p.scanner)},
		"old":            {p.signed(t, p.result(func(r *evidence.Result) { r.Finished = r.Finished.Add(-3 * time.Hour) }), p.art, p.scanner)},
		"broken":         {json.RawMessage(`{"payload":1}`)},
	} {
		if o := p.Gateway.Process(ctx, list[0], policy, proof...); o.Refused == nil || !strings.Contains(o.Refused.Error(), "check secrets is") {
			t.Errorf("%s: %+v", name, o)
		}
	}
	if again, err := p.Build("version 1"); err != nil || again != p.art {
		t.Fatal(again, err)
	}
	deployments(t, p.Lab, 0)
	if o := p.Gateway.Process(ctx, list[0], policy, json.RawMessage(`null`), good); o.Refused != nil || o.State != "SUCCEEDED" {
		t.Errorf("%+v", o)
	}
}

// In warn mode UCG only says what is wrong. A check that is not needed for the project is no problem.
func TestChecksInOtherModes(t *testing.T) {
	p := newProving(t)
	p.base = strings.Replace(p.base, `"mode":"enforce"`, `"mode":"warn"`, -1)
	p.requiring(t, "trial", secretsCheck, evidenceKeys(p.scanner, p.build))
	if r := p.wants(t, "trial", "pending", "MISSING"); !r.Decision.WouldDeny {
		t.Error(r.Decision)
	}
	p.once(t, 1)
	p = newProving(t)
	p.requiring(t, "trial", strings.Replace(secretsCheck, "website", "payments", 1), strings.Replace(evidenceKeys(p.scanner, p.build), `"projects":["payments"]`, `"projects":["payments","website"]`, -1))
	if r := p.wants(t, "trial", "pending", ""); r.Decision.WouldDeny || r.Decision.Checks[0].State != "NOT_APPLICABLE" {
		t.Error(r.Decision)
	}
	p.once(t, 1)
}

// bundle signs the file of a release as cosign sign-blob does.
func bundle(t *testing.T, art string, by crypto.Signer) json.RawMessage {
	t.Helper()
	ref, err := artifact.Parse(art)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(ref.Digest, "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := by.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "messageSignature": map[string]any{
		"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": digest}, "signature": sig}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FR-084: only a file that the company's own Cosign key signed is released, and the gateway checks it again.
func TestCosignSignature(t *testing.T) {
	p := newProving(t)
	company, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := strings.Replace(strings.Replace(evidenceKeys(p.scanner, p.build), `["secrets"]`, `["signature"]`, 1), `"scanner":`,
		fmt.Sprintf(`"company":{"public_key":%s,"signer":"independent","projects":["payments"],"checks":["signature"]},"scanner":`, quoted(publicPEM(company))), 1)
	p.requiring(t, "trial", `{"signature":{"kind":"cosign_file","not_for":["website"]}}`, keys)
	p.wants(t, "trial", "denied", `"signature" is MISSING (NO_EVIDENCE)`)
	if a, code := p.sends(t, p.Key, "payments", bundle(t, p.art, stranger)); code != 403 || a.Error.Code != "EVIDENCE_NOT_TRUSTED" {
		t.Error(a, code)
	}
	elsewhere, err := p.Build("version 2")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Build("version 1"); err != nil || again != p.art {
		t.Fatal(again, err)
	}
	for _, b := range []json.RawMessage{bundle(t, p.art, p.build), bundle(t, elsewhere, company)} {
		if a, code := p.sends(t, p.Key, "payments", b); code != 201 {
			t.Fatal(a, code)
		}
	}
	p.wants(t, "trial", "denied", `"signature" is UNTRUSTED (SELF_ATTESTED)`)
	p.once(t, 0)
	good := bundle(t, p.art, company)
	first, code := p.sends(t, p.Key, "payments", good)
	if code != 201 || first.SelfAttested || first.Signers[0].Name != "company" {
		t.Fatal(first, code)
	}
	if second, code := p.sends(t, p.Key, "payments", bundle(t, p.art, company)); code != 200 || second.ID != first.ID {
		t.Error("another signature by the same key:", second, code)
	}
	r := p.wants(t, "trial", "pending", "")
	if c := r.Decision.Checks; len(c) != 1 || c[0].State != "VERIFIED" || c[0].Evidence != first.ID {
		t.Error(c)
	}
	list, policy, err := p.Client.Grants(ctx, p.Gateway.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	for name, proof := range map[string][]json.RawMessage{
		"nothing":        nil,
		"the build job":  {bundle(t, p.art, p.build)},
		"a stranger":     {bundle(t, p.art, stranger)},
		"another file":   {bundle(t, elsewhere, company)},
		"a check result": {p.signed(t, p.result(nil), p.art, p.scanner)},
		"a broken one":   {json.RawMessage(strings.Replace(string(bundle(t, p.art, stranger)), `"signature":"`, `"signature":"AAAA`, 1))},
	} {
		if o := p.Gateway.Process(ctx, list[0], policy, proof...); o.Refused == nil || !strings.Contains(o.Refused.Error(), "check signature is") {
			t.Errorf("%s: %+v", name, o)
		}
	}
	deployments(t, p.Lab, 0)
	p.once(t, 1)
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// FR-067, FR-080, AT-028: results from a SARIF file and a list of parts decide about a release, and the list itself is kept.
func TestReportsOfScanners(t *testing.T) {
	p := newProving(t)
	keys := strings.Replace(evidenceKeys(p.scanner, p.build), `"sast"`, `"sbom"`, 1)
	p.requiring(t, "trial", `{"secrets":{"tool":"gitleaks","not_for":["website"]},"sbom":{"tool":"npm","not_for":["website"]}}`, keys)
	scan := p.result(func(r *evidence.Result) {
		r.Findings = &evidence.Findings{Findings: report.Findings{Note: 2}, FailFrom: "warning"}
	})
	parts := p.result(func(r *evidence.Result) {
		r.Check, r.Tool.Name, r.Parts = "sbom", "npm", &report.Parts{Format: "SPDX 2.3", Count: 2}
		r.Dependencies = &evidence.Dependencies{Comparison: report.Comparison{Declared: 3, NotFound: 1, Allowed: []string{"pkg:npm/app"}}, SHA256: strings.Repeat("a", 64)}
	})
	for _, r := range []evidence.Result{scan, parts} {
		if a, code := p.sends(t, p.Key, "payments", p.signed(t, r, p.art, p.scanner)); code != 201 {
			t.Fatal(a, code)
		}
	}
	_, digest, _ := strings.Cut(p.art, "@")
	list := report.SBOM{List: []report.Part{{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0"}}}
	s, err := evidence.ListStatement(list, []string{digest}, p.clock())
	if err != nil {
		t.Fatal(err)
	}
	b, err := evidence.Seal(s, p.scanner)
	if err != nil {
		t.Fatal(err)
	}
	if a, code := p.sends(t, p.Key, "payments", b); code != 201 || a.Parts == nil || a.Parts.Count != 1 || a.Parts.Format != "CycloneDX 1.6" {
		t.Fatal(a, code)
	}
	wrong, _ := evidence.Seal([]byte(strings.Replace(string(s), `"specVersion":"1.6"`, `"specVersion":"9"`, 1)), p.scanner)
	if a, code := p.sends(t, p.Key, "payments", wrong); code != 400 || a.Error.Code != "INVALID_EVIDENCE" {
		t.Error(a, code)
	}
	r := p.wants(t, "trial", "pending", "")
	seen := 0
	for _, e := range p.shows(t, "admin", r.ID).Evidence {
		if len(e.Problems) != 0 {
			t.Error(e)
		}
		if e.Findings != nil && e.Findings.Note == 2 || e.Parts != nil {
			seen++
		}
	}
	if seen != 3 {
		t.Error("the numbers are not shown:", seen)
	}
	p.once(t, 1)

	// FR-081: somebody puts another library into the file.
	bad := p.result(func(r *evidence.Result) {
		*r = parts
		r.Status, r.Finished = "failed", r.Finished.Add(time.Second)
		r.Dependencies = &evidence.Dependencies{Comparison: report.Comparison{Declared: 2, Unexpected: 1, NotFound: 1}, SHA256: strings.Repeat("a", 64)}
	})
	if a, code := p.sends(t, p.Key, "payments", p.signed(t, bad, p.art, p.scanner)); code != 201 || a.Dependencies == nil || a.Dependencies.Unexpected != 1 {
		t.Fatal(a, code)
	}
	p.wants(t, "trial", "denied", "sbom")
	if code, text := p.who["admin"].get("/api/v1/audit?limit=100"); code != 200 || !strings.Contains(text, "2 parts declared: 1 unexpected") || !strings.Contains(text, "allowed without being declared: pkg:npm/app") {
		t.Error("the audit record does not say it:", code)
	}
}
