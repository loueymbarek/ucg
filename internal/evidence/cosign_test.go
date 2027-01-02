package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"guardian/internal/policyfile"
)

// The files in testdata/cosign are from the real program, versions 2.6.6 and 3.1.7.
const (
	cosignFile  = "sha256:704e917681e84d45ecce1c5ed36dec09d962f989777a42ac3d84b89b6c131114"
	cosignImage = "sha256:b8003c8daa1a4939bde146430f5976d0327f807818a3f5cb930b6246520b0ed8"
)

func fromCosign(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/cosign/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// cosignPolicy needs a signature of the company's key, or of the key of the build job in "weak".
func cosignPolicy(t *testing.T, k keys, company, kind string) *policyfile.Policy {
	t.Helper()
	env := func(checks map[string]any) map[string]any {
		return map[string]any{"gateway": "gw", "projects": []string{"pay"}, "min_level": 1, "mode": "enforce", "checks": checks}
	}
	doc, _ := json.Marshal(map[string]any{
		"environments": map[string]any{
			"production": env(map[string]any{"signature": map[string]any{"kind": kind}, "secrets": map[string]any{"tool": "gitleaks"}}),
			"weak":       env(map[string]any{"job-signature": map[string]any{"kind": kind, "self_attested": true}}),
		},
		"evidence_keys": map[string]any{
			"company": map[string]any{"public_key": company, "signer": "independent", "projects": []string{"pay"}, "checks": []string{"signature"}},
			"job":     map[string]any{"public_key": public(t, k.build), "signer": "build_job", "projects": []string{"pay"}, "checks": []string{"job-signature", "signature"}},
			"scanner": map[string]any{"public_key": public(t, k.scanner), "signer": "independent", "projects": []string{"pay"}, "checks": []string{"secrets"}},
		},
	})
	p, err := policyfile.Load(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fileBundle signs a digest as cosign sign-blob does.
func fileBundle(t *testing.T, digest string, by crypto.Signer) []byte {
	t.Helper()
	d := decodeHex(t, digest)
	sig, err := ecdsa.SignASN1(rand.Reader, by.(*ecdsa.PrivateKey), d)
	if err != nil {
		t.Fatal(err)
	}
	return bundleOf("SHA2_256", d, sig)
}

func bundleOf(algorithm string, digest, sig []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString
	b, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "messageSignature": map[string]any{
		"messageDigest": map[string]any{"algorithm": algorithm, "digest": b64(digest)}, "signature": b64(sig)}})
	return b
}

func decodeHex(t *testing.T, digest string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func image(digest string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + digest[7:] + `"},"annotations":{}}],"predicateType":"https://sigstore.dev/cosign/sign/v1","predicate":{}}`)
}

// AT-005: signatures of the real Cosign with the company's own key, without the public Sigstore.
func TestRealCosign(t *testing.T) {
	files := cosignPolicy(t, setUp(t), string(fromCosign(t, "cosign.pub")), policyfile.CosignFile)
	images := cosignPolicy(t, setUp(t), string(fromCosign(t, "cosign.pub")), policyfile.CosignImage)
	for name, digest := range map[string]string{"blob-v2.json": cosignFile, "blob-v3.json": cosignFile, "img-v3.json": cosignImage} {
		p, kind, no := files, SignedFile, images
		if digest == cosignImage {
			p, kind, no = images, SignedImage, files
		}
		if _, err := Read(fromCosign(t, name), no, "pay", now); !errors.Is(err, ErrUntrusted) {
			t.Error("the other kind:", name, err)
		}
		e, err := Read(fromCosign(t, name), p, "pay", now)
		if err != nil || e.Type != kind || len(e.Digests) != 1 || e.Digests[0] != digest || e.Signers[0].Name != "company" || e.SelfAttested {
			t.Fatal(name, e, err)
		}
		if problems := e.Problems(p, "pay", "c0ffee", "7"); len(problems) != 0 {
			t.Error(name, problems)
		}
		// What is kept can be read again, as the gateway does. It has nothing that nobody signed.
		again, err := Read(e.Envelope, p, "pay", now)
		if err != nil || again.Content != e.Content || string(again.Envelope) != string(e.Envelope) || strings.Contains(string(e.Envelope), "hint") {
			t.Error(name, again, err)
		}
		if state, reason, i := Judge(p, About{"pay", "production", digest, "c0ffee", "7"}, "signature", []Evidence{e}, now.Add(9999*time.Hour)); state != Verified || i != 0 {
			t.Error(name, state, reason, i)
		}
		if state, _, _ := Judge(p, About{"pay", "production", file, "c0ffee", "7"}, "signature", []Evidence{e}, now); state != Missing {
			t.Error(name, "another file:", state)
		}
	}
	p := files
	// Two signatures of the same file are the same statement.
	a, _ := Read(fromCosign(t, "blob-v2.json"), p, "pay", now)
	b, _ := Read(fromCosign(t, "blob-v3.json"), p, "pay", now)
	if a.Content != b.Content {
		t.Error("the same file and key give two contents")
	}
	if _, err := Read(fromCosign(t, "blob-v2-old.json"), p, "pay", now); !errors.Is(err, ErrFormat) {
		t.Error("the old bundle does not name its file:", err)
	}
	if _, err := Read(fromCosign(t, "blob-v3.json"), p, "shop", now); !errors.Is(err, ErrUntrusted) {
		t.Error("another project:", err)
	}
}

// Cosign can also sign the result of a scanner (attest-blob), when its key may sign that check.
func TestResultFromCosign(t *testing.T) {
	k := setUp(t)
	late := time.Date(2027, 1, 2, 12, 5, 0, 0, time.UTC)
	k.policy.EvidenceKeys["scanner"] = with(t, k.policy.EvidenceKeys["scanner"], string(fromCosign(t, "cosign.pub")))
	e, err := Read(fromCosign(t, "result-v3.json"), k.policy, "pay", late)
	if err != nil || e.Check != "secrets" || e.Status != "passed" || e.Digests[0] != cosignFile {
		t.Error(e, err)
	}
	if _, err := Read(fromCosign(t, "result-v3.json"), cosignPolicy(t, k, string(fromCosign(t, "cosign.pub")), policyfile.CosignFile), "pay", late); !errors.Is(err, ErrUntrusted) {
		t.Error("a key for signatures signed the result of a check:", err)
	}
}

func with(t *testing.T, k policyfile.EvidenceKey, pem string) policyfile.EvidenceKey {
	t.Helper()
	var err error
	if k.Key, k.ID, err = policyfile.ParseEvidenceKey(pem); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestWrongCosign(t *testing.T) {
	k := setUp(t)
	p := cosignPolicy(t, k, string(fromCosign(t, "cosign.pub")), policyfile.CosignFile)
	real := string(fromCosign(t, "blob-v3.json"))
	put := func(old, new string) []byte {
		t.Helper()
		if strings.Count(real, old) != 1 {
			t.Fatal(old)
		}
		return []byte(strings.Replace(real, old, new, 1))
	}
	sum := sha256.Sum256([]byte("another file"))
	otherDigest := base64.StdEncoding.EncodeToString(sum[:])
	dsse := `"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]},`
	for name, c := range map[string]struct {
		raw  []byte
		want error
	}{
		"another file":                  {put("cE6RdoHoTUXszhxe023sCdli+Yl3ekKsPYS4m2wTERQ=", otherDigest), ErrUntrusted},
		"a short digest":                {put("cE6RdoHoTUXszhxe023sCdli+Yl3ekKsPYS4m2wTERQ=", "cE6R"), ErrFormat},
		"no digest":                     {put("cE6RdoHoTUXszhxe023sCdli+Yl3ekKsPYS4m2wTERQ=", ""), ErrFormat},
		"digest not base64":             {put("cE6RdoHoTUXszhxe023sCdli+Yl3ekKsPYS4m2wTERQ=", "?"), ErrFormat},
		"another hash":                  {put("SHA2_256", "SHA2_512"), ErrFormat},
		"both kinds":                    {put(`"messageSignature"`, dsse+`"messageSignature"`), ErrFormat},
		"two texts":                     {put(`"messageSignature"`, `"payload":"e30=","messageSignature"`), ErrFormat},
		"no kind":                       {[]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`), ErrFormat},
		"another type":                  {put("vnd.dev.sigstore.bundle", "vnd.other"), ErrFormat},
		"no type":                       {put(`"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",`, ""), ErrFormat},
		"signature not base64":          {bundleText("?"), ErrFormat},
		"no signature":                  {bundleText(""), ErrUntrusted},
		"a stranger":                    {fileBundle(t, file, newECDSA(t)), ErrUntrusted},
		"the scanner":                   {seal(t, image(file), k.scanner), ErrUntrusted},
		"it says it is a file":          {seal(t, []byte(strings.Replace(string(image(file)), SignedImage, SignedFile, 1)), k.build), ErrFormat},
		"an image for the key of files": {seal(t, image(file), k.build), ErrUntrusted},
		"a long statement":              {seal(t, []byte(strings.Replace(string(image(file)), `"predicate":{}`, `"predicate":{"a":"`+strings.Repeat("x", maxResult)+`"}`, 1)), k.build), ErrFormat},
	} {
		if e, err := Read(c.raw, p, "pay", now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v %v", name, e, err)
		}
	}
}

func bundleText(sig string) []byte {
	return []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":"cE6RdoHoTUXszhxe023sCdli+Yl3ekKsPYS4m2wTERQ="},"signature":"` + sig + `"}}`)
}

// Who signed it decides.
func TestJudgeCosign(t *testing.T) {
	k := setUp(t)
	company := newECDSA(t)
	p, images := cosignPolicy(t, k, public(t, company), policyfile.CosignFile), cosignPolicy(t, k, public(t, company), policyfile.CosignImage)
	read := func(raw []byte) Evidence {
		t.Helper()
		e, err := Read(raw, p, "pay", now)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ours, job := read(fileBundle(t, file, company)), read(fileBundle(t, file, k.build))
	both, err := Read(seal(t, image(file), company, k.build), images, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	result := read(sign(t, good(), []string{file}, k.scanner))
	gone := ours
	gone.Signers = []Signer{{"company", "another key"}}
	moved := ours // the key was with the build job when this arrived
	moved.SelfAttested = true
	for name, c := range map[string]struct {
		env, check string
		list       []Evidence
		want       string
		which      int
	}{
		"good":                     {"production", "signature", []Evidence{ours}, "VERIFIED ", 0},
		"an image is no file":      {"production", "signature", []Evidence{both}, "MISSING NO_EVIDENCE", -1},
		"nothing":                  {"production", "signature", nil, "MISSING NO_EVIDENCE", -1},
		"only the job":             {"production", "signature", []Evidence{job}, "UNTRUSTED SELF_ATTESTED", 0},
		"the job, and the company": {"production", "signature", []Evidence{job, ours}, "VERIFIED ", 1},
		"the company, and the job": {"production", "signature", []Evidence{ours, job}, "VERIFIED ", 0},
		"the key is gone":          {"production", "signature", []Evidence{gone}, "UNTRUSTED KEY_NOT_VALID", 0},
		"it was with the job":      {"production", "signature", []Evidence{moved}, "UNTRUSTED SELF_ATTESTED", 0},
		"a result is no signature": {"production", "signature", []Evidence{result}, "MISSING NO_EVIDENCE", -1},
		"a signature is no result": {"production", "secrets", []Evidence{ours}, "MISSING NO_EVIDENCE", -1},
		"the job is enough":        {"weak", "job-signature", []Evidence{job}, "VERIFIED ", 0},
		"the key of another check": {"weak", "job-signature", []Evidence{ours}, "UNTRUSTED KEY_NOT_VALID", 0},
	} {
		state, reason, which := Judge(p, About{"pay", c.env, file, "", ""}, c.check, c.list, now)
		if state+" "+reason != c.want || which != c.which {
			t.Errorf("%s: %s %s %d", name, state, reason, which)
		}
	}
	if state, reason, _ := Judge(images, About{"pay", "production", file, "", ""}, "signature", []Evidence{ours, both}, now); state != Verified || reason != "" {
		t.Error("an image with two signatures:", state, reason)
	}
	if problems := job.Problems(p, "pay", "", ""); strings.Join(problems, " ") != SelfAttested {
		t.Error(problems)
	}
	if problems := gone.Problems(p, "pay", "", ""); strings.Join(problems, " ") != KeyGone {
		t.Error(problems)
	}
}

func newECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A key for signatures cannot make the result of a check, whatever its name is. Also not when the key got this role later.
func TestSigningKeyMakesNoResult(t *testing.T) {
	k := setUp(t)
	company := newECDSA(t)
	r := good()
	r.Check = "signature"
	raw := sign(t, r, []string{file}, company)
	for _, kind := range []string{policyfile.CosignFile, policyfile.CosignImage} {
		p := cosignPolicy(t, k, public(t, company), kind)
		if e, err := Read(raw, p, "pay", now); !errors.Is(err, ErrUntrusted) {
			t.Error(kind, e, err)
		}
		old := Evidence{Type: CheckResult, Digests: []string{file}, Check: "signature", Commit: "c", Run: "7", Signers: []Signer{{"company", p.EvidenceKeys["company"].ID}}}
		if problems := old.Problems(p, "pay", "c", "7"); strings.Join(problems, " ") != KeyGone {
			t.Error(kind, problems)
		}
	}
}

// Evidence that was kept is looked at with the policy of now.
func TestProblemsOfOtherKinds(t *testing.T) {
	k := setUp(t)
	p := cosignPolicy(t, k, public(t, newECDSA(t)), policyfile.CosignFile)
	by := []Signer{{"company", p.EvidenceKeys["company"].ID}}
	for _, c := range []struct{ kind, project, want string }{
		{SignedFile, "pay", ""},
		{SignedFile, "shop", KeyGone},
		{SignedImage, "pay", KeyGone},             // the key is for files now
		{"urn:x", "pay", KeyGone + " " + NotRead}, // a key for signatures says nothing else
		{"urn:x", "shop", KeyGone + " " + NotRead},
	} {
		if got := strings.Join(Evidence{Type: c.kind, Signers: by}.Problems(p, c.project, "", ""), " "); got != c.want {
			t.Error(c, got)
		}
	}
}

// Also a statement that UCG does not read has a limit.
func TestLongStatement(t *testing.T) {
	k := setUp(t)
	of := func(size int) []byte {
		head := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + file[7:] + `"}}],"predicateType":"urn:x","predicate":"`
		return seal(t, []byte(head+strings.Repeat("x", size-len(head)-2)+`"}`), k.scanner)
	}
	if _, err := Read(of(MaxPayload), k.policy, "pay", now); err != nil {
		t.Error(err)
	}
	if _, err := Read(of(MaxPayload+1), k.policy, "pay", now); !errors.Is(err, ErrFormat) {
		t.Error(err)
	}
}
