package evidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"guardian/internal/policyfile"
)

// safe reports whether these bytes make the signature check of the file VERIFIED.
func safe(p *policyfile.Policy, raw []byte, digest string) bool {
	e, err := Read(raw, p, "pay", now)
	if err != nil {
		return true
	}
	state, _, _ := Judge(p, About{"pay", "production", digest, "c", "1"}, "signature", []Evidence{e}, now)
	return state != Verified
}

// Only a signature of the company's key over exactly this file counts, in whatever way the bundle is written.
func TestAttackCosignForms(t *testing.T) {
	k := setUp(t)
	company := newECDSA(t)
	p := cosignPolicy(t, k, public(t, company), policyfile.CosignFile)
	b64 := base64.StdEncoding.EncodeToString
	victim := decodeHex(t, file)
	ours, err := ecdsa.SignASN1(rand.Reader, company, decodeHex(t, other))
	if err != nil {
		t.Fatal(err)
	}
	// ms writes a messageSignature; the signature is the company's, over another file.
	ms := func(digestName, digest, sig string) string {
		return `"messageSignature":{"messageDigest":{"algorithm":"SHA2_256",` + digestName + `},"signature":"` + sig + `"}` + digest
	}
	d := func(b []byte) string { return `"digest":"` + b64(b) + `"` }
	head := `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",`
	good := ms(d(decodeHex(t, other)), "", b64(ours))
	stolen := ms(d(victim), "", b64(ours))
	stranger := seal(t, image(file), newECDSA(t))
	for name, raw := range map[string]string{
		"signature of another file":       head + stolen + `}`,
		"two messageSignature":            head + good + `,` + stolen + `}`,
		"two, other letter case":          head + good + `,"MessageSignature":{"messageDigest":{"algorithm":"SHA2_256",` + d(victim) + `}}}`,
		"two digests":                     head + ms(d(decodeHex(t, other))+`,`+d(victim), "", b64(ours)) + `}`,
		"two digests, other case":         head + ms(d(decodeHex(t, other))+`,"DIGEST":"`+b64(victim)+`"`, "", b64(ours)) + `}`,
		"long s in messageSignature":      head + good + ",\"me\u017f\u017fageSignature\":{}}",
		"digest beside the bundle":        head + good + `,"digest":"` + b64(victim) + `","subject":[{"digest":{"sha256":"` + file[7:] + `"}}]}`,
		"digest in hex, upper case":       head + ms(`"digest":"`+strings.ToUpper(file[7:])+`"`, "", b64(ours)) + `}`,
		"digest of 33 bytes":              head + ms(d(append(decodeHex(t, other), 0)), "", b64(ours)) + `}`,
		"something after":                 head + good + `}{}`,
		"both kinds, stranger":            head + good + `,"dsseEnvelope":` + string(stranger) + `}`,
		"DSSE of a stranger beside":       string(stranger[:len(stranger)-1]) + `,"messageSignature":` + good[len(`"messageSignature":`):] + `}`,
		"envelope type beside the bundle": head + good + `,"PayloadType":"application/vnd.in-toto+json"}`,
		"odd media type":                  `{"mediaType":"application/vnd.dev.sigstore.bundleX",` + stolen + `}`,
	} {
		if !safe(p, []byte(raw), file) {
			t.Error("VERIFIED:", name)
		}
	}
	// The honest signature names only its own file, also in URL base64 and with other letter case in the names.
	url := head + ms(`"Digest":"`+base64.URLEncoding.EncodeToString(decodeHex(t, other))+`"`, "", base64.URLEncoding.EncodeToString(ours)) + `}`
	e, err := Read([]byte(url), p, "pay", now)
	if err != nil || len(e.Digests) != 1 || e.Digests[0] != other {
		t.Fatal(e, err)
	}
	again, err := Read(e.Envelope, p, "pay", now)
	if err != nil || again.Content != e.Content || !bytes.Equal(again.Envelope, e.Envelope) {
		t.Error("the stored envelope reads differently:", string(e.Envelope), err)
	}
}

// Statements: other type, other case of the digest, and a check result by the signing key are no signature.
func TestAttackCosignStatements(t *testing.T) {
	k := setUp(t)
	company := newECDSA(t)
	p := cosignPolicy(t, k, public(t, company), policyfile.CosignImage)
	st := string(image(file))
	result, err := Statement(Result{Check: "signature", Tool: Tool{"cosign", "3"}, Status: "passed", Finished: now}, []string{file})
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"a result named like the check": string(result),
		"another predicate":             strings.Replace(st, "cosign/sign/v1", "cosign/sign/v2", 1),
		"predicateType twice, by case":  strings.Replace(st, `"predicate":{}`, `"PredicateType":"x"`, 1),
		"digest name in other case":     strings.Replace(st, `"sha256"`, `"SHA256"`, 1),
		"digest value in upper case":    strings.Replace(st, file[7:], strings.ToUpper(file[7:]), 1),
		"subject twice, by case":        strings.Replace(st, `"predicate":{}`, `"Subject":[]`, 1),
	} {
		if !safe(p, seal(t, []byte(s), company), file) {
			t.Error("VERIFIED:", name)
		}
	}
	// Several subjects: exactly these files, no more.
	two := strings.Replace(st, `"subject":[`, `"subject":[{"digest":{"sha256":"`+other[7:]+`"}},`, 1)
	e, err := Read(seal(t, []byte(two), company, k.build), p, "pay", now)
	if err != nil || len(e.Digests) != 2 || len(e.Signers) != 1 || e.Signers[0].Name != "company" {
		t.Error(e, err)
	}
	// The build job's signature next to a broken one of the company stays the build job's.
	var env envelope
	if err := json.Unmarshal(seal(t, []byte(st), company, k.build), &env); err != nil {
		t.Fatal(err)
	}
	env.Signatures[0].Sig = base64.StdEncoding.EncodeToString([]byte("broken"))
	env.Signatures[0].KeyID = p.EvidenceKeys["company"].ID
	raw, _ := json.Marshal(env)
	if !safe(p, raw, file) {
		t.Error("a key id was believed")
	}
}

// A key for another project, check or role does not sign; a policy that hides this does not load.
func TestAttackCosignPolicy(t *testing.T) {
	company := public(t, newECDSA(t))
	build := public(t, newECDSA(t))
	load := func(checks, second, keys string) error {
		_, err := policyfile.Load([]byte(`{"environments":{"production":{"gateway":"g","projects":["pay"],"min_level":1,"mode":"enforce","checks":` + checks + `}` + second + `},"evidence_keys":` + keys + `}`))
		return err
	}
	key := func(pem, signer, project, check string) string {
		return `{"public_key":` + strconv.Quote(pem) + `,"signer":"` + signer + `","projects":["` + project + `"],"checks":["` + check + `"]}`
	}
	sig := `{"signature":{"kind":"cosign_file"}}`
	ok := `{"company":` + key(company, "independent", "pay", "signature") + `}`
	if err := load(sig, "", ok); err != nil {
		t.Fatal(err)
	}
	second := `,"test":{"gateway":"g","projects":["pay"],"min_level":1,"mode":"enforce","checks":{"signature":{"tool":"x"}}}`
	for name, err := range map[string]error{
		"kind in capitals":       load(`{"signature":{"kind":"COSIGN"}}`, "", ok),
		"kind twice by case":     load(`{"signature":{"kind":"cosign_file","Kind":""}}`, "", ok),
		"check twice by case":    load(`{"signature":{"kind":"cosign_file"},"Signature":{"tool":"x"}}`, "", ok),
		"one name, two kinds":    load(sig, second, ok),
		"key of another project": load(sig, "", `{"company":`+key(company, "independent", "shop", "signature")+`}`),
		"key of another check":   load(sig, "", `{"company":`+key(company, "independent", "pay", "other")+`}`),
		"only the job's key":     load(sig, "", `{"company":`+key(build, "build_job", "pay", "signature")+`}`),
		"one key, two names":     load(sig, "", `{"company":`+key(company, "independent", "pay", "signature")+`,"job":`+key(company, "build_job", "pay", "signature")+`}`),
		"tool on a signature":    load(`{"signature":{"kind":"cosign_file","tool":"x"}}`, "", ok),
	} {
		if err == nil {
			t.Error("the policy loads:", name)
		}
	}
}

// ECDSA signs the SHA-256 of the DSSE text, so a file signature over a file with
// that text is also an image signature. So a key is for files or for images, and never for both.
func TestAttackCosignTwoForms(t *testing.T) {
	company := newECDSA(t)
	p := cosignPolicy(t, setUp(t), public(t, company), policyfile.CosignFile)
	text := pae(image(file)) // a file that somebody else chose, and the company signed
	sum := sha256.Sum256(text)
	blob, err := Read(fileBundle(t, "sha256:"+hex.EncodeToString(sum[:]), company), p, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	var b bundle
	if err := json.Unmarshal(blob.Envelope, &b); err != nil {
		t.Fatal(err)
	}
	forged, _ := json.Marshal(envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(image(file)), Signatures: []signature{{Sig: b.File.Signature}}})
	if !safe(p, forged, file) {
		t.Error("a signature of a crafted file verifies ANOTHER file, without a signature over it")
	}
}

// Whatever the bytes are: no panic, nothing but the signed files is accepted, and what is kept reads the same.
func FuzzAttackCosign(f *testing.F) {
	t := &testing.T{}
	for _, n := range []string{"blob-v2.json", "blob-v3.json", "img-v3.json", "result-v3.json", "blob-v2-old.json"} {
		f.Add(fromCosign(t, n))
	}
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle","messageSignature":null,"dsseEnvelope":null}`))
	key := strconv.Quote(string(fromCosign(t, "cosign.pub")))
	p, err := policyfile.Load([]byte(`{"environments":{"p":{"gateway":"g","projects":["pay"],"min_level":1,"mode":"enforce","checks":{"signature":{"kind":"cosign_file"}}}},"evidence_keys":{"company":{"public_key":` + key + `,"signer":"independent","projects":["pay"],"checks":["signature"]}}}`))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := Read(b, p, "pay", now)
		if err != nil {
			return
		}
		for _, d := range e.Digests {
			if e.Type != CheckResult && d != cosignFile && d != cosignImage {
				t.Errorf("a file that the key did not sign: %s", d)
			}
		}
		again, err := Read(e.Envelope, p, "pay", now)
		if err != nil || again.Content != e.Content || !bytes.Equal(again.Envelope, e.Envelope) {
			t.Errorf("kept form differs: %s %v", e.Envelope, err)
		}
	})
}
