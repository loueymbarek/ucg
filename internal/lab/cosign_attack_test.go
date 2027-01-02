//go:build unix

package lab

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"guardian/internal/evidence"
)

// A result that the signing key signs is no signature, the job cannot hide the company's signature with
// many of its own, and the gateway takes only an unchanged proof.
func TestAttackCosignLab(t *testing.T) {
	p := newProving(t)
	company, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := strings.Replace(strings.Replace(evidenceKeys(p.scanner, p.build), `["secrets"]`, `["signature"]`, 1), `"scanner":`,
		fmt.Sprintf(`"company":{"public_key":%s,"signer":"independent","projects":["payments"],"checks":["signature"]},"scanner":`, quoted(publicPEM(company))), 1)
	p.requiring(t, "trial", `{"signature":{"kind":"cosign_image","not_for":["website"]}}`, keys)

	result := p.result(func(r *evidence.Result) { r.Check = "signature" })
	if a, code := p.sends(t, p.Key, "payments", p.signed(t, result, p.art, company)); code != 403 {
		t.Error("the signing key made a result:", a, code)
	}
	p.wants(t, "trial", "denied", `"signature" is MISSING`)

	_, digest, _ := strings.Cut(p.art, "@sha256:")
	image := func(digest string, n int, by crypto.Signer) json.RawMessage { // different statements, so that each is kept
		s := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"%s"}}],"predicateType":"https://sigstore.dev/cosign/sign/v1","predicate":{"n":%d}}`, digest, n)
		b, err := evidence.Seal([]byte(s), by)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := image(digest, 0, company)
	if a, code := p.sends(t, p.Key, "payments", good); code != 201 {
		t.Fatal(a, code)
	}
	for i := range 5 {
		if a, code := p.sends(t, p.Key, "payments", image(digest, i, p.build)); code != 201 {
			t.Fatal(a, code)
		}
	}
	if a, code := p.sends(t, p.Key, "payments", bundle(t, p.art, company)); code != 403 {
		t.Error("a key for images signed a file:", a, code)
	}
	p.wants(t, "trial", "pending", "")
	list, policy, err := p.Client.Grants(ctx, p.Gateway.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	type envelope struct {
		PayloadType string `json:"payloadType"`
		Payload     []byte `json:"payload"`
		Signatures  []struct {
			Sig []byte `json:"sig"`
		} `json:"signatures"`
	}
	change := func(f func(*envelope)) json.RawMessage {
		var e envelope
		if err := json.Unmarshal(good, &e); err != nil {
			t.Fatal(err)
		}
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	changed := change(func(e *envelope) { e.Signatures[0].Sig[len(e.Signatures[0].Sig)-1] ^= 1 })
	otherDigest := change(func(e *envelope) {
		e.Payload = []byte(strings.Replace(string(e.Payload), digest, strings.Repeat("0", 64), 1))
	})
	for name, proof := range map[string][]json.RawMessage{
		"changed signature": {changed},
		"changed digest":    {otherDigest, image(strings.Repeat("0", 64), 0, company)},
		"signed as a file":  {bundle(t, p.art, company)},
		"empty":             {json.RawMessage(`{}`)},
		"null":              {json.RawMessage(`null`)},
		"a signed result":   {p.signed(t, result, p.art, company)},
	} {
		if o := p.Gateway.Process(ctx, list[0], policy, proof...); o.Refused == nil || !strings.Contains(o.Refused.Error(), "check signature is") {
			t.Errorf("%s: %+v", name, o)
		}
	}
	deployments(t, p.Lab, 0)
	p.once(t, 1) // with what the server stored
}
