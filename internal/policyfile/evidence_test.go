package policyfile

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"strings"
	"testing"
)

func pemKey(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestEvidenceKeys(t *testing.T) {
	a, private, _ := ed25519.GenerateKey(nil)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	secret, _ := x509.MarshalPKCS8PrivateKey(private)
	load := func(list map[string]any) (*Policy, error) {
		doc, _ := json.Marshal(map[string]any{"environments": map[string]any{"p": map[string]any{"gateway": "g", "projects": []string{"pay"}, "min_level": 1, "mode": "enforce"}}, "evidence_keys": list})
		return Load(doc)
	}
	key := func(change map[string]any) map[string]any {
		k := map[string]any{"public_key": pemKey(t, a), "signer": "independent", "projects": []string{"pay"}, "checks": []string{"sast"}}
		maps.Copy(k, change)
		return k
	}
	p, err := load(map[string]any{"one": key(nil), "two": key(map[string]any{"public_key": pemKey(t, &b.PublicKey), "signer": "build_job"})})
	if err != nil || p.EvidenceKeys["one"].Key == nil || p.EvidenceKeys["two"].Key == nil || p.EvidenceKeys["one"].ID == p.EvidenceKeys["two"].ID || len(p.EvidenceKeys["one"].ID) != 64 {
		t.Fatal(p, err)
	}
	for name, change := range map[string]map[string]any{
		"no key":             {"public_key": ""},
		"P-384":              {"public_key": pemKey(t, &p384.PublicKey)},
		"RSA":                {"public_key": pemKey(t, &rsaKey.PublicKey)},
		"a private key":      {"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}))},
		"another kind":       {"public_key": strings.ReplaceAll(pemKey(t, a), "PUBLIC", "ANY")},
		"two keys":           {"public_key": pemKey(t, a) + pemKey(t, &b.PublicKey)},
		"no signer":          {"signer": ""},
		"another signer":     {"signer": "Independent"},
		"no projects":        {"projects": []string{}},
		"an odd project":     {"projects": []string{"*"}},
		"a project twice":    {"projects": []string{"pay", "pay"}},
		"no checks":          {"checks": []string{}},
		"an odd check":       {"checks": []string{"SAST"}},
		"a check twice":      {"checks": []string{"sast", "sast"}},
		"an unknown setting": {"self": true},
	} {
		if _, err := load(map[string]any{"one": key(change)}); err == nil {
			t.Error(name)
		}
	}
	if _, err := load(map[string]any{"One": key(nil)}); err == nil {
		t.Error("an odd name")
	}
	// One key under two names could be independent and not.
	if _, err := load(map[string]any{"one": key(nil), "two": key(map[string]any{"signer": "build_job"})}); err == nil {
		t.Error("the same key twice")
	}
	many := map[string]any{}
	for i := range maxEvidenceKeys + 1 {
		pub, _, _ := ed25519.GenerateKey(nil)
		many[string(rune('a'+i/26))+string(rune('a'+i%26))] = key(map[string]any{"public_key": pemKey(t, pub)})
	}
	if _, err := load(many); err == nil {
		t.Error("too many keys")
	}
}
