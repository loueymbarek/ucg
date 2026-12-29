//go:build unix

// Package citokentest is a CI system that issues identity tokens, for tests.
package citokentest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Issuer has an HTTPS server with its public keys.
type Issuer struct {
	Web *httptest.Server

	mu     sync.Mutex
	keys   []jose.JSONWebKey
	number int
	reads  int
	broken func(http.ResponseWriter, *http.Request) bool
}

// New starts an issuer with one key.
func New() *Issuer {
	i := &Issuer{}
	i.Rotate()
	i.Web = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	return i
}

func (i *Issuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	broken := i.broken
	i.mu.Unlock()
	if broken != nil && broken(w, r) {
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": i.Web.URL, "jwks_uri": i.Web.URL + "/keys"})
	case "/keys":
		i.mu.Lock()
		i.reads++
		i.mu.Unlock()
		_, _ = w.Write(i.Keys())
	default:
		http.NotFound(w, r)
	}
}

// Break answers instead of the issuer, when f returns true. nil repairs it.
func (i *Issuer) Break(f func(http.ResponseWriter, *http.Request) bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.broken = f
}

// Reads counts how often the keys were read.
func (i *Issuer) Reads() int { i.mu.Lock(); defer i.mu.Unlock(); return i.reads }

// Rotate replaces the key.
func (i *Issuer) Rotate() {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.number++
	i.keys = []jose.JSONWebKey{{Key: k, KeyID: "key-" + string(rune('0'+i.number)), Algorithm: "RS256", Use: "sig"}}
}

// Replace makes a new key with the old name, as Jenkins does.
func (i *Issuer) Replace() {
	i.mu.Lock()
	i.number--
	i.mu.Unlock()
	i.Rotate()
}

// Key is the private key in use.
func (i *Issuer) Key() jose.JSONWebKey { i.mu.Lock(); defer i.mu.Unlock(); return i.keys[0] }

// Keys is the public key set as JSON.
func (i *Issuer) Keys() []byte {
	k := i.Key()
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.Public()}})
	return b
}

// CA is the certificate of the server.
func (i *Issuer) CA() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.Web.Certificate().Raw}))
}

// Claims are those of a good token.
func (i *Issuer) Claims(audience string, now time.Time) map[string]any {
	return map[string]any{"iss": i.Web.URL, "aud": audience, "sub": "job", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "token-1",
		"project_id": "42", "ref_path": "refs/heads/main", "config": "shop//.gitlab-ci.yml@refs/heads/main", "ref_protected": "true", "pipeline_id": "1001", "sha": "4f2a9c1", "user_id": "7"}
}

// Token signs claims as this issuer does.
func (i *Issuer) Token(claims map[string]any) string {
	k := i.Key()
	b, _ := json.Marshal(claims)
	return Sign(jose.RS256, k.Key, k.KeyID, b)
}

// Sign makes a token of any payload with any key.
func Sign(alg jose.SignatureAlgorithm, key any, id string, payload []byte) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: id}}, nil)
	if err != nil {
		panic(err)
	}
	j, err := s.Sign(payload)
	if err != nil {
		panic(err)
	}
	t, err := j.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return t
}

// Public returns the public half of a private key.
func Public(k any) any { return k.(crypto.Signer).Public() }
