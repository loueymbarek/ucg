// Package signintest is a small identity provider for tests. It signs real
// tokens and checks what a real provider checks: client, address, code and PKCE.
package signintest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// ClientID and Secret are what UCG uses at this provider.
const (
	ClientID = "ucg"
	Secret   = "client-secret-of-ucg"
)

// Provider is one identity provider. Change its fields only between requests.
type Provider struct {
	*httptest.Server
	Key     *ecdsa.PrivateKey
	Now     func() time.Time
	Subject string
	// Path is the end of the only registered redirect address. Empty allows all.
	Path string
	// Claims changes the content of the next tokens, and Sign replaces the signature.
	Claims func(map[string]any)
	Sign   func(payload []byte) string
	// Answer replaces the answer of a path.
	Answer map[string]http.HandlerFunc

	mu    sync.Mutex
	codes map[string]url.Values
	calls map[string]int
	Seen  []string // codes that were given out
}

// New starts a provider with this certificate.
func New(cert tls.Certificate) *Provider {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	p := &Provider{Key: key, Now: time.Now, Subject: "person-1", Answer: map[string]http.HandlerFunc{}, codes: map[string]url.Values{}, calls: map[string]int{}}
	p.Server = httptest.NewUnstartedServer(p)
	p.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	p.StartTLS()
	return p
}

// Calls counts the requests to a path.
func (p *Provider) Calls(path string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.calls[path] }

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.calls[r.URL.Path]++
	p.mu.Unlock()
	if h := p.Answer[r.URL.Path]; h != nil {
		h(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(p.Discovery())
	case "/keys":
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: p.Key.Public(), KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	case "/authorize":
		q := r.URL.Query()
		if q.Get("client_id") != ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" || !strings.HasSuffix(q.Get("redirect_uri"), p.Path) {
			http.Error(w, "bad request", 400)
			return
		}
		code := rand.Text()
		p.mu.Lock()
		p.codes[code] = q
		p.Seen = append(p.Seen, code)
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {p.URL}}.Encode(), http.StatusFound)
	case "/token":
		id, secret, _ := r.BasicAuth()
		p.mu.Lock()
		q, there := p.codes[r.PostFormValue("code")]
		delete(p.codes, r.PostFormValue("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if id != ClientID || secret != Secret || !there || q.Get("redirect_uri") != r.PostFormValue("redirect_uri") || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"secret text of the provider"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-token-of-the-provider", "token_type": "Bearer", "expires_in": 60, "id_token": p.Token(q.Get("nonce"))})
	default:
		http.NotFound(w, r)
	}
}

// Discovery is the normal description of the provider.
func (p *Provider) Discovery() map[string]any {
	return map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"ES256"}, "authorization_response_iss_parameter_supported": true}
}

// Token makes an ID token.
func (p *Provider) Token(nonce string) string {
	now := p.Now()
	c := map[string]any{"iss": p.URL, "sub": p.Subject, "aud": ClientID, "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "nonce": nonce, "name": "Amira <b>Test</b>", "acr": "2", "amr": []string{"pwd", "otp"}}
	if p.Claims != nil {
		p.Claims(c)
	}
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	if p.Sign != nil {
		return p.Sign(b)
	}
	return Signed(b, jose.ES256, p.Key)
}

// Signed signs a payload with key ID k1.
func Signed(payload []byte, alg jose.SignatureAlgorithm, key any) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		panic(err)
	}
	o, err := s.Sign(payload)
	if err != nil {
		panic(err)
	}
	t, err := o.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return t
}
