//go:build unix

// Package signin lets people sign in at the identity provider of their
// organisation, with OpenID Connect. It never keeps or shows a token.
package signin

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"guardian/internal/pki"
	"guardian/internal/unique"
)

const (
	keep     = time.Hour        // how long the description of a provider is used
	retry    = 10 * time.Second // how long a provider that failed is left alone
	oldest   = 10 * time.Minute // a new token cannot be older
	skew     = 5 * time.Minute
	maxBytes = 1 << 20 // of one answer
)

// Algorithms are the accepted ones. Only signatures with a private key count: a
// client secret or a public key can never sign a token.
var Algorithms = []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512, oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA}

// Config is the registration of UCG at the identity provider of one organisation.
type Config struct {
	Issuer   string   `json:"issuer"`
	ClientID string   `json:"client_id"`
	ACR      []string `json:"acr_values"` // accepted sign-in strengths; one is enough
	AMR      []string `json:"amr_values"` // accepted ways to sign in; one is enough
	CA       string   `json:"ca"`         // file with the CA of a private provider

	Secret string         `json:"-"` // from sign-in.secret
	Roots  *x509.CertPool `json:"-"` // from CA; nil means the CAs of this computer
}

// Read reads sign-in.json and sign-in.secret from the folder of an organisation.
// It returns nil when there is no sign-in.json.
func Read(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, "sign-in.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := unique.Check(b, 3); err != nil {
		return nil, fmt.Errorf("sign-in.json: %w", err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("sign-in.json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("sign-in.json: data after the settings")
	}
	secret, err := pki.ReadSecret(filepath.Join(dir, "sign-in.secret"))
	if err != nil {
		return nil, err
	}
	c.Secret = strings.TrimSpace(string(secret))
	if c.CA != "" {
		if !filepath.IsAbs(c.CA) {
			c.CA = filepath.Join(dir, c.CA)
		}
		if c.Roots, err = pki.Pool(c.CA); err != nil {
			return nil, err
		}
	}
	return &c, c.Check()
}

// Check refuses settings that cannot be safe.
func (c Config) Check() error {
	if !address(c.Issuer) || strings.Contains(c.Issuer, "?") {
		return errors.New("sign-in: \"issuer\" must be an https:// address without a question mark")
	}
	if c.ClientID == "" || c.Secret == "" {
		return errors.New("sign-in: the client ID or the client secret is missing")
	}
	if slices.Contains(c.ACR, "") || slices.Contains(c.AMR, "") || c.ACR != nil && len(c.ACR) == 0 || c.AMR != nil && len(c.AMR) == 0 {
		return errors.New("sign-in: acr_values or amr_values is empty")
	}
	return nil
}

// Registration is the same for two configurations that use the same registration.
func (c Config) Registration() string {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return c.Issuer + " " + c.ClientID
	}
	host := strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	return host + strings.TrimRight(u.Path, "/") + " " + c.ClientID
}

func address(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && !strings.Contains(s, "#")
}

// Person is somebody who has signed in.
type Person struct {
	Issuer  string
	Subject string // the fixed ID at the provider
	Name    string // only to show: the person may be able to choose it
}

// Refused means that the provider answered, and nobody may sign in with that
// answer. The text is safe to show.
type Refused struct {
	Reason  string
	Subject string // only when everything about the person was verified
}

func (r *Refused) Error() string { return r.Reason }

// ErrUnavailable means that the provider cannot be used now.
var ErrUnavailable = errors.New("the identity provider cannot be used now")

func unavailable(why string) error { return fmt.Errorf("%w: %s", ErrUnavailable, why) }
func refused(why string) error     { return &Refused{Reason: why} }

// Flow is one sign-in that began. It must stay with the browser that began it.
type Flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
}

// Provider is the identity provider of one organisation.
type Provider struct {
	cfg      Config
	redirect string
	now      func() time.Time
	http     *http.Client

	mu    sync.Mutex
	known *known
	fail  error
	asked time.Time
}

// known is what the provider said about itself.
type known struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	names    bool // it promised to name itself in every answer
}

// New returns a provider. It connects at the first sign-in. The provider sends
// people back to redirect.
func New(cfg Config, redirect string, now func() time.Time) (*Provider, error) {
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	if !address(redirect) {
		return nil, errors.New("sign-in: \"public_address\" in server.json must be the https:// address of this server")
	}
	return &Provider{cfg: cfg, redirect: redirect, now: now, http: Client(cfg.Roots)}, nil
}

// Client returns a client for providers: short answers, a time limit, and no
// redirects. nil means the CAs of this computer.
func Client(roots *x509.CertPool) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	t.MaxResponseHeaderBytes = 64 << 10
	return &http.Client{Timeout: 10 * time.Second, Transport: careful{t}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// careful limits answers. It makes an error of a read that failed, so that its
// text goes nowhere.
type careful struct{ next http.RoundTripper }

func (c careful) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := c.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if r.Method == http.MethodGet && res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(res.Body, maxBytes), res.Body}
	return res, nil
}

// Cause describes an error of the library without its text, which can repeat
// what the provider sent.
func Cause(err error) string {
	var u *url.Error
	var cert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &cert):
		return "its certificate is not trusted"
	case errors.As(err, &u) && u.Timeout():
		return "no answer in time"
	case errors.As(err, &u):
		return "no connection, or an answer with an error"
	}
	return "its answer was not understood"
}

func (p *Provider) discover() (*known, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch age := p.now().Sub(p.asked); {
	case p.asked.IsZero() || age < 0:
	case p.fail != nil && age < retry:
		return nil, p.fail
	case p.known != nil && age < keep:
		return p.known, nil
	}
	p.known, p.fail = p.ask()
	p.asked = p.now()
	return p.known, p.fail
}

func (p *Provider) ask() (*known, error) {
	// The library keeps this context to read new signing keys later.
	ctx := oidc.ClientContext(context.Background(), p.http)
	o, err := oidc.NewProvider(ctx, p.cfg.Issuer)
	if err != nil {
		var other *oidc.IssuerMismatchError
		if errors.As(err, &other) {
			return nil, unavailable("it has another issuer name than sign-in.json")
		}
		return nil, unavailable(Cause(err))
	}
	var more struct {
		Keys    string   `json:"jwks_uri"`
		Names   bool     `json:"authorization_response_iss_parameter_supported"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := o.Claims(&more); err != nil {
		return nil, unavailable("its answer was not understood")
	}
	e := o.Endpoint()
	for _, a := range []string{e.AuthURL, e.TokenURL, more.Keys} {
		if !address(a) {
			return nil, unavailable("one of its addresses does not use https")
		}
	}
	// Without a choice the library tries both ways, and sends the code twice.
	e.AuthStyle = oauth2.AuthStyleInHeader
	if len(more.Methods) > 0 && !slices.Contains(more.Methods, "client_secret_basic") {
		e.AuthStyle = oauth2.AuthStyleInParams
	}
	return &known{
		oauth:    oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.Secret, Endpoint: e, RedirectURL: p.redirect, Scopes: []string{oidc.ScopeOpenID, "profile"}},
		verifier: oidc.NewVerifier(p.cfg.Issuer, keys{oidc.NewRemoteKeySet(ctx, more.Keys)}, &oidc.Config{ClientID: p.cfg.ClientID, SupportedSigningAlgs: Algorithms, Now: p.now}),
		names:    more.Names,
	}, nil
}

type downKey struct{}

// keys notes when the signing keys could not be read. The library loses that.
type keys struct{ oidc.KeySet }

func (k keys) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	b, err := k.KeySet.VerifySignature(ctx, jwt)
	var u *url.Error
	if down, ok := ctx.Value(downKey{}).(*bool); ok && (errors.As(err, &u) || ctx.Err() != nil) {
		*down = true
	}
	return b, err
}

// Begin returns the address where the person signs in.
func (p *Provider) Begin(f Flow) (string, error) {
	k, err := p.discover()
	if err != nil {
		return "", err
	}
	more := []oauth2.AuthCodeOption{oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)}
	if len(p.cfg.ACR) > 0 {
		more = append(more, oauth2.SetAuthURLParam("acr_values", strings.Join(p.cfg.ACR, " ")))
	}
	return k.oauth.AuthCodeURL(f.State, more...), nil
}

var errorCode = regexp.MustCompile(`\A[a-z_]{1,60}\z`)

// Finish checks the answer that the browser brought, and returns who signed in.
// The caller makes sure that a flow is used once.
func (p *Provider) Finish(ctx context.Context, f Flow, answer url.Values) (Person, error) {
	for _, name := range []string{"state", "iss", "error", "code"} {
		if len(answer[name]) > 1 {
			return Person{}, refused("the answer has a value twice")
		}
	}
	if f.State == "" || f.Nonce == "" || f.Verifier == "" || !equal(answer.Get("state"), f.State) {
		return Person{}, refused("the answer does not belong to this sign-in")
	}
	k, err := p.discover()
	if err != nil {
		return Person{}, err
	}
	// Otherwise a code of one provider could be sent to another one.
	if answer.Has("iss") && answer.Get("iss") != p.cfg.Issuer || k.names && !answer.Has("iss") {
		return Person{}, refused("the answer comes from another identity provider")
	}
	if answer.Has("error") {
		if e := answer.Get("error"); errorCode.MatchString(e) {
			return Person{}, refused("the identity provider refused the sign-in: " + e)
		}
		return Person{}, refused("the identity provider refused the sign-in")
	}
	if answer.Get("code") == "" {
		return Person{}, refused("the answer has no code")
	}
	token, err := k.oauth.Exchange(context.WithValue(ctx, oauth2.HTTPClient, p.http), answer.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		var r *oauth2.RetrieveError
		switch {
		case !errors.As(err, &r):
			return Person{}, unavailable(Cause(err))
		case r.ErrorCode == "invalid_grant":
			return Person{}, refused("the identity provider did not accept the code")
		case r.ErrorCode == "invalid_client" || r.ErrorCode == "unauthorized_client":
			return Person{}, unavailable("it did not accept the client ID or the client secret")
		}
		return Person{}, unavailable(fmt.Sprintf("status %d instead of a token", r.Response.StatusCode))
	}
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return Person{}, refused("the identity provider sent no ID token")
	}
	down := false
	t, err := k.verifier.Verify(context.WithValue(ctx, downKey{}, &down), raw)
	if down {
		return Person{}, unavailable("its signing keys cannot be read")
	}
	if err != nil {
		var expired *oidc.TokenExpiredError
		if errors.As(err, &expired) {
			return Person{}, refused("the ID token expired")
		}
		return Person{}, refused("the ID token has a wrong signature, issuer, audience or time")
	}
	return p.person(t, f)
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// person checks what the library leaves to its caller.
func (p *Provider) person(t *oidc.IDToken, f Flow) (Person, error) {
	var raw json.RawMessage
	claims := map[string]json.RawMessage{} // exact names; a struct would also take "SUB"
	if t.Claims(&raw) != nil || unique.Check(raw, 32) != nil || json.Unmarshal(raw, &claims) != nil {
		return Person{}, refused("the ID token was not understood")
	}
	text := func(name string) (s string) {
		if json.Unmarshal(claims[name], &s) != nil {
			return ""
		}
		return s
	}
	now := p.now()
	switch {
	case text("iss") != p.cfg.Issuer: // the library accepts a second name for Google
		return Person{}, refused("the ID token has another issuer")
	case len(t.Audience) != 1 || t.Audience[0] != p.cfg.ClientID:
		return Person{}, refused("the ID token is also for another program")
	case claims["azp"] != nil && text("azp") != p.cfg.ClientID:
		return Person{}, refused("the ID token was made for another program")
	case !equal(text("nonce"), f.Nonce):
		return Person{}, refused("the ID token does not belong to this sign-in")
	case t.IssuedAt.Before(now.Add(-oldest)) || t.IssuedAt.After(now.Add(skew)):
		return Person{}, refused("the ID token is not new")
	}
	who := Person{Issuer: p.cfg.Issuer, Subject: text("sub")}
	if !ValidSubject(who.Subject) {
		return Person{}, refused("the ID token has no usable ID of the person")
	}
	var amr []string
	if json.Unmarshal(claims["amr"], &amr) != nil {
		amr = nil
	}
	if len(p.cfg.ACR) > 0 && !slices.Contains(p.cfg.ACR, text("acr")) || len(p.cfg.AMR) > 0 && !slices.ContainsFunc(amr, func(a string) bool { return slices.Contains(p.cfg.AMR, a) }) {
		return Person{}, &Refused{"the sign-in was not strong enough; a second factor may be needed", who.Subject}
	}
	if who.Name = text("name"); who.Name == "" {
		who.Name = text("preferred_username")
	}
	who.Name = clean(who.Name)
	return who, nil
}

// ValidSubject reports whether s can be the fixed ID of a person.
func ValidSubject(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// clean makes a name safe to store and short.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}
