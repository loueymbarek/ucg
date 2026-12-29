//go:build unix

// Package citoken checks the identity tokens of CI systems. It knows none of
// them: all that is special about one is in the signed policy (ADR-0014, ADR-0031).
package citoken

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"guardian/internal/policyfile"
	"guardian/internal/signin"
	"guardian/internal/unique"
)

const (
	keep     = time.Hour        // how long the keys of an issuer are used
	refetch  = 10 * time.Second // how long an issuer is left alone after UCG asked it
	longest  = 24 * time.Hour   // a token that is valid for longer is refused
	skew     = time.Minute
	maxToken = 16 << 10
	maxDepth = 16
)

// ErrUnavailable means that the keys of the CI system cannot be read now.
var ErrUnavailable = errors.New("the keys of the CI system cannot be read now")

func unavailable(why string) error { return fmt.Errorf("%w: %s", ErrUnavailable, why) }

// Every other error means that the token is refused. Its text is safe to show.
func refused(why string) error { return errors.New("the identity token " + why) }

// Token is what a verified token says.
type Token struct {
	From    policyfile.Source
	Run     string
	Commit  string
	Starter string // the person who started the run, if the policy names a claim for it
	ID      string // for the audit record; not every system has one
	Problem string // a required claim has another value: the pipeline is refused
}

// System checks the tokens of one CI system.
type System struct {
	set  policyfile.CISystem
	now  func() time.Time
	http *http.Client

	asking sync.Mutex // one question to the issuer at a time
	mu     sync.Mutex
	keys   []jose.JSONWebKey
	read   time.Time // when the keys were read
	asked  time.Time
	fail   error // of the last question
}

// New checks the settings. It does not connect.
func New(set policyfile.CISystem, now func() time.Time) (*System, error) {
	s := &System{set: set, now: now}
	var roots *x509.CertPool
	if set.CA != "" {
		if roots = x509.NewCertPool(); !roots.AppendCertsFromPEM([]byte(set.CA)) {
			return nil, errors.New("ca is not a certificate in PEM format")
		}
	}
	s.http = signin.Client(roots)
	if set.Keys != nil {
		all, bad := parse(set.Keys)
		if len(all) == 0 || bad > 0 {
			return nil, errors.New("keys must be a set of public keys for signatures (JWKS)")
		}
		s.keys = all
	}
	return s, nil
}

// parse returns the keys that can check a signature, and how many others there are.
func parse(b []byte) (good []jose.JSONWebKey, bad int) {
	var set struct{ Keys []json.RawMessage }
	if unique.Check(b, maxDepth) != nil || json.Unmarshal(b, &set) != nil {
		return nil, 1
	}
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		if k.UnmarshalJSON(raw) != nil || !k.IsPublic() || !k.Valid() || k.Use != "" && k.Use != "sig" || weak(k) {
			bad++
			continue
		}
		good = append(good, k)
	}
	return good, bad
}

func weak(k jose.JSONWebKey) bool {
	r, ok := k.Key.(*rsa.PublicKey)
	return ok && r.N.BitLen() < 2048
}

// Peek reads issuer and audience of a token without any check, to find who can check it.
func Peek(raw string) (issuer, audience string, ok bool) {
	parts := strings.Split(raw, ".")
	if len(raw) > maxToken || len(parts) != 3 {
		return "", "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	claims, good := object(b)
	if err != nil || !good {
		return "", "", false
	}
	issuer, audience = text(claims["iss"]), one(claims["aud"])
	return issuer, audience, issuer != "" && audience != ""
}

// object reads the claims with their exact names. A struct would also take "ISS".
func object(b []byte) (m map[string]json.RawMessage, ok bool) {
	return m, unique.Check(b, maxDepth) == nil && json.Unmarshal(b, &m) == nil
}

// text returns a claim that is text, or nothing.
func text(raw json.RawMessage) (s string) {
	_ = json.Unmarshal(raw, &s)
	return s
}

// one returns the only audience.
func one(raw json.RawMessage) string {
	var list []string
	if json.Unmarshal(raw, &list) == nil && len(list) == 1 {
		return list[0]
	}
	return text(raw)
}

var simple = regexp.MustCompile(`\A(-?[0-9]{1,20}|true|false)\z`)

// value also takes a whole number, true and false, which some systems do not send as text.
func value(raw json.RawMessage) string {
	if simple.Match(raw) {
		return string(raw)
	}
	return text(raw)
}

// given hands the library the content whose signature was checked here.
type given []byte

func (g given) VerifySignature(context.Context, string) ([]byte, error) { return g, nil }

var plain = regexp.MustCompile(`\A[A-Za-z0-9._:/#-]{1,200}\z`) // as the server allows in a request

// Verify checks a token and returns what it says. With an error, the token is empty.
func (s *System) Verify(ctx context.Context, raw string) (Token, error) {
	if len(raw) > maxToken {
		return Token{}, refused("is too long")
	}
	payload, err := s.signature(raw)
	if err != nil {
		return Token{}, err
	}
	t, err := oidc.NewVerifier(s.set.Issuer, given(payload), &oidc.Config{ClientID: s.set.Audience, SupportedSigningAlgs: signin.Algorithms, Now: s.now}).Verify(ctx, raw)
	if err != nil {
		var expired *oidc.TokenExpiredError
		if errors.As(err, &expired) {
			return Token{}, refused("has expired")
		}
		return Token{}, refused("has a wrong issuer, audience or time")
	}
	claims, ok := object(payload)
	switch now := s.now(); {
	case !ok:
		return Token{}, refused("was not understood")
	case text(claims["iss"]) != s.set.Issuer || one(claims["aud"]) != s.set.Audience:
		return Token{}, refused("has a wrong issuer, or it is also for another program")
	case claims["exp"] == nil || claims["iat"] == nil || t.IssuedAt.After(now.Add(skew)) || t.Expiry.Sub(t.IssuedAt) > longest:
		return Token{}, refused("has a wrong time, or is valid for more than 24 hours")
	}
	c := s.set.Claims
	out := Token{From: policyfile.Source{Project: value(claims[c.Project]), Branch: value(claims[c.Branch]), PipelineFile: value(claims[c.PipelineFile])}, Run: value(claims[c.Run])}
	if from := out.From; !policyfile.Plain(from.Project, 500) || !policyfile.Plain(from.Branch, 500) || !policyfile.Plain(from.PipelineFile, 500) {
		return Token{}, refused("does not say the project, the branch and the pipeline file")
	}
	if !plain.MatchString(out.Run) {
		return Token{}, refused("does not say the run")
	}
	if c.Commit != "" {
		if out.Commit = value(claims[c.Commit]); !plain.MatchString(out.Commit) {
			return Token{}, refused("does not say the commit")
		}
	}
	if c.Starter != "" {
		if out.Starter = value(claims[c.Starter]); !policyfile.Plain(out.Starter, 200) {
			return Token{}, refused("does not say who started the run")
		}
	}
	if id := value(claims["jti"]); plain.MatchString(id) {
		out.ID = id
	}
	for name, want := range s.set.Require {
		if value(claims[name]) != want {
			out.Problem = fmt.Sprintf("the policy needs %s=%s in the identity token", name, want)
		}
	}
	return out, nil
}

// signature returns the content of a token that this issuer signed.
func (s *System) signature(raw string) ([]byte, error) {
	algorithms := make([]jose.SignatureAlgorithm, len(signin.Algorithms))
	for i, a := range signin.Algorithms {
		algorithms[i] = jose.SignatureAlgorithm(a)
	}
	j, err := jose.ParseSignedCompact(raw, algorithms)
	if err != nil {
		return nil, refused("was not understood")
	}
	h := j.Signatures[0].Protected
	// The second time with new keys: Jenkins gives a new key the name of the old one.
	for _, renew := range []bool{false, true} {
		list, err := s.find(h.KeyID, h.Algorithm, renew)
		if err != nil {
			return nil, err
		}
		for _, k := range list {
			if b, err := j.Verify(k); err == nil {
				return b, nil
			}
		}
	}
	return nil, refused("has no valid signature of the CI system")
}

// find returns the keys with this name. For an unknown name, or to renew, it asks the
// issuer again, because issuers replace their keys, but not more often than allowed.
func (s *System) find(id, algorithm string, renew bool) ([]jose.JSONWebKey, error) {
	if s.set.Keys != nil {
		return match(s.keys, id, algorithm), nil
	}
	list, again, err := s.known(id, algorithm, renew)
	if !again {
		return list, err
	}
	s.asking.Lock()
	defer s.asking.Unlock()
	if list, again, err = s.known(id, algorithm, renew); !again { // somebody else asked meanwhile
		return list, err
	}
	keys, err := s.ask()
	s.mu.Lock()
	s.asked, s.fail = s.now(), err
	if err == nil {
		s.keys, s.read = keys, s.asked
	}
	s.mu.Unlock()
	list, _, err = s.known(id, algorithm, renew)
	return list, err
}

func match(keys []jose.JSONWebKey, id, algorithm string) (list []jose.JSONWebKey) {
	for _, k := range keys {
		if (id == "" || k.KeyID == id) && (k.Algorithm == "" || k.Algorithm == algorithm) {
			list = append(list, k)
		}
	}
	return list
}

// known answers from what was read before. again is true when the issuer must be asked.
func (s *System) known(id, algorithm string, renew bool) (list []jose.JSONWebKey, again bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	recent := func(t time.Time, most time.Duration) bool {
		return !now.Before(t) && now.Sub(t) < most // never asked is long ago
	}
	usable := recent(s.read, keep)
	if usable && (!renew || recent(s.asked, refetch)) {
		if list = match(s.keys, id, algorithm); len(list) > 0 {
			return list, false, nil
		}
	}
	return nil, !recent(s.asked, refetch), s.fail
}

// ask reads the keys of the issuer.
func (s *System) ask() ([]jose.JSONWebKey, error) {
	b, err := s.get(strings.TrimRight(s.set.Issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	about, ok := object(b)
	address := text(about["jwks_uri"])
	if !ok || text(about["issuer"]) != s.set.Issuer || !policyfile.HTTPS(address) {
		return nil, unavailable("it has another issuer name than the policy, or its keys are not at an https address")
	}
	if b, err = s.get(address); err != nil {
		return nil, err
	}
	keys, _ := parse(b)
	if len(keys) == 0 {
		return nil, unavailable("it shows no key for signatures")
	}
	return keys, nil
}

func (s *System) get(address string) ([]byte, error) {
	res, err := s.http.Get(address)
	if err != nil {
		return nil, unavailable(signin.Cause(err))
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, unavailable("its answer stopped in the middle")
	}
	return b, nil
}
