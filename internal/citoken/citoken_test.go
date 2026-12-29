//go:build unix

package citoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"guardian/internal/citoken/citokentest"
	"guardian/internal/policyfile"
)

const audience = "https://ucg.example/lab-org"

func settings(i *citokentest.Issuer) policyfile.CISystem {
	return policyfile.CISystem{Issuer: i.Web.URL, Audience: audience, CA: i.CA(),
		Claims:  policyfile.Claims{Project: "project_id", Branch: "ref_path", PipelineFile: "config", Run: "pipeline_id", Commit: "sha"},
		Require: map[string]string{"ref_protected": "true"}}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func start(t *testing.T) (*citokentest.Issuer, *System, *clock) {
	t.Helper()
	i := citokentest.New()
	t.Cleanup(i.Web.Close)
	c := &clock{time.Now()}
	s, err := New(settings(i), c.now)
	if err != nil {
		t.Fatal(err)
	}
	return i, s, c
}

func isRefused(err error) bool { return err != nil && !errors.Is(err, ErrUnavailable) }

func TestGoodToken(t *testing.T) {
	i, s, c := start(t)
	raw := i.Token(i.Claims(audience, c.t))
	got, err := s.Verify(context.Background(), raw)
	want := Token{From: policyfile.Source{Project: "42", Branch: "refs/heads/main", PipelineFile: "shop//.gitlab-ci.yml@refs/heads/main"}, Run: "1001", Commit: "4f2a9c1", ID: "token-1"}
	if err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	if iss, aud, ok := Peek(raw); !ok || iss != i.Web.URL || aud != audience {
		t.Error(iss, aud, ok)
	}
	// Numbers and true/false become text. Some systems send them so.
	claims := i.Claims(audience, c.t)
	claims["project_id"], claims["pipeline_id"], claims["ref_protected"], claims["aud"] = 42, 1001, true, []string{audience}
	if got, err := s.Verify(context.Background(), i.Token(claims)); err != nil || got != want {
		t.Errorf("%+v %v", got, err)
	}
	claims["ref_protected"] = "false"
	if got, err := s.Verify(context.Background(), i.Token(claims)); err != nil || !strings.Contains(got.Problem, "ref_protected") {
		t.Errorf("%+v %v", got, err)
	}
	delete(claims, "ref_protected")
	if got, err := s.Verify(context.Background(), i.Token(claims)); err != nil || got.Problem == "" {
		t.Errorf("%+v %v", got, err)
	}
}

// AT-024, the part that the token itself shows.
func TestWrongTokens(t *testing.T) {
	i, s, c := start(t)
	with := func(name string, v any) string {
		m := i.Claims(audience, c.t)
		if m[name] = v; v == nil {
			delete(m, name)
		}
		return i.Token(m)
	}
	good, k := i.Token(i.Claims(audience, c.t)), i.Key()
	payload, _ := json.Marshal(i.Claims(audience, c.t))
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	parts := strings.Split(good, ".")
	b64 := base64.RawURLEncoding.EncodeToString
	unix := func(d time.Duration) int64 { return c.t.Add(d).Unix() }
	for name, raw := range map[string]string{
		"empty":                     "",
		"no token":                  "a.b.c",
		"too long":                  with("more", strings.Repeat("A", maxToken)),
		"not signed":                b64([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".",
		"no signature":              parts[0] + "." + parts[1] + ".",
		"changed content":           parts[0] + "." + b64([]byte(strings.Replace(string(payload), `"42"`, `"43"`, 1))) + "." + parts[2],
		"key of somebody else":      citokentest.Sign(jose.RS256, other, k.KeyID, payload),
		"unknown key":               citokentest.Sign(jose.RS256, other, "other", payload),
		"key without a name":        citokentest.Sign(jose.RS256, other, "", payload),
		"another algorithm":         citokentest.Sign(jose.RS512, k.Key, k.KeyID, payload),
		"another kind of key":       citokentest.Sign(jose.ES256, ec, k.KeyID, payload),
		"public key as a password":  citokentest.Sign(jose.HS256, i.Keys(), k.KeyID, payload),
		"another issuer":            with("iss", "https://other.example"),
		"no issuer":                 with("iss", nil),
		"another audience":          with("aud", "https://ucg.example/client-b"),
		"no audience":               with("aud", nil),
		"also for somebody else":    with("aud", []string{audience, "https://other.example"}),
		"expired":                   with("exp", unix(-time.Second)),
		"no end":                    with("exp", nil),
		"not yet valid":             with("nbf", unix(time.Hour)),
		"made in the future":        with("iat", unix(10*time.Minute)),
		"no time":                   with("iat", nil),
		"valid for days":            with("exp", unix(48*time.Hour)),
		"no project":                with("project_id", nil),
		"no branch":                 with("ref_path", nil),
		"no pipeline file":          with("config", nil),
		"empty pipeline file":       with("config", ""),
		"no run":                    with("pipeline_id", nil),
		"no commit":                 with("sha", nil),
		"project is a list":         with("project_id", []string{"42"}),
		"project is an object":      with("project_id", map[string]string{"a": "42"}),
		"run with strange letters":  with("pipeline_id", "1001\n"),
		"commit with strange signs": with("sha", "4f2a 9c1"),
		"branch with colours":       with("ref_path", "main\x1b[31m"),
		"project with a new line":   with("project_id", "42\n"),
		"file with a turned text":   with("config", "a\u202eb"),
		"long branch":               with("ref_path", strings.Repeat("a", 5000)),
		"a claim twice":             citokentest.Sign(jose.RS256, k.Key, k.KeyID, []byte(strings.Replace(string(payload), "{", `{"project_id":"43",`, 1))),
		"a claim twice in capitals": citokentest.Sign(jose.RS256, k.Key, k.KeyID, []byte(strings.Replace(string(payload), "{", `{"ISS":"x",`, 1))),
		"issuer only in capitals":   citokentest.Sign(jose.RS256, k.Key, k.KeyID, []byte(strings.Replace(string(payload), `"iss"`, `"ISS"`, 1))),
		"end only in capitals":      citokentest.Sign(jose.RS256, k.Key, k.KeyID, []byte(strings.Replace(string(payload), `"exp"`, `"EXP"`, 1))),
	} {
		// The clock stands still: a token must not be refused only because it ended.
		if s, err = New(settings(i), c.now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Verify(context.Background(), good); err != nil {
			t.Fatal("the good token:", err)
		}
		got, err := s.Verify(context.Background(), raw)
		if !isRefused(err) || got != (Token{}) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if err != nil && raw != "" && strings.Contains(err.Error(), raw) {
			t.Error("the token is in the error:", name)
		}
	}
}

func TestExpiredLater(t *testing.T) {
	i, s, c := start(t)
	raw := i.Token(i.Claims(audience, c.t))
	if _, err := s.Verify(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(5*time.Minute + time.Second)
	if _, err := s.Verify(context.Background(), raw); !isRefused(err) || !strings.Contains(err.Error(), "expired") {
		t.Error(err)
	}
}

// New keys are found, old ones end, and nobody can make UCG ask all the time.
func TestKeys(t *testing.T) {
	i, s, c := start(t)
	verify := func() error {
		_, err := s.Verify(context.Background(), i.Token(i.Claims(audience, c.t)))
		return err
	}
	for range 5 {
		if err := verify(); err != nil {
			t.Fatal(err)
		}
	}
	if i.Reads() != 1 {
		t.Error("the keys were read", i.Reads(), "times")
	}
	old := i.Token(i.Claims(audience, c.t))
	i.Rotate()
	if err := verify(); !isRefused(err) || i.Reads() != 1 {
		t.Error("asked again at once:", err, i.Reads())
	}
	c.t = c.t.Add(refetch)
	if err := verify(); err != nil || i.Reads() != 2 {
		t.Error("the new key was not found:", err, i.Reads())
	}
	if _, err := s.Verify(context.Background(), old); !isRefused(err) {
		t.Error("the old key still works:", err)
	}
	c.t = c.t.Add(keep)
	if err := verify(); err != nil || i.Reads() != 3 {
		t.Error("old keys were not read again:", err, i.Reads())
	}
	c.t = c.t.Add(-2 * keep) // the clock went back
	if err := verify(); err != nil || i.Reads() != 4 {
		t.Error("after the clock went back:", err, i.Reads())
	}
}

// Without the keys nothing is decided, and that is not called a wrong token.
func TestNoKeys(t *testing.T) {
	reply := func(discovery, keys string) func(*citokentest.Issuer) {
		return func(i *citokentest.Issuer) {
			i.Break(func(w http.ResponseWriter, r *http.Request) bool {
				text := discovery
				if r.URL.Path == "/keys" {
					text = keys
				}
				_, _ = w.Write([]byte(strings.NewReplacer("HERE", i.Web.URL, "\"keys\":KEYS", strings.Trim(string(i.Keys()), "{}"), "KEYS", string(i.Keys())).Replace(text)))
				return true
			})
		}
	}
	const good = `{"issuer":"HERE","jwks_uri":"HERE/keys"}`
	for name, spoil := range map[string]func(*citokentest.Issuer){
		"down": func(i *citokentest.Issuer) {
			i.Break(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true })
		},
		"sends us away": func(i *citokentest.Issuer) {
			i.Break(func(w http.ResponseWriter, r *http.Request) bool {
				http.Redirect(w, r, "https://other.example", 302)
				return true
			})
		},
		"other issuer":     reply(`{"issuer":"https://other.example","jwks_uri":"HERE/keys"}`, "KEYS"),
		"a name twice":     reply(`{"issuer":"https://other.example","issuer":"HERE","jwks_uri":"HERE/keys"}`, "KEYS"),
		"a key twice":      reply(good, `{"keys":[],"keys":KEYS}`),
		"keys over http":   reply(`{"issuer":"HERE","jwks_uri":"http://127.0.0.1/keys"}`, ""),
		"no keys address":  reply(`{"issuer":"HERE"}`, ""),
		"no JSON":          reply(`<html>`, ""),
		"keys are no JSON": reply(good, `<html>`),
		"no keys":          reply(good, `{"keys":[]}`),
		"only a password":  reply(good, `{"keys":[{"kty":"oct","kid":"key-1","k":"AAAA"}]}`),
	} {
		i, s, c := start(t)
		spoil(i)
		raw := i.Token(i.Claims(audience, c.t))
		if _, err := s.Verify(context.Background(), raw); !errors.Is(err, ErrUnavailable) || name == "keys over http" && !strings.Contains(err.Error(), "https address") {
			t.Error(name, err)
		}
		i.Break(nil)
		if _, err := s.Verify(context.Background(), raw); !errors.Is(err, ErrUnavailable) {
			t.Error(name, "asked again at once:", err)
		}
		c.t = c.t.Add(refetch)
		if _, err := s.Verify(context.Background(), raw); err != nil {
			t.Error(name, "did not recover:", err)
		}
	}
}

// Keys that were read long ago are not used when the issuer is away.
func TestOldKeysEnd(t *testing.T) {
	i, s, c := start(t)
	if _, err := s.Verify(context.Background(), i.Token(i.Claims(audience, c.t))); err != nil {
		t.Fatal(err)
	}
	i.Break(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true })
	c.t = c.t.Add(keep)
	if _, err := s.Verify(context.Background(), i.Token(i.Claims(audience, c.t))); !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
}

func TestKeysThatAreNotForSigning(t *testing.T) {
	i, s, c := start(t)
	k := i.Key()
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip("this Go makes no short keys:", err)
	}
	for name, bad := range map[string]jose.JSONWebKey{"for encryption": {Key: citokentest.Public(k.Key), KeyID: k.KeyID, Use: "enc"}, "too short": {Key: &short.PublicKey, KeyID: k.KeyID, Use: "sig"}, "other algorithm": {Key: citokentest.Public(k.Key), KeyID: k.KeyID, Algorithm: "PS256"}} {
		set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{bad}})
		i.Break(func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/keys" {
				return false
			}
			_, _ = w.Write(set)
			return true
		})
		c.t = c.t.Add(keep)
		signer := k.Key
		if name == "too short" {
			signer = short
		}
		payload, _ := json.Marshal(i.Claims(audience, c.t))
		if _, err := s.Verify(context.Background(), citokentest.Sign(jose.RS256, signer, k.KeyID, payload)); err == nil {
			t.Error("accepted a key:", name)
		}
	}
}

// With keys in the policy, UCG never connects to the CI system.
func TestKeysInThePolicy(t *testing.T) {
	i, _, c := start(t)
	set := settings(i)
	set.Keys, set.CA = i.Keys(), ""
	s, err := New(set, c.now)
	if err != nil {
		t.Fatal(err)
	}
	raw := i.Token(i.Claims(audience, c.t))
	i.Rotate()
	next := i.Token(i.Claims(audience, c.t))
	if _, err := s.Verify(context.Background(), raw); err != nil {
		t.Error(err)
	}
	c.t = c.t.Add(2 * time.Minute)
	if _, err := s.Verify(context.Background(), next); !isRefused(err) {
		t.Error("another key:", err)
	}
	if i.Reads() != 0 {
		t.Error("UCG connected to the CI system")
	}
}

func TestNewRefusesBadSettings(t *testing.T) {
	i, _, c := start(t)
	private, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{i.Key()}})
	for name, change := range map[string]func(*policyfile.CISystem){
		"CA is no certificate": func(s *policyfile.CISystem) { s.CA = "x" },
		"no keys":              func(s *policyfile.CISystem) { s.Keys = []byte(`{"keys":[]}`) },
		"a private key":        func(s *policyfile.CISystem) { s.Keys = private },
		"also a private key": func(s *policyfile.CISystem) {
			s.Keys = []byte(strings.TrimSuffix(string(i.Keys()), "]}") + "," + strings.TrimPrefix(string(private), `{"keys":[`))
		},
		"keys twice": func(s *policyfile.CISystem) {
			s.Keys = []byte(`{"keys":[],` + strings.TrimPrefix(string(i.Keys()), "{"))
		},
		"a password":       func(s *policyfile.CISystem) { s.Keys = []byte(`{"keys":[{"kty":"oct","kid":"a","k":"AAAA"}]}`) },
		"keys are no keys": func(s *policyfile.CISystem) { s.Keys = []byte(`{"keys":[{"kty":"RSA"}]}`) },
	} {
		set := settings(i)
		change(&set)
		if _, err := New(set, c.now); err == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestPeek(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	for _, raw := range []string{"", "a", "a.b", "a.b.c", "a." + b64([]byte("[]")) + ".c", "a." + b64([]byte(`{"iss":1,"aud":"x"}`)) + ".c", "a." + b64([]byte(`{"iss":"x","aud":["a","b"]}`)) + ".c", "a." + b64([]byte(`{"iss":"x"}`)) + ".c", "a." + b64([]byte(`{"iss":"x","aud":"y"}`)) + ".c.d", "a." + b64([]byte(`{"iss":"x","aud":"y","z":"`+strings.Repeat("z", maxToken)+`"}`)) + ".c"} {
		if _, _, ok := Peek(raw); ok {
			t.Errorf("%.40s", raw)
		}
	}
}

// Jenkins gives a new key the same name. Tokens with a wrong signature make UCG
// ask again too, but not more often than others.
func TestNewKeyWithTheSameName(t *testing.T) {
	i, s, c := start(t)
	old := i.Token(i.Claims(audience, c.t))
	if _, err := s.Verify(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	i.Replace()
	for range 3 {
		if _, err := s.Verify(context.Background(), i.Token(i.Claims(audience, c.t))); !isRefused(err) || i.Reads() != 1 {
			t.Error(err, i.Reads())
		}
	}
	c.t = c.t.Add(refetch)
	for range 3 {
		if _, err := s.Verify(context.Background(), i.Token(i.Claims(audience, c.t))); err != nil || i.Reads() != 2 {
			t.Error(err, i.Reads())
		}
		if _, err := s.Verify(context.Background(), old); !isRefused(err) {
			t.Error("the old key still works:", err)
		}
	}
	// A wrong signature while the issuer is away does not stop good tokens.
	i.Break(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true })
	c.t = c.t.Add(refetch)
	if _, err := s.Verify(context.Background(), old); err == nil {
		t.Error("accepted")
	}
	if _, err := s.Verify(context.Background(), i.Token(i.Claims(audience, c.t))); err != nil {
		t.Error("a good token was refused:", err)
	}
}

// Some CI systems sign with other kinds of keys.
func TestOtherKindOfKey(t *testing.T) {
	i, _, c := start(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := settings(i)
	set.Keys, _ = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "ec"}}})
	s, err := New(set, c.now)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(i.Claims(audience, c.t))
	if _, err := s.Verify(context.Background(), citokentest.Sign(jose.ES256, k, "ec", payload)); err != nil {
		t.Error(err)
	}
}

// Many pipelines at once make one question. While it waits for its answer, tokens
// with a known key are still checked.
func TestManyAtOnce(t *testing.T) {
	i, s, c := start(t)
	good := i.Token(i.Claims(audience, c.t))
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := s.Verify(context.Background(), good); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if i.Reads() != 1 {
		t.Error("the keys were read", i.Reads(), "times")
	}
	hold, asked := make(chan struct{}), make(chan struct{}, 9)
	i.Break(func(http.ResponseWriter, *http.Request) bool { asked <- struct{}{}; <-hold; return false })
	payload, _ := json.Marshal(i.Claims(audience, c.t))
	k := i.Key()
	unknown := citokentest.Sign(jose.RS256, k.Key, "unknown", payload)
	c.t = c.t.Add(refetch)
	wg.Go(func() { _, _ = s.Verify(context.Background(), unknown) })
	<-asked
	done := make(chan error, 1)
	go func() { _, err := s.Verify(context.Background(), good); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("a good token waits for the question of a wrong one")
	}
	close(hold)
	wg.Wait()
}

// When the policy names the claim that says who started the run, a token must have it.
// Otherwise a release of an unknown person would look like one of somebody else.
func TestStarter(t *testing.T) {
	i, _, c := start(t)
	set := settings(i)
	set.Claims.Starter = "user_id"
	s, err := New(set, c.now)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{"7": "7", "a number": 7, "missing": nil, "empty": "", "a list": []string{"7"}, "a new line": "7\n", "turned text": "7\u202e", "long": strings.Repeat("7", 201)} {
		m := i.Claims(audience, c.t)
		if m["user_id"] = v; v == nil {
			delete(m, "user_id")
		}
		got, err := s.Verify(context.Background(), i.Token(m))
		if good := name == "7" || name == "a number"; good && (err != nil || got.Starter != "7") || !good && (!isRefused(err) || got != (Token{})) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}
