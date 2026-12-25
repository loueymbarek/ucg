//go:build unix

package lab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"guardian/internal/signin/signintest"
	"guardian/internal/store/storetest"
)

// attempt signs in with a new browser and reports whether it got a session.
func attempt(t *testing.T, l *Lab, org string) (int, bool) {
	t.Helper()
	b := newBrowser(t, l)
	code, _ := b.get("/auth/login/" + org)
	me, _ := b.me()
	return code, me == 200 || b.cookie(sessionCookie) != ""
}

// status sends one request with these headers, without a cookie jar.
func status(t *testing.T, b *browser, method, address string, head ...string) (int, string, *http.Response) {
	t.Helper()
	r, err := http.NewRequest(method, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(head); i += 2 {
		r.Header.Add(head[i], head[i+1])
	}
	plain := *b.Client
	plain.Jar, plain.CheckRedirect = nil, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return (&browser{Client: &plain, t: t, l: b.l}).do(r, nil)
}

func works(t *testing.T, l *Lab) {
	t.Helper()
	art, err := l.Build("after the attacks")
	if err != nil {
		t.Fatal(err)
	}
	release(t, l, "production", art, "succeeded")
}

func TestAttackSignInTokens(t *testing.T) {
	l, p, _, _ := people(t)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// with signs with the right key and extra protected headers.
	with := func(o *jose.SignerOptions, key any, payload []byte) string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, o)
		if err != nil {
			t.Fatal(err)
		}
		v, err := s.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		c, err := v.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	good := func(b []byte) string { return signintest.Signed(b, jose.ES256, p.Key) }
	wrong := map[string]func([]byte) string{
		"jwk header": func(b []byte) string { return with(&jose.SignerOptions{EmbedJWK: true}, stranger, b) },
		"jku header": func(b []byte) string {
			return with((&jose.SignerOptions{}).WithHeader("jku", "https://127.0.0.1:1/keys").WithHeader("kid", "k9"), stranger, b)
		},
		"unknown critical header": func(b []byte) string {
			return with((&jose.SignerOptions{}).WithHeader("crit", []string{"x"}).WithHeader("x", 1), p.Key, b)
		},
		"kid path": func(b []byte) string {
			return with((&jose.SignerOptions{}).WithHeader("kid", "../../dev/null"), stranger, b)
		},
		"JWE": func([]byte) string { return "a.b.c.d.e" },
		"two signatures, JSON form": func(b []byte) string {
			c := strings.Split(good(b), ".")
			s := map[string]string{"protected": c[0], "signature": c[2]}
			j, _ := json.Marshal(map[string]any{"payload": c[1], "signatures": []any{s, s}})
			return string(j)
		},
		"JSON form": func(b []byte) string {
			c := strings.Split(good(b), ".")
			j, _ := json.Marshal(map[string]string{"payload": c[1], "protected": c[0], "signature": c[2]})
			return string(j)
		},
		"fourth part":   func(b []byte) string { return good(b) + ".x" },
		"payload after": func(b []byte) string { return good(append(b, []byte(`{"sub":"x"}`)...)) },
		"list":          func(b []byte) string { return good([]byte("[" + string(b) + "]")) },
		"null":          func([]byte) string { return good([]byte("null")) },
		"deep": func(b []byte) string {
			return good([]byte(`{"x":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "," + string(b[1:])))
		},
	}
	// The same claim twice, or with other letters.
	for _, name := range []string{"sub", "SUB", "Nonce", "iss", "Iss", "aud", "AUD", "azp", "exp", "EXP", "iat", "acr", "Acr", "amr", "ſub"} {
		wrong["twice "+name] = func(b []byte) string {
			return good([]byte(`{"` + name + `":"ucg","` + name + `x":0,"` + map[bool]string{true: name, false: strings.ToUpper(name)}[name != strings.ToUpper(name)] + `":"ucg",` + string(b[1:])))
		}
	}
	for _, name := range []string{"sub", "nonce", "iss"} {
		wrong["only upper "+name] = func(b []byte) string {
			return good(bytes.Replace(b, []byte(`"`+name+`":`), []byte(`"`+strings.ToUpper(name)+`":`), 1))
		}
	}
	for name, sign := range wrong {
		p.Claims, p.Sign = nil, sign
		if code, in := attempt(t, l, "lab-org"); in || code != 403 {
			t.Error(name, code, in)
		}
	}
	p.Sign = nil
	for name, claim := range map[string][2]any{
		"aud empty": {"aud", []string{}}, "aud twice": {"aud", []string{"ucg", "ucg"}}, "aud number": {"aud", 1}, "aud upper": {"aud", "UCG"},
		"azp null": {"azp", nil}, "azp empty": {"azp", ""}, "azp list": {"azp", []string{"ucg"}},
		"iat none": {"iat", nil}, "iat zero": {"iat", 0}, "iat negative": {"iat", -1}, "iat huge": {"iat", 1e300}, "iat word": {"iat", "now"},
		"iat future": {"iat", time.Now().Add(6 * time.Minute).Unix()}, "exp word": {"exp", "never"}, "exp negative": {"exp", -1},
		"sub number": {"sub", 1}, "sub list": {"sub", []string{"a"}}, "sub not ASCII": {"sub", "péter"}, "sub surrogate": {"sub", json.RawMessage(`"\ud800"`)},
		"nonce list": {"nonce", []string{"x"}}, "iss slash": {"iss", p.URL + "/"},
	} {
		p.Claims = func(c map[string]any) { c[claim[0].(string)] = claim[1] }
		if code, in := attempt(t, l, "lab-org"); in || code != 403 {
			t.Error(name, code, in)
		}
	}
	p.Claims = func(c map[string]any) { c["aud"], c["azp"] = []string{"ucg"}, "ucg" }
	if code, in := attempt(t, l, "lab-org"); !in {
		t.Error("control:", code)
	}
	works(t, l)
}

func TestAttackSignInOrganisations(t *testing.T) {
	l, a, pb, _ := people(t)
	one, two := newBrowser(t, l), newBrowser(t, l)
	one.get("/auth/login/lab-org")
	two.get("/auth/login/client-b")
	va, vb := one.cookie(sessionCookie), two.cookie(sessionCookie)
	_, ra, _ := strings.Cut(va, ".")
	_, rb, _ := strings.Cut(vb, ".")
	pair := func(v string) string { return sessionCookie + "=" + v }
	for name, cookie := range map[string]string{
		"a's secret for b": pair("client-b." + ra), "b's secret for a": pair("lab-org." + rb), "upper": pair("LAB-ORG." + ra),
		"both": pair(va) + "; " + pair(vb), "twice": pair(va) + "; " + pair(va), "joined": pair(va + "." + vb), "encoded": pair(strings.Replace(va, ".", "%2E", 1)),
	} {
		for _, path := range []string{"/api/v1/me", "/"} {
			if code, body, _ := status(t, one, "GET", l.Web.URL+path, "Cookie", cookie); code != 401 {
				t.Error(name, code, body)
			}
		}
	}
	// A provider of client-b that sends people to the provider of lab-org, where
	// somebody registered both addresses by mistake.
	a.Path = ""
	pb.Answer["/.well-known/openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
		d := pb.Discovery()
		d["authorization_endpoint"], d["authorization_response_iss_parameter_supported"] = a.URL+"/authorize", false
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d)
	}
	restartServer(t, l)
	for _, strip := range []bool{false, true} {
		v := newBrowser(t, l)
		back, err := url.Parse(v.callback("client-b"))
		if err != nil {
			t.Fatal(err)
		}
		q := back.Query()
		if strip {
			q.Del("iss")
		}
		back.RawQuery = q.Encode()
		before := pb.Calls("/token")
		if code, _ := v.get(back.String()); code != 403 {
			t.Error("mix-up, iss removed", strip, code)
		}
		// The provider of lab-org named itself, so its code goes nowhere else.
		if !strip && pb.Calls("/token") != before {
			t.Error("the code of one provider was sent to the other")
		}
		if code, _ := v.me(); code != 401 {
			t.Error("mix-up signed somebody in")
		}
	}
	delete(pb.Answer, "/.well-known/openid-configuration")
	restartServer(t, l)
	// Many people of both at once.
	var wait sync.WaitGroup
	for i := range 20 {
		org, subject := "lab-org", "person-1"
		if i%2 == 1 {
			org, subject = "client-b", "person-b"
		}
		v := newBrowser(t, l)
		wait.Go(func() {
			v.get("/auth/login/" + org)
			if code, m := v.me(); code != 200 || m.Organisation != org || m.Subject != subject {
				t.Error(org, code, m)
			}
		})
	}
	wait.Wait()
}

// One answer works once, and one sign-out ends a session, also at the same time.
func TestAttackSignInAtOnce(t *testing.T) {
	l, p, _, _ := people(t)
	b := newBrowser(t, l)
	back, before := b.callback("lab-org"), p.Calls("/token")
	flow := flowCookie + "=" + b.cookie(flowCookie)
	var mu sync.Mutex
	var sessions []string
	var wait sync.WaitGroup
	for i := range 30 {
		method := "GET"
		if i%3 == 0 {
			method = "HEAD"
		}
		wait.Go(func() {
			_, _, res := status(t, b, method, back, "Cookie", flow)
			for _, c := range res.Cookies() {
				if c.Name == sessionCookie && c.Value != "" {
					mu.Lock()
					sessions = append(sessions, c.Value)
					mu.Unlock()
				}
			}
		})
	}
	wait.Wait()
	if n := p.Calls("/token") - before; len(sessions) != 1 || n != 1 {
		t.Fatal(len(sessions), "sessions,", n, "token calls")
	}
	cookie := sessionCookie + "=" + sessions[0]
	signedOut := 0
	for i := range 30 {
		wait.Go(func() {
			if i%2 == 0 {
				status(t, b, "GET", l.Web.URL+"/api/v1/me", "Cookie", cookie)
				return
			}
			code, _, _ := status(t, b, "POST", l.Web.URL+"/auth/logout", "Cookie", cookie)
			if code != 200 {
				mu.Lock()
				signedOut++
				mu.Unlock()
			}
		})
	}
	wait.Wait()
	if code, _, _ := status(t, b, "GET", l.Web.URL+"/api/v1/me", "Cookie", cookie); code != 401 || signedOut != 0 {
		t.Error(code, signedOut)
	}
	restartServer(t, l)
	list := audit(t, l, "lab-org", "")
	if in, out := len(find(list, "signed in")), len(find(list, "signed out")); in != 1 || out != 1 {
		t.Error(in, "sign-ins", out, "sign-outs")
	}
}

func TestAttackSignInOtherWebsites(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	cookie := sessionCookie + "=" + b.cookie(sessionCookie)
	host := strings.TrimPrefix(l.Web.URL, "https://")
	for _, method := range []string{"GET", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE", "TRACE", "post"} {
		if code, _, _ := status(t, b, method, l.Web.URL+"/auth/logout?_method=POST", "Cookie", cookie, "X-HTTP-Method-Override", "POST"); code != 405 && code != 404 {
			t.Error(method, code)
		}
	}
	for _, h := range [][]string{
		{"Origin", "https://" + host + ".evil.example"}, {"Origin", "https://evil.example@" + host + ".x"}, {"Origin", "https://evil.example"},
		{"Sec-Fetch-Site", "cross-site", "Origin", l.Web.URL}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "null"},
	} {
		code, _, res := status(t, b, "POST", l.Web.URL+"/auth/logout", append(h, "Cookie", cookie)...)
		if code != 403 || len(res.Cookies()) != 0 {
			t.Error(h, code, res.Cookies())
		}
	}
	if code, _ := b.me(); code != 200 {
		t.Error("signed out", code)
	}
	// The session cookie is no right of a pipeline or a gateway.
	for _, path := range []string{"POST " + api, "GET " + api + "/rel_x", "GET /api/v1/gateways/gw-a/ledger", "GET /api/v1/gateways/gw-a/grants", "POST /api/v1/gateways/gw-a/results"} {
		method, p, _ := strings.Cut(path, " ")
		_, token, _ := strings.Cut(cookie, "=")
		if code, _, _ := status(t, b, method, l.Web.URL+p, "Cookie", cookie, "Authorization", "Bearer "+token); code != 401 && code != 403 {
			t.Error(path, code)
		}
	}
	works(t, l)
}

func TestAttackSignInHostileText(t *testing.T) {
	l, p, _, log := people(t)
	const evil = "<script>alert(1)</script>\r\nSet-Cookie: x=1\nlevel=ERROR forged\x00\u202e"
	p.Claims = func(c map[string]any) { c["name"] = evil }
	b := newBrowser(t, l)
	_, page := b.get("/auth/login/lab-org")
	if _, m := b.me(); strings.Contains(page, "<script") || strings.ContainsAny(m.Name, "\r\n\x00\u202e") || m.Name == "" {
		t.Error(page, m.Name)
	}
	p.Claims = func(c map[string]any) { delete(c, "name"); c["sub"] = `"><script>x</script> reason=forged` }
	b = newBrowser(t, l)
	if _, page := b.get("/auth/login/lab-org"); strings.Contains(page, "<script") {
		t.Error("subject on the page:", page)
	}
	p.Claims = nil
	for _, path := range []string{"/auth/login/%3Cscript%3E", "/auth/login/lab-org%0d%0aSet-Cookie:x", "/auth/login/..%2f..%2fx"} {
		code, page, res := status(t, b, "GET", l.Web.URL+path)
		if code != 404 || strings.Contains(page, "<script") || len(res.Cookies()) != 0 {
			t.Error(path, code, page)
		}
	}
	for _, e := range []string{"<script>", "a\r\nb", "access_denied"} {
		v := newBrowser(t, l)
		back, _ := url.Parse(v.callback("lab-org"))
		q := back.Query()
		q.Del("code")
		q.Set("error", e)
		q.Set("error_description", evil)
		back.RawQuery = q.Encode()
		if code, page := v.get(back.String()); code != 403 || strings.Contains(page, "<script") || strings.Contains(page, "forged") {
			t.Error(e, code, page)
		}
	}
	if s := log.String(); strings.Contains(s, "\nlevel=ERROR forged") || strings.Contains(s, "eyJ") || strings.Contains(s, signintest.Secret) {
		t.Error(s)
	}
	for _, event := range audit(t, l, "lab-org", "") {
		if s := event.Actor + event.Target + event.Detail; strings.ContainsAny(s, "\r\n\x00") || strings.Contains(s, "alert") {
			t.Error(event)
		}
	}
	restartServer(t, l)
	works(t, l)
}

func TestAttackSignInHostileProvider(t *testing.T) {
	l, p, _, log := people(t)
	text := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
	}
	paths := map[string][]string{
		"/.well-known/openid-configuration": {"null", "[]", `"x"`, "{}", `{"issuer":1}`, strings.Repeat("[", 500000)},
		"/keys": {"null", `{"keys":null}`, `{"keys":[null]}`, `{"keys":[1]}`, `{"keys":[{}]}`, `{"keys":[{"kty":"EC","crv":"P-256"}]}`,
			`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA","kid":"k1"}]}`, `{"keys":[{"kty":"RSA","n":"","e":"","kid":"k1"}]}`,
			`{"keys":[{"kty":"RSA","n":"AA","e":"AA","kid":"k1"}]}`, `{"keys":[{"kty":"oct","k":"","kid":"k1"}]}`,
			`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA","kid":"k1"}]}`, `{"keys":[{"kty":"EC","x5c":["AA"],"kid":"k1"}]}`, strings.Repeat(" ", 2<<20)},
		"/token": {"null", "[]", "{}", `{"id_token":1,"access_token":"a"}`, `{"access_token":"a","id_token":{}}`, `{"error":"secret text"}`, `{"access_token":"a","expires_in":"x"}`},
	}
	for path, bodies := range paths {
		for _, body := range bodies {
			p.Answer[path] = text(body)
			restartServer(t, l)
			code, in := attempt(t, l, "lab-org")
			if in || code != 403 && code != 503 {
				t.Error(path, body[:min(len(body), 80)], code, in)
			}
			delete(p.Answer, path)
		}
	}
	if strings.Contains(log.String(), "secret text") {
		t.Error("provider text in the log")
	}
	// A new signing key is found without a restart.
	restartServer(t, l)
	if _, in := attempt(t, l, "lab-org"); !in {
		t.Fatal("control")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: key.Public(), KeyID: "k2", Algorithm: "ES256", Use: "sig"}
	keys, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	p.Answer["/keys"] = text(string(keys))
	p.Sign = func(b []byte) string {
		s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k2"}}, nil)
		o, _ := s.Sign(b)
		c, _ := o.CompactSerialize()
		return c
	}
	if code, in := attempt(t, l, "lab-org"); !in {
		t.Error("after key rotation:", code)
	}
	p.Sign = nil
	delete(p.Answer, "/keys")
	// A provider that does not answer holds up nothing else.
	release := make(chan struct{})
	p.Answer["/token"] = func(http.ResponseWriter, *http.Request) { <-release }
	slow := newBrowser(t, l)
	done := make(chan int)
	go func() { code, _ := slow.get("/auth/login/lab-org"); done <- code }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	works(t, l)
	if _, in := attempt(t, l, "client-b"); !in || time.Since(start) > 8*time.Second {
		t.Error("held up:", time.Since(start))
	}
	if code := <-done; code != 503 {
		t.Error("slow provider:", code)
	}
	close(release)
}

// A key that the provider of one organisation publishes must not cost much.
func TestAttackSignInHugeKey(t *testing.T) {
	l, p, _, _ := people(t)
	n := make([]byte, 600<<10) // fits in the 1 MiB that UCG reads
	_, _ = rand.Read(n)
	n[0] |= 0x80
	n[len(n)-1] |= 1
	k := jose.JSONWebKey{Key: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}, KeyID: "k1", Use: "sig"}
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k}})
	if err != nil {
		t.Fatal(err)
	}
	p.Answer["/keys"] = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	}
	small := make([]byte, len(n))
	copy(small[1:], n[1:])
	p.Sign = func(b []byte) string {
		return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`)) + "." + base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(small)
	}
	b := newBrowser(t, l)
	b.Timeout = 25 * time.Second
	start := time.Now()
	res, err := b.Get(l.Web.URL + "/auth/login/lab-org")
	if err == nil {
		res.Body.Close()
	}
	d := time.Since(start)
	t.Log("huge key:", d, "keys read:", p.Calls("/keys"))
	if d > 3*time.Second {
		t.Error("one sign-in with a huge key took the server", d.Round(time.Second), err)
	}
}

// Who may sign in comes from the audit record, also when rows come back.
func TestAttackSignInRows(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	cookie := sessionCookie + "=" + b.cookie(sessionCookie)
	sql := func(address, q string) {
		t.Helper()
		if err := storetest.Exec(address, q); err != nil {
			t.Fatal(err)
		}
	}
	sql(l.Database.Admin, "create table public.kept as select * from ucg.sessions; grant select on public.kept to "+storetest.ServerUser)
	if code, _, _ := status(t, b, "POST", l.Web.URL+"/auth/logout", "Cookie", cookie); code != 200 {
		t.Fatal(code)
	}
	// The restricted user of the server can only insert and delete whole rows.
	for _, q := range []string{"update ucg.sessions set name = 'x'", "update ucg.sessions set created = now()", "truncate ucg.sessions"} {
		if storetest.Exec(l.Database.Server, "select set_config('ucg.tenant', 'lab-org', false); "+q) == nil {
			t.Error("allowed:", q)
		}
	}
	sql(l.Database.Server, "select set_config('ucg.tenant', 'lab-org', false); insert into ucg.sessions select * from public.kept")
	restartServer(t, l)
	if code, _, _ := status(t, b, "GET", l.Web.URL+"/api/v1/me", "Cookie", cookie); code != 401 {
		t.Error("a row that was put back after sign-out signs in again:", code)
	}
	// An edited time does not make a session longer than 8 hours.
	var ahead time.Duration
	l.Now = func() time.Time { return time.Now().Add(ahead) }
	restartServer(t, l)
	b = newBrowser(t, l)
	b.get("/auth/login/lab-org")
	sql(l.Database.Admin, "update ucg.sessions set created = created + interval '100 hours', used = used + interval '100 hours'")
	ahead = 50 * time.Hour
	if code, m := b.me(); code != 401 {
		t.Error("an edited row signs in 50 hours later:", code, m.SignedIn)
	}
}

// The clock of the server can be set back.
func TestAttackSignInClockBack(t *testing.T) {
	l, _, _, _ := people(t)
	var ahead time.Duration
	var mu sync.Mutex
	set := func(d time.Duration) { mu.Lock(); ahead = d; mu.Unlock() }
	l.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(ahead) }
	restartServer(t, l)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	set(31 * time.Minute)
	if code, _ := b.me(); code != 401 {
		t.Fatal("not ended", code)
	}
	set(0)
	if code, _ := b.me(); code != 401 {
		t.Error("an ended session works again after the clock went back:", code)
	}
	set(-24 * time.Hour)
	if code, m := b.me(); code != 401 {
		t.Error("a session that begins in the future works:", code, fmt.Sprint(m.SignedIn))
	}
}

// "You are signed out" must mean that the cookie never works again.
func TestAttackSignInOutWhileBroken(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	cookie := sessionCookie + "=" + b.cookie(sessionCookie)
	settings := l.SignIn
	l.SignIn = nil // for example a sign-in.secret that others can read
	restartServer(t, l)
	code, page, _ := status(t, b, "POST", l.Web.URL+"/auth/logout", "Cookie", cookie)
	l.SignIn = settings
	restartServer(t, l)
	if me, _, _ := status(t, b, "GET", l.Web.URL+"/api/v1/me", "Cookie", cookie); me == 200 && strings.Contains(page, "signed out") {
		t.Error("the page said signed out, and the cookie still works:", code, me)
	}
}

// The provider of client-b is hostile, and the one of lab-org does not name itself
// in its answers. A person of lab-org is lured to the sign-in of client-b, and the
// attacker uses the code of that person in a sign-in of their own.
func TestAttackSignInMixUp(t *testing.T) {
	l, a, pb, _ := people(t)
	describe := func(p *signintest.Provider, login string) {
		p.Answer["/.well-known/openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
			d := p.Discovery()
			d["authorization_endpoint"], d["authorization_response_iss_parameter_supported"] = login, false
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(d)
		}
	}
	describe(a, a.URL+"/authorize")
	describe(pb, a.URL+"/authorize")
	restartServer(t, l)
	begin := func(b *browser, org string) url.Values {
		b.stop = func(*url.URL) bool { return true }
		defer func() { b.stop = nil }()
		_, _, res := b.do(http.NewRequest("GET", l.Web.URL+"/auth/login/"+org, nil))
		u, err := res.Location()
		if err != nil {
			t.Fatal(err)
		}
		return u.Query()
	}
	// What the hostile provider gets is all that the attacker knows.
	var stolen []string
	pb.Answer["/token"] = func(w http.ResponseWriter, r *http.Request) {
		stolen = append(stolen, r.PostFormValue("code"))
		http.Error(w, "", 500)
	}
	for name, change := range map[string]func(string) string{
		"address of client-b": func(s string) string { return s },
		"address of lab-org":  func(s string) string { return strings.Replace(s, "/client-b", "/lab-org", 1) },
	} {
		stolen = nil
		attacker, victim := newBrowser(t, l), newBrowser(t, l)
		mine, lured := begin(attacker, "lab-org"), begin(victim, "client-b")
		// The hostile provider sends the person on with the values of the attacker.
		q := url.Values{}
		for k := range mine {
			q.Set(k, mine.Get(k))
		}
		q.Set("state", lured.Get("state"))
		q.Set("redirect_uri", change(lured.Get("redirect_uri")))
		victim.stop = func(u *url.URL) bool { return strings.HasPrefix(u.Path, "/auth/callback") }
		_, _, res := victim.do(http.NewRequest("GET", a.URL+"/authorize?"+q.Encode(), nil))
		victim.stop = nil
		if back, err := res.Location(); err == nil { // the provider of lab-org refuses an address that it does not know
			v := back.Query()
			v.Del("iss")
			back.RawQuery = v.Encode()
			if code, _ := victim.get(back.String()); code != 403 {
				t.Error(name, code)
			}
		} else if strings.HasPrefix(name, "address of lab-org") {
			t.Error("the test did not reach UCG")
		}
		if len(stolen) != 0 {
			t.Error(name, ": the code of a person of lab-org reached the provider of client-b")
			attacker.get("/auth/callback/lab-org?" + url.Values{"code": {stolen[0]}, "state": {mine.Get("state")}}.Encode())
		}
		if code, m := attacker.me(); code != 401 {
			t.Error(name, ": the attacker is signed in as", m.Subject, "of", m.Organisation)
		}
	}
}
