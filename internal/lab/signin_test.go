//go:build unix

package lab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"guardian/internal/server"
	"guardian/internal/signin"
	"guardian/internal/signin/signintest"
	"guardian/internal/store/storetest"
)

const (
	sessionCookie = "__Host-ucg_session"
	flowCookie    = "__Host-ucg_flow"
)

// people gives both organisations of the lab an identity provider of their own.
func people(t *testing.T) (l *Lab, a, b *signintest.Provider, log *bytes.Buffer) {
	t.Helper()
	l, _ = build(t)
	provider := func() *signintest.Provider {
		cert, key, err := l.CA.Server("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		p := signintest.New(pair)
		t.Cleanup(p.Close)
		return p
	}
	a, b, log = provider(), provider(), &bytes.Buffer{}
	b.Subject = "person-b"
	a.Path, b.Path = "/auth/callback/lab-org", "/auth/callback/client-b"
	l.Log = slog.New(slog.NewTextHandler(&lockedWriter{w: log}, nil))
	l.SignIn = map[string]signin.Config{"lab-org": {Issuer: a.URL, ClientID: signintest.ClientID, Secret: signintest.Secret, Roots: l.Pool}, "client-b": {Issuer: b.URL, ClientID: signintest.ClientID, Secret: signintest.Secret, Roots: l.Pool}}
	restartServer(t, l)
	return l, a, b, log
}

func restartServer(t *testing.T, l *Lab) {
	t.Helper()
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
}

// browser keeps cookies. It stops before a redirect when stop says so.
type browser struct {
	*http.Client
	t    *testing.T
	l    *Lab
	stop func(*url.URL) bool
}

func newBrowser(t *testing.T, l *Lab) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{t: t, l: l}
	b.Client = &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.Pool}}, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if b.stop != nil && b.stop(r.URL) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	t.Cleanup(b.CloseIdleConnections)
	return b
}

func (b *browser) do(r *http.Request, err error) (int, string, *http.Response) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
	res, err := b.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return res.StatusCode, string(body), res
}

func (b *browser) get(path string) (int, string) {
	b.t.Helper()
	if !strings.HasPrefix(path, "https://") {
		path = b.l.Web.URL + path
	}
	code, body, _ := b.do(http.NewRequest("GET", path, nil))
	return code, body
}

// callback signs in, but stops before the address that the provider sends the browser to.
func (b *browser) callback(org string) string {
	b.t.Helper()
	b.stop = func(u *url.URL) bool { return strings.HasPrefix(u.Path, "/auth/callback") }
	defer func() { b.stop = nil }()
	code, body, res := b.do(http.NewRequest("GET", b.l.Web.URL+"/auth/login/"+org, nil))
	if code != 302 {
		b.t.Fatal(code, body)
	}
	return res.Header.Get("Location")
}

func (b *browser) cookie(name string) string {
	u, _ := url.Parse(b.l.Web.URL)
	for _, c := range b.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) set(name, value string) {
	u, _ := url.Parse(b.l.Web.URL)
	b.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
}

func (b *browser) me() (int, server.Me) {
	b.t.Helper()
	code, body := b.get("/api/v1/me")
	var m server.Me
	if code == 200 {
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			b.t.Fatal(err)
		}
	}
	return code, m
}

func TestSignIn(t *testing.T) {
	l, a, pb, log := people(t)
	b := newBrowser(t, l)
	if code, _ := b.me(); code != 401 {
		t.Error("without a session:", code)
	}
	code, page := b.get("/auth/login/lab-org")
	if code != 200 || !strings.Contains(page, `<div id="app">`) || strings.Contains(page, "Amira") {
		t.Fatal(code, page)
	}
	code, m := b.me()
	if code != 200 || m.Organisation != "lab-org" || m.Subject != "person-1" || m.Issuer != a.URL || m.Name != "Amira <b>Test</b>" {
		t.Fatal(code, m)
	}
	other := newBrowser(t, l)
	other.get("/auth/login/client-b")
	if _, m := other.me(); m.Organisation != "client-b" || m.Subject != "person-b" || m.Issuer != pb.URL {
		t.Error(m)
	}
	// A restart ends nobody's session.
	restartServer(t, l)
	if code, m := b.me(); code != 200 || m.Subject != "person-1" {
		t.Error("after a restart:", code, m)
	}
	// Sign out ends it on the server, not only in the browser.
	token := b.cookie(sessionCookie)
	r, err := http.NewRequest("POST", l.Web.URL+"/auth/logout", nil)
	if code, _, _ := b.do(r, err); code != 200 || b.cookie(sessionCookie) != "" {
		t.Error("sign out:", code)
	}
	b.set(sessionCookie, token)
	if code, _ := b.me(); code != 401 {
		t.Error("a session works after sign out:", code)
	}
	if code, _ := other.me(); code != 200 {
		t.Error("the other person was signed out", code)
	}

	list := audit(t, l, "lab-org", "")
	if in, out := find(list, "signed in"), find(list, "signed out"); len(in) != 1 || len(out) != 1 || in[0].Actor != "person person-1" || out[0].Actor != "person person-1" || !strings.Contains(in[0].Detail, a.URL) {
		t.Error(in, out)
	}
	if n := len(find(audit(t, l, "client-b", ""), "signed in")); n != 1 {
		t.Error(n)
	}
	// Only the hash of the token is anywhere, and nothing of the provider.
	everything := log.String() + dump(t, l)
	for _, secret := range append([]string{strings.Split(token, ".")[1], signintest.Secret, "access-token-of-the-provider"}, a.Seen...) {
		if strings.Contains(everything, secret) {
			t.Error("a secret is in the log or the database:", secret)
		}
	}
	for _, e := range list {
		if strings.Contains(e.Actor+e.Target+e.Detail, "Amira") {
			t.Error("a name is in the audit record, which nobody can delete:", e)
		}
	}
}

func dump(t *testing.T, l *Lab) string {
	t.Helper()
	var all string
	for _, q := range []string{"select coalesce(string_agg(data::text, ' '), '') from ucg.audit_events", "select coalesce(string_agg(s::text, ' '), '') from ucg.sessions s", "select coalesce(string_agg(c::text || encode(coalesce(token, ''), 'escape'), ' '), '') from ucg.connections c", "select coalesce(string_agg(c::text, ' '), '') from ucg.copies c", "select coalesce(string_agg(c::text, ' '), '') from ucg.connection_checks c", "select coalesce(string_agg(w::text || encode(secret, 'escape'), ' '), '') from ucg.webhook_secrets w", "select coalesce(string_agg(m::text, ' '), '') from ucg.messages m"} {
		s, err := storetest.Text(l.Database.Admin, q)
		if err != nil {
			t.Fatal(err)
		}
		all += s
	}
	if !strings.Contains(all, "signed_in") {
		t.Fatal("nothing to search in")
	}
	return all
}

// Each wrong token means that nobody is signed in.
func TestWrongTokens(t *testing.T) {
	l, p, _, log := people(t)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claim := func(name string, value any) func() {
		return func() {
			p.Claims = func(c map[string]any) {
				if c[name] = value; value == nil {
					delete(c, name)
				}
			}
		}
	}
	for name, change := range map[string]func(){
		"signature": func() { p.Sign = func(b []byte) string { return signintest.Signed(b, jose.ES256, stranger) } },
		"no signature": func() {
			p.Sign = func(b []byte) string { return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(b) + "." }
		},
		"signed with secret": func() {
			p.Sign = func(b []byte) string {
				return signintest.Signed(b, jose.HS256, bytes.Repeat([]byte(signintest.Secret), 2))
			}
		},
		"not a token":         func() { p.Sign = func([]byte) string { return "x" } },
		"no token":            func() { p.Sign = func([]byte) string { return "" } },
		"issuer":              claim("iss", "https://other.example"),
		"no issuer":           claim("iss", nil),
		"audience":            claim("aud", "other-program"),
		"no audience":         claim("aud", nil),
		"two audiences":       claim("aud", []string{signintest.ClientID, "other-program"}),
		"for another program": claim("azp", "other-program"),
		"expired":             claim("exp", time.Now().Add(-time.Hour).Unix()),
		"no expiry":           claim("exp", nil),
		"old":                 claim("iat", time.Now().Add(-time.Hour).Unix()),
		"not yet":             claim("nbf", time.Now().Add(time.Hour).Unix()),
		"nonce":               claim("nonce", "other"),
		"no nonce":            claim("nonce", nil),
		"empty nonce":         claim("nonce", ""),
		"no person":           claim("sub", nil),
		"empty person":        claim("sub", ""),
		"long person":         claim("sub", strings.Repeat("x", 256)),
		"control characters":  claim("sub", "a\nb"),
	} {
		p.Claims, p.Sign = nil, nil
		change()
		b := newBrowser(t, l)
		if code, page := b.get("/auth/login/lab-org"); code != 403 || b.cookie(sessionCookie) != "" {
			t.Error(name, code, page)
		}
		if code, _ := b.me(); code != 401 {
			t.Error(name, "signed in", code)
		}
	}
	p.Claims, p.Sign = nil, nil
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	if code, _ := b.me(); code != 200 {
		t.Error("control:", code)
	}
	if n := len(find(audit(t, l, "lab-org", ""), "sign-in refused")); n != 22 {
		t.Error(n, "refusals recorded")
	}
	if strings.Contains(log.String(), "eyJ") {
		t.Error("a token is in the log")
	}
}

func TestCallbackRefusals(t *testing.T) {
	l, p, pb, _ := people(t)
	calls := func() int { return p.Calls("/token") + pb.Calls("/token") }
	change := func(address, name, value string) string {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Set(name, value); value == "" {
			q.Del(name)
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	for name, attack := range map[string]func(b *browser, back string) string{
		"other state":   func(_ *browser, back string) string { return change(back, "state", "x") },
		"no state":      func(_ *browser, back string) string { return change(back, "state", "") },
		"two states":    func(_ *browser, back string) string { return back + "&state=x" },
		"no code":       func(_ *browser, back string) string { return change(back, "code", "") },
		"two codes":     func(_ *browser, back string) string { return back + "&code=x" },
		"other issuer":  func(_ *browser, back string) string { return change(back, "iss", pb.URL) },
		"error":         func(_ *browser, back string) string { return change(back, "error", "access_denied") },
		"other browser": func(b *browser, back string) string { b.set(flowCookie, ""); return back },
		"edited cookie": func(b *browser, back string) string { b.set(flowCookie, "A"+b.cookie(flowCookie)[1:]+"A"); return back },
		"flow of another browser": func(b *browser, back string) string {
			o := newBrowser(t, l)
			o.callback("lab-org")
			b.set(flowCookie, o.cookie(flowCookie))
			return back
		},
		"no issuer": func(_ *browser, back string) string { return change(back, "iss", "") },
		// The answer of one provider must never reach the other one.
		"address of client-b": func(_ *browser, back string) string {
			return strings.Replace(back, "/callback/lab-org", "/callback/client-b", 1)
		},
		"address of nobody": func(_ *browser, back string) string {
			return strings.Replace(back, "/callback/lab-org", "/callback/nobody", 1)
		},
		"flow of client-b": func(b *browser, back string) string { b.callback("client-b"); return back },
		"flow and state of client-b": func(b *browser, back string) string {
			u, _ := url.Parse(b.callback("client-b"))
			return change(back, "state", u.Query().Get("state"))
		},
	} {
		b := newBrowser(t, l)
		target := attack(b, b.callback("lab-org"))
		before := calls()
		if code, page := b.get(target); code != 403 && code != 400 {
			t.Error(name, code, page)
		}
		if calls() != before {
			t.Error(name, ": a code was sent to a provider")
		}
		if code, _ := b.me(); code != 401 {
			t.Error(name, "signed in")
		}
	}
	// The same answer a second time, also with the old cookie.
	b := newBrowser(t, l)
	back := b.callback("lab-org")
	flow := b.cookie(flowCookie)
	if code, _ := b.get(back); code != 200 || b.cookie(flowCookie) != "" {
		t.Fatal("control:", code)
	}
	thief := newBrowser(t, l)
	thief.set(flowCookie, flow)
	before := calls()
	if code, _ := thief.get(back); code != 403 || calls() != before {
		t.Error("repeated callback:", code)
	}
	// A code that the provider does not accept.
	b = newBrowser(t, l)
	if code, page := b.get(change(b.callback("lab-org"), "code", "guess")); code != 403 || strings.Contains(page, "secret text") {
		t.Error("guessed code:", code, page)
	}
}

func TestSessionLimits(t *testing.T) {
	l, _, _, _ := people(t)
	var ahead time.Duration
	l.Now = func() time.Time { return time.Now().Add(ahead) }
	restartServer(t, l)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	for ahead = 0; ahead < 8*time.Hour-time.Minute; ahead += 25 * time.Minute {
		if code, _ := b.me(); code != 200 {
			t.Fatal("used every 25 minutes, ended after", ahead)
		}
	}
	ahead = 8*time.Hour + time.Second
	if code, _ := b.me(); code != 401 {
		t.Error("a session is longer than 8 hours")
	}
	ahead = 0
	b = newBrowser(t, l)
	b.get("/auth/login/lab-org")
	token := b.cookie(sessionCookie)
	ahead = 31 * time.Minute
	if code, _ := b.me(); code != 401 {
		t.Error("30 minutes without use")
	}
	ahead = 0
	c := newBrowser(t, l)
	for name, value := range map[string]string{
		"other organisation": strings.Replace(token, "lab-org.", "client-b.", 1), "unknown organisation": strings.Replace(token, "lab-org.", "nobody.", 1),
		"no organisation": strings.TrimPrefix(token, "lab-org."), "changed": token[:len(token)-2] + "00", "short": token[:20], "empty": "lab-org.", "nothing": ".",
	} {
		c.set(sessionCookie, value)
		if code, _ := c.me(); code != 401 {
			t.Error(name, code)
		}
	}
	// The sign-in must be finished within 10 minutes.
	d := newBrowser(t, l)
	back := d.callback("lab-org")
	ahead = 11 * time.Minute
	if code, _ := d.get(back); code != 403 {
		t.Error("an old sign-in was finished", code)
	}
}

func TestCookiesAndHeaders(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.stop = func(*url.URL) bool { return true }
	_, _, login := b.do(http.NewRequest("GET", l.Web.URL+"/auth/login/lab-org", nil))
	b.stop = nil
	back := b.callback("lab-org")
	b.stop = func(*url.URL) bool { return true }
	_, _, done := b.do(http.NewRequest("GET", back, nil))
	n := 0
	for _, c := range append(login.Cookies(), done.Cookies()...) {
		n++
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || !strings.HasPrefix(c.Name, "__Host-") {
			t.Error(c.String())
		}
	}
	if n != 3 || done.StatusCode != 303 || done.Header.Get("Location") != "/" {
		t.Error(n, done.StatusCode, done.Header.Get("Location"))
	}
	// A simple page. Those of the web app have other rules: TestWebPages.
	_, _, page := b.do(http.NewRequest("GET", l.Web.URL+"/auth/login/nobody", nil))
	for name, want := range map[string]string{"Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", "Referrer-Policy": "same-origin", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"} {
		if got := page.Header.Get(name); got != want {
			t.Error(name, got)
		}
	}
}

// Another website cannot sign a person out, and a session gives no other right.
func TestOtherWebsites(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	for _, h := range []http.Header{{"Origin": {"https://evil.example"}}, {"Sec-Fetch-Site": {"cross-site"}}, {"Sec-Fetch-Site": {"same-site"}}, {"Origin": {"null"}}} {
		r, err := http.NewRequest("POST", l.Web.URL+"/auth/logout", nil)
		r.Header = h.Clone()
		if code, _, _ := b.do(r, err); code != 403 {
			t.Error(h, code)
		}
		// Browsers do not send the cookie with such a request. The answer must not delete it.
		r, err = http.NewRequest("POST", l.Web.URL+"/auth/logout", nil)
		r.Header = h.Clone()
		if code, _, res := newBrowser(t, l).do(r, err); code != 403 || len(res.Cookies()) != 0 {
			t.Error("without the cookie:", h, code, res.Cookies())
		}
	}
	if code, _ := b.get("/auth/logout"); code != 405 {
		t.Error("sign out with GET", code)
	}
	if code, _ := b.me(); code != 200 {
		t.Error("signed out by another website", code)
	}
	r, err := http.NewRequest("POST", l.Web.URL+api, strings.NewReader("{}"))
	if code, _, _ := b.do(r, err); code != 401 {
		t.Error("a person made a release request", code)
	}
	if code, _ := b.get("/api/v1/gateways/gw-a/grants"); code != 403 {
		t.Error("a person got grants", code)
	}
}

func TestProviderProblems(t *testing.T) {
	l, p, _, log := people(t)
	b := newBrowser(t, l)
	const known = "/.well-known/openid-configuration"
	p.Answer["/copy"] = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.Discovery())
	}
	discovery := func(name string, value any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			d := p.Discovery()
			d[name] = value
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(d)
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"broken":           func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "secret text", 500) },
		"other issuer":     discovery("issuer", "https://other.example"),
		"login over http":  discovery("authorization_endpoint", "http://127.0.0.1/authorize"),
		"token over http":  discovery("token_endpoint", "http://127.0.0.1/token"),
		"keys over http":   discovery("jwks_uri", "http://127.0.0.1/keys"),
		"no login address": discovery("authorization_endpoint", ""),
		"redirect":         func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/copy", 302) },
		"endless": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte(" "), 3<<20))
			_ = json.NewEncoder(w).Encode(p.Discovery())
		},
	} {
		p.Answer[known] = h
		restartServer(t, l)
		if code, page := b.get("/auth/login/lab-org"); code != 503 || strings.Contains(page+log.String(), "secret text") {
			t.Error(name, code, page)
		}
	}
	// Many people do not mean many calls to a provider that is down.
	before := p.Calls(known)
	for range 5 {
		b.get("/auth/login/lab-org")
	}
	if n := p.Calls(known) - before; n > 1 {
		t.Error(n, "calls")
	}
	// The other organisation and the releases continue.
	o := newBrowser(t, l)
	if code, _ := o.get("/auth/login/client-b"); code != 200 {
		t.Error(code)
	}
	art, err := l.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := ask(t, l, l.Key, art); code != 201 {
		t.Error(code)
	}
	// Token and keys.
	delete(p.Answer, known)
	restartServer(t, l)
	for _, path := range []string{"/keys", "/token"} {
		p.Answer[path] = func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "secret text", 500) }
		b := newBrowser(t, l)
		if code, page := b.get("/auth/login/lab-org"); code != 503 || strings.Contains(page+log.String(), "secret text") {
			t.Error(path, code, page)
		}
		if code, _ := b.me(); code != 401 {
			t.Error(path, code)
		}
		delete(p.Answer, path)
	}
	// The code and the client secret go nowhere else.
	p.Answer["/token"] = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}
	if code, page := newBrowser(t, l).get("/auth/login/lab-org"); code != 503 || p.Calls("/elsewhere") != 0 {
		t.Error("redirect of the token address:", code, page, p.Calls("/elsewhere"))
	}
}

func TestStrength(t *testing.T) {
	l, p, _, log := people(t)
	if !strings.Contains(log.String(), "second factor") {
		t.Error("no warning without a list of strengths")
	}
	for _, c := range []struct {
		acr, amr []string
		claims   map[string]any
		ok       bool
	}{
		{[]string{"2", "3"}, nil, map[string]any{"acr": "2"}, true},
		{[]string{"2"}, nil, map[string]any{"acr": "1"}, false},
		{[]string{"2"}, nil, map[string]any{"acr": nil}, false},
		{nil, []string{"otp", "hwk"}, map[string]any{"amr": []string{"pwd", "otp"}}, true},
		{nil, []string{"otp"}, map[string]any{"amr": []string{"pwd"}}, false},
		{nil, []string{"otp"}, map[string]any{"amr": nil}, false},
		{nil, []string{"otp"}, map[string]any{"amr": "otp"}, false},
		{[]string{"2"}, []string{"otp"}, map[string]any{"acr": "2", "amr": []string{"pwd"}}, false},
	} {
		cfg := l.SignIn["lab-org"]
		cfg.ACR, cfg.AMR = c.acr, c.amr
		l.SignIn["lab-org"] = cfg
		restartServer(t, l)
		p.Claims = func(m map[string]any) {
			for k, v := range c.claims {
				if m[k] = v; v == nil {
					delete(m, k)
				}
			}
		}
		b := newBrowser(t, l)
		code, page := b.get("/auth/login/lab-org")
		if me, _ := b.me(); (code == 200) != c.ok || (me == 200) != c.ok {
			t.Error(c, code, page)
		}
	}
	refused := find(audit(t, l, "lab-org", ""), "sign-in refused")
	if len(refused) == 0 || refused[0].Actor != "person person-1" {
		t.Error(refused)
	}
}

func TestSignInSettings(t *testing.T) {
	l, _, pb, log := people(t)
	b := newBrowser(t, l)
	// When an organisation changes its provider, the old one signs nobody in any more.
	b.get("/auth/login/lab-org")
	first := l.SignIn["lab-org"]
	l.SignIn["lab-org"] = same(first, "https://new.example")
	restartServer(t, l)
	if code, _ := b.me(); code != 401 {
		t.Error("a session of the old provider works:", code)
	}
	l.SignIn["lab-org"] = first
	restartServer(t, l)
	if code, _ := b.me(); code != 200 {
		t.Error("control:", code)
	}
	for _, path := range []string{"/auth/login/nobody", "/auth/callback?code=x&state=x", "/auth/login/", "/auth/login"} {
		if code, _ := b.get(path); code != 404 {
			t.Error(path, code)
		}
	}
	// One registration at a provider cannot serve two organisations.

	l.SignIn["lab-org"] = same(l.SignIn["lab-org"], strings.Replace(pb.URL, "https", "HTTPS", 1)+"/")
	restartServer(t, l)
	for _, org := range []string{"lab-org", "client-b"} {
		if code, _ := b.get("/auth/login/" + org); code != 404 {
			t.Error(org, code)
		}
	}
	if !strings.Contains(log.String(), "SIGN-IN REFUSED") {
		t.Error("nothing in the log")
	}
	// A wrong address of the server stops only sign-in.
	l.SignIn = map[string]signin.Config{"client-b": l.SignIn["client-b"]}
	for _, address := range []string{"", "http://ucg.example", "https://", "ucg.example", "https://ucg.example/", "https://ucg.example/x", "https://ucg.example?a", "https://a@ucg.example", "https://ucg.example#a"} {
		s, err := server.New(server.Config{Address: address, Keys: l.Keys, Organisations: map[string]server.Organisation{"client-b": {Problem: errors.New("none"), SigningKey: l.SignKeyB, SignIn: &signin.Config{Issuer: pb.URL, ClientID: "ucg", Secret: "s"}}}})
		if err != nil {
			t.Fatal(address, err)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/auth/login/client-b", nil))
		if w.Code != 404 {
			t.Error(address, w.Code)
		}
	}
	// Without settings there is no sign-in, and releases work.
	l.SignIn = nil
	restartServer(t, l)
	if code, _ := b.get("/auth/login/lab-org"); code != 404 {
		t.Error(code)
	}
	art, err := l.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	release(t, l, "production", art, "succeeded")
}

func same(c signin.Config, issuer string) signin.Config { c.Issuer = issuer; return c }

// lockedWriter lets the test read what the server writes.
type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// A person is never told "signed out" when the session can still come back.
func TestSignOutWithDamagedRecords(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	if err := storetest.Exec(l.Database.Admin, "alter table ucg.audit_events disable trigger all; update ucg.audit_events set hash = 'x' where tenant_id = 'lab-org' and seq = 1; alter table ucg.audit_events enable trigger all"); err != nil {
		t.Fatal(err)
	}
	restartServer(t, l)
	r, err := http.NewRequest("POST", l.Web.URL+"/auth/logout", nil)
	if code, page, _ := b.do(r, err); code != 503 || b.cookie(sessionCookie) == "" {
		t.Error(code, page)
	}
	if code, _ := b.get("/auth/login/lab-org"); code != 503 {
		t.Error("sign-in with damaged records:", code)
	}
}

// A second sign-in in the same browser ends the first session.
func TestSecondSignIn(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	first := b.cookie(sessionCookie)
	b.get("/auth/login/client-b")
	if code, m := b.me(); code != 200 || m.Organisation != "client-b" {
		t.Error(code, m)
	}
	b.set(sessionCookie, first)
	if code, _ := b.me(); code != 401 {
		t.Error("the first session still works:", code)
	}
	// A session with damaged records does not stop a sign-in at another organisation.
	b.get("/auth/login/lab-org")
	if err := storetest.Exec(l.Database.Admin, "update ucg.sessions set subject = 'x' where tenant_id = 'lab-org'"); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.get("/auth/login/client-b"); code != 200 {
		t.Error("blocked by an old cookie:", code)
	}
}

// Nobody could sign the old session out any more, so it must end first.
func TestSignInNeedsTheEndOfTheOldSession(t *testing.T) {
	l, _, _, _ := people(t)
	b := newBrowser(t, l)
	b.get("/auth/login/lab-org")
	before := b.cookie(sessionCookie)
	if err := storetest.Exec(l.Database.Admin, `create function public.stop() returns trigger language plpgsql as $$ begin raise exception 'full'; end $$;
		create trigger stop before delete on ucg.sessions for each row execute function public.stop()`); err != nil {
		t.Fatal(err)
	}
	if code, body := b.get("/auth/login/client-b"); code != 503 {
		t.Error(code, body)
	}
	if b.cookie(sessionCookie) != before {
		t.Error("there is a new session, and the old one still works")
	}
}
