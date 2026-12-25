//go:build unix

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/ledger"
	"guardian/internal/pki"
)

const vaultToken = "hvs.lab-token-of-the-vault"

// fakeVault speaks the part of the API that the gateway uses. It accepts only the
// certificate of gateway gw-a of lab-org.
type fakeVault struct {
	*httptest.Server
	mu     sync.Mutex
	calls  []string
	before func(call string)                                       // before an answer
	answer func(call string, w http.ResponseWriter) (handled bool) // instead of the normal answer
}

func (v *fakeVault) take() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.calls
	v.calls = nil
	return c
}

const (
	login  = "POST /v1/auth/cert/login"
	read   = "GET /v1/secret/data/ucg/lab/production"
	revoke = "POST /v1/auth/token/revoke-self"
)

func (v *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.String()
	v.mu.Lock()
	v.calls = append(v.calls, call)
	v.mu.Unlock()
	if v.before != nil {
		v.before(call)
	}
	if v.answer != nil && v.answer(call, w) {
		return
	}
	if r.Header.Get("X-Vault-Namespace") != "team-a" {
		http.Error(w, "namespace", 404)
		return
	}
	org, id, ok := pki.GatewayIdentity(r.TLS)
	var body struct{ Name string }
	switch {
	case call == login:
		if json.NewDecoder(r.Body).Decode(&body) != nil || !ok || org != "lab-org" || id != "gw-a" || body.Name != "gw-a-role" || r.Header.Get("X-Vault-Token") != "" {
			http.Error(w, `{"errors":["invalid certificate or no client certificate supplied"]}`, 400)
			return
		}
		fmt.Fprintf(w, `{"auth":{"client_token":%q,"lease_duration":60}}`, vaultToken)
	case r.Header.Get("X-Vault-Token") != vaultToken:
		http.Error(w, `{"errors":["permission denied"]}`, 403)
	case call == read:
		fmt.Fprintf(w, `{"data":{"data":{"value":%q},"metadata":{"version":3}}}`, Secret)
	case call == revoke:
		w.WriteHeader(204)
	default:
		http.Error(w, `{"errors":[]}`, 404)
	}
}

// vault starts a fake vault, and gives the gateway of the lab a configuration for it.
func vault(t *testing.T, l *Lab) (*fakeVault, gateway.Config) {
	t.Helper()
	v := &fakeVault{}
	cert, key, err := l.CA.Server("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	v.Server = httptest.NewUnstartedServer(v)
	v.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	v.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: l.Pool}
	v.StartTLS()
	t.Cleanup(v.Close)
	cfg := l.Config
	cfg.SecretDir, cfg.StateDir = "", filepath.Join(l.Dir, "gateway-vault")
	cfg.Vault = &gateway.Vault{Address: v.URL, CA: filepath.Join(l.Dir, "ca.crt"), Role: "gw-a-role", Path: "ucg/lab", Namespace: "team-a"}
	if err := os.WriteFile(cfg.Vault.CA, l.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	identity(t, l, &cfg, "lab-org", "gw-a")
	return v, cfg
}

// identity writes a new certificate for the gateway of cfg.
func identity(t *testing.T, l *Lab, cfg *gateway.Config, org, id string) {
	t.Helper()
	cert, key, err := l.CA.Gateway(org, id)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Cert, cfg.Key = filepath.Join(l.Dir, org+id+".crt"), filepath.Join(l.Dir, org+id+".pem")
	if err := os.WriteFile(cfg.Cert, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Key, key, 0o600); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, cfg gateway.Config) (string, error) {
	t.Helper()
	s, err := gateway.NewVault(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Get(context.Background(), "production")
	return string(b), err
}

// FR-104 and AT-010: the vault is asked only after the grant is in the ledger, once
// for each grant, and nothing that it says is in a log or a record.
func TestDeployWithVault(t *testing.T) {
	l, art := build(t)
	v, cfg := vault(t, l)
	var log bytes.Buffer
	g, err := gateway.New(cfg, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), nil, slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if c := v.take(); len(c) != 0 {
		t.Error("calls at the start:", c)
	}
	var current string // grant
	v.before = func(string) {
		b, _ := os.ReadFile(gateway.LedgerPath(cfg))
		if current == "" || !strings.Contains(string(b), current) {
			t.Error("the vault was asked before the ledger entry")
		}
	}
	_, r := ask(t, l, l.Key, art)
	list, _, err := l.Client.Grants(ctx, g.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	current = grantOf(t, list[0]).ID
	forged := list[0]
	forged.Signature = bytes.Repeat([]byte{1}, 64)
	if o := g.Process(ctx, forged, l.Signed["lab-org"]); o.Refused == nil || len(v.take()) != 0 {
		t.Error("a forged grant reached the vault", o)
	}
	if o := g.Process(ctx, list[0], l.Signed["lab-org"]); o.State != ledger.Succeeded {
		t.Fatal(o, log.String())
	}
	if c := v.take(); !slices.Equal(c, []string{login, read, revoke}) {
		t.Error(c)
	}
	if o := g.Process(ctx, list[0], l.Signed["lab-org"]); o.Refused == nil || len(v.take()) != 0 {
		t.Error("a used grant reached the vault", o)
	}

	// The vault answers with an error that repeats secrets.
	v.answer = func(call string, w http.ResponseWriter) bool {
		if call == read {
			http.Error(w, `{"errors":["`+Secret+" "+vaultToken+`"]}`, 500)
		}
		return call == read
	}
	if err := l.Client.Report(ctx, r.ID, current, ledger.Succeeded, ""); err != nil {
		t.Fatal(err)
	}
	ask(t, l, l.Key, art)
	if list, _, err = l.Client.Grants(ctx, g.Ledger()); err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	current = grantOf(t, list[0]).ID
	if o := g.Process(ctx, list[0], l.Signed["lab-org"]); o.State != ledger.Failed || o.Reason != "the production credential is not available" {
		t.Error(o)
	}
	if c := v.take(); !slices.Equal(c, []string{login, read, revoke}) {
		t.Error("the token must also be given back after a failure:", c)
	}
	everything := log.String()
	err = filepath.WalkDir(cfg.StateDir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			b, err := os.ReadFile(p)
			everything += string(b)
			return err
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(everything, Secret) || strings.Contains(everything, vaultToken) {
		t.Error("a secret is in a log or a record:", everything)
	}
	if !strings.Contains(log.String(), "500") {
		t.Error("the log does not say what is wrong:", log.String())
	}
}

func TestVaultRefusals(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	if s, err := get(t, cfg); err != nil || s != Secret {
		t.Fatal(s, err)
	}
	// A server that the gateway would trust.
	elsewhere := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed a redirect") }))
	elsewhere.TLS = v.TLS.Clone()
	elsewhere.StartTLS()
	defer elsewhere.Close()
	stranger := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("spoke to a stranger") }))
	defer stranger.Close()
	send := func(at string, status int, body string) func(string, http.ResponseWriter) bool {
		return func(call string, w http.ResponseWriter) bool {
			if call == at {
				w.Header().Set("Location", elsewhere.URL)
				w.WriteHeader(status)
				fmt.Fprint(w, body)
			}
			return call == at
		}
	}
	value := func(s string) string { return `{"data":{"data":` + s + `,"metadata":{"version":1}}}` }
	for name, answer := range map[string]func(string, http.ResponseWriter) bool{
		"sealed":                 send(login, 503, `{"errors":["Vault is sealed"]}`),
		"login redirect":         send(login, 307, ""),
		"login empty":            send(login, 200, ""),
		"login without token":    send(login, 200, `{"auth":{"mfa_requirement":{}}}`),
		"login null":             send(login, 200, `{"auth":null}`),
		"token with a new line":  send(login, 200, `{"auth":{"client_token":"a\nb"}}`),
		"login 204":              send(login, 204, ""),
		"read redirect":          send(read, 307, ""),
		"no permission":          send(read, 403, `{"errors":["permission denied"]}`),
		"missing":                send(read, 404, `{"errors":[]}`),
		"deleted":                send(read, 404, `{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z"}}}`),
		"deleted but 200":        send(read, 200, value(`null`)),
		"no value":               send(read, 200, value(`{"password":"x"}`)),
		"other letter case":      send(read, 200, value(`{"Value":"x"}`)),
		"empty":                  send(read, 200, value(`{"value":""}`)),
		"spaces":                 send(read, 200, value(`{"value":" \n"}`)),
		"number":                 send(read, 200, value(`{"value":5}`)),
		"object":                 send(read, 200, value(`{"value":{"a":"b"}}`)),
		"key-value version 1":    send(read, 200, `{"data":{"value":"x"}}`),
		"not JSON":               send(read, 200, `<html>`),
		"JSON and more":          send(read, 200, value(`{"value":"x"}`)+"x"),
		"too large":              send(read, 200, value(`{"value":"`+strings.Repeat("x", 2<<20)+`"}`)),
		"large, but only spaces": send(read, 200, value(`{"value":"x"}`)+strings.Repeat(" ", 2<<20)),
		"token not given back":   send(revoke, 403, ""),
		"revoke redirect":        send(revoke, 307, ""),
		"read is cut in the end": func(call string, w http.ResponseWriter) bool {
			if call == read {
				w.Header().Set("Content-Length", "1000")
				fmt.Fprint(w, value(`{"value":"x"}`))
			}
			return call == read
		},
	} {
		v.answer = answer
		v.take()
		s, err := get(t, cfg)
		if err == nil || s != "" {
			t.Errorf("%s: %.40q", name, s)
		} else if m := err.Error(); strings.Contains(m, vaultToken) || strings.Contains(m, "permission denied") || strings.Contains(m, "\n") {
			t.Errorf("%s: the error repeats the vault: %q", name, m)
		}
		if c := v.take(); slices.Contains(c, read) != slices.Contains(c, revoke) {
			t.Error(name, "token not given back:", c)
		}
	}
	v.answer = nil

	// Certificates of others.
	for _, who := range [][2]string{{"client-b", "gw-a"}, {"lab-org", "gw-b"}} {
		other := cfg
		identity(t, l, &other, who[0], who[1])
		if _, err := get(t, other); err == nil {
			t.Error("the vault answered", who)
		}
	}
	// A vault with a certificate of another CA. The gateway must not even speak to it.
	other := cfg
	copied := *cfg.Vault
	copied.Address = stranger.URL
	other.Vault = &copied
	if _, err := get(t, other); err == nil {
		t.Error("trusted another CA")
	}
	// The vault is down.
	v.Close()
	if _, err := get(t, cfg); err == nil {
		t.Error("no vault")
	}
}

func TestSlowVault(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	free := make(chan struct{})
	v.before = func(string) { <-free }
	defer close(free)
	s, err := gateway.NewVault(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Limit = 300 * time.Millisecond
	start := time.Now()
	if _, err := s.Get(ctx, "production"); err == nil || time.Since(start) > 5*time.Second {
		t.Error(err, time.Since(start))
	}
}

// A read that takes too long does not leave a usable token behind.
func TestSlowReadGivesTheTokenBack(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	free := make(chan struct{})
	v.before = func(call string) {
		if call == read {
			<-free
		}
	}
	defer close(free)
	s, err := gateway.NewVault(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Limit = 300 * time.Millisecond
	if _, err := s.Get(ctx, "production"); err == nil {
		t.Error("an answer")
	}
	if c := v.take(); !slices.Equal(c, []string{login, read, revoke}) {
		t.Error(c)
	}
}
