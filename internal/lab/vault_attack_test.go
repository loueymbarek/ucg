//go:build unix

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io/fs"
	"log"
	"log/slog"
	"net"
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
	"guardian/internal/grant"
	"guardian/internal/ledger"
)

func count(calls []string, call string) (n int) {
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

// raw writes bytes on the connection of the vault, without net/http.
func raw(t *testing.T, w http.ResponseWriter, answer string, hold time.Duration) {
	c, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	_, _ = c.Write([]byte(answer))
	time.Sleep(hold)
	_ = c.(net.Conn).Close()
}

// The connection of the sign-in is used again for the read. If it closes before the
// answer, net/http sends a GET a second time: two reads for one grant.
func TestAttackVaultReadIsNotRepeated(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	first := true
	v.answer = func(call string, w http.ResponseWriter) bool {
		if call == read && first {
			first = false
			raw(t, w, "", 0)
			return true
		}
		return false
	}
	s, err := get(t, cfg)
	if c := v.take(); count(c, read) != 1 || err == nil {
		t.Errorf("reads: %d, deployed with %d bytes, error %v", count(c, read), len(s), err)
	}
}

// What the vault (or something that answers for it) sends must not be in an error:
// the gateway writes the error to its log.
func TestAttackVaultTextInErrors(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	for name, answer := range map[string]string{
		"status line":    "HTTP/1.1 " + Secret + "\r\n\r\n",
		"header line":    "HTTP/1.1 200 OK\r\nbroken " + Secret + "\r\n\r\n",
		"Location":       "HTTP/1.1 307 x\r\nLocation: https://[" + Secret + "\r\nContent-Length: 0\r\n\r\n",
		"Content-Length": "HTTP/1.1 200 OK\r\nContent-Length: " + Secret + "\r\n\r\n",
		"encoding":       "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + Secret + "\r\n\r\n",
	} {
		v.answer = func(call string, w http.ResponseWriter) bool {
			if call == read {
				raw(t, w, answer, 0)
			}
			return call == read
		}
		if _, err := get(t, cfg); err == nil {
			t.Error(name, "accepted")
		} else if strings.Contains(err.Error(), Secret) {
			t.Errorf("%s: the error repeats the vault: %v", name, err)
		}
	}
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *safeBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Bytes after an answer are printed by net/http to the standard log.
func TestAttackVaultTextAfterTheAnswer(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	out := &safeBuffer{}
	old := log.Writer()
	log.SetOutput(out)
	defer log.SetOutput(old)
	v.answer = func(call string, w http.ResponseWriter) bool {
		if call == revoke {
			raw(t, w, "HTTP/1.1 204 No Content\r\n\r\n"+Secret, 200*time.Millisecond)
		}
		return call == revoke
	}
	_, _ = get(t, cfg)
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(out.String(), Secret) {
		t.Error("vault text in the standard log:", out.String())
	}
}

// Answers that are not clean. None of them may give a password.
func TestAttackVaultStrangeAnswers(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	ok := `{"data":{"data":{"value":"x"},"metadata":{}}}`
	for name, body := range map[string]string{
		"errors field":    `{"errors":["permission denied"],"data":{"data":{"value":"x"}}}`,
		"errors as text":  `{"errors":"permission denied","data":{"data":{"value":"x"}}}`,
		"then data null":  `{"data":{"data":{"value":"x"},"data":null}}`,
		"then data empty": `{"data":{"data":{"value":"x"},"data":{}}}`,
		"then value null": `{"data":{"data":{"value":"x","value":null}}}`,
		"wrapped":         `{"wrap_info":{"token":"t"},"data":null}`,
		"control":         ok,
	} {
		v.answer = func(call string, w http.ResponseWriter) bool {
			if call == read {
				_, _ = w.Write([]byte(body))
			}
			return call == read
		}
		s, err := get(t, cfg)
		if name == "control" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil {
			t.Errorf("%s: deployed with %q", name, s)
		}
	}
}

// Many copies of one grant at the same time, then a restart: one sign-in, one read.
func TestAttackVaultCopiesOfOneGrant(t *testing.T) {
	l, art := build(t)
	v, cfg := vault(t, l)
	keys := []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}
	g, err := gateway.New(cfg, keys, l.PolicyKey.Public().(ed25519.PublicKey), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask(t, l, l.Key, art)
	list, _, err := l.Client.Grants(ctx, g.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() { defer wg.Done(); g.Process(ctx, list[0], l.Signed["lab-org"]) }()
	}
	wg.Wait()
	if c := v.take(); !slices.Equal(c, []string{login, read, revoke}) {
		t.Error(c)
	}
	if _, err := gateway.New(cfg, keys, l.PolicyKey.Public().(ed25519.PublicKey), nil, nil); err == nil {
		t.Error("a second gateway opened the same ledger")
	}
	g.Close()
	if g, err = gateway.New(cfg, keys, l.PolicyKey.Public().(ed25519.PublicKey), nil, nil); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if o := g.Process(ctx, list[0], l.Signed["lab-org"]); o.Refused == nil || len(v.take()) != 0 {
		t.Error("again after a restart", o)
	}
}

func holds(t *testing.T, dir, text string) (found []string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(text)) {
				found = append(found, p)
			}
		}
		return nil
	})
	return found
}

// program runs one release with a deployment program of our own, and returns the outcome and the log.
func program(t *testing.T, password, script string) (ledger.State, string, gateway.Config) {
	t.Helper()
	l, art := build(t)
	v, cfg := vault(t, l)
	v.answer = func(call string, w http.ResponseWriter) bool {
		if call == read {
			writeValue(w, password)
		}
		return call == read
	}
	path := filepath.Join(l.Dir, "program.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Commands = slices.Clone(cfg.Commands)
	for i := range cfg.Commands {
		cfg.Commands[i].Argv = []string{path}
		cfg.Commands[i].TimeoutSeconds = 2
	}
	out := &safeBuffer{}
	g, err := gateway.New(cfg, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), nil, slog.New(slog.NewTextHandler(out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	ask(t, l, l.Key, art)
	list, _, err := l.Client.Grants(ctx, g.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	o := g.Process(context.Background(), list[0], l.Signed["lab-org"])
	return o.State, out.String(), cfg
}

// The gateway keeps the first 64 KiB of the output and only then looks for the password.
func TestAttackPasswordAtTheEndOfTheKeptOutput(t *testing.T) {
	_, out, _ := program(t, "Zq9-first-part-of-the-password-END", `head -c 65510 /dev/zero | tr '\0' .; cat "$UCG_CREDENTIAL_FILE"`)
	if strings.Contains(out, "Zq9-first-part") {
		t.Error("most of a password that was printed whole is in the log")
	}
}

func TestAttackLargeCredentialPrintedWhole(t *testing.T) {
	_, out, _ := program(t, strings.Repeat("K3y", 30000), `cat "$UCG_CREDENTIAL_FILE"`)
	if strings.Contains(out, "K3yK3yK3y") {
		t.Error("a credential larger than 64 KiB is in the log")
	}
}

func TestAttackPasswordShapes(t *testing.T) {
	for name, p := range map[string]string{
		"lines": "line-one-ZZ\nline-two-ZZ\n", "quotes": `a "b' $(x) \ ZZ`, "spaces": "  padded ZZ  ", "escape": "\x1b[31mZZ\x00ZZ",
	} {
		state, out, cfg := program(t, p, `cat "$UCG_CREDENTIAL_FILE"; cat "$UCG_CREDENTIAL_FILE" >&2; exit 3`)
		if state != ledger.Failed || strings.Contains(out, "ZZ") || !strings.Contains(out, "[credential]") {
			t.Error(name, state, out)
		}
		if f := holds(t, cfg.StateDir, "ZZ"); f != nil {
			t.Error(name, "password stays in", f)
		}
	}
	state, _, cfg := program(t, "timeout-ZZ", `cp "$UCG_CREDENTIAL_FILE" copy; sleep 20`)
	if f := holds(t, cfg.StateDir, "timeout-ZZ"); state != ledger.Unknown || f != nil {
		t.Error("after a timeout", state, f)
	}
}

// A crash left the password file. The next start has a mistake in the vault settings.
func TestAttackStaleCredentialAfterRestart(t *testing.T) {
	l, _ := build(t)
	_, cfg := vault(t, l)
	stale := filepath.Join(cfg.StateDir, "staging", "d-1")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "credential"), []byte(Secret), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Vault.CA = filepath.Join(l.Dir, "missing.crt")
	if _, err := gateway.New(cfg, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), nil, nil); err == nil {
		t.Fatal("started")
	}
	if f := holds(t, cfg.StateDir, Secret); f != nil {
		t.Error("the password file stays until a start succeeds:", f)
	}
}

func TestAttackVaultSettingsAndTLS(t *testing.T) {
	l, _ := build(t)
	v, cfg := vault(t, l)
	for name, change := range map[string]func(*gateway.Vault){
		"user in address": func(s *gateway.Vault) { s.Address = "https://u@evil" },
		"path in address": func(s *gateway.Vault) { s.Address += "/v1/x" },
		"slash":           func(s *gateway.Vault) { s.Address += "/" },
		"query":           func(s *gateway.Vault) { s.Address += "?a" },
		"encoded host":    func(s *gateway.Vault) { s.Address = "https://ev%69l" },
		"http":            func(s *gateway.Vault) { s.Address = "http://localhost:1" },
		"dots":            func(s *gateway.Vault) { s.Path = "ucg/../other" },
		"encoded dots":    func(s *gateway.Vault) { s.Path = "ucg/%2e%2e" },
		"empty part":      func(s *gateway.Vault) { s.Path = "ucg//x" },
		"mount":           func(s *gateway.Vault) { s.Mount = ".." },
		"auth mount":      func(s *gateway.Vault) { s.AuthMount = "cert?x" },
		"namespace":       func(s *gateway.Vault) { s.Namespace = "a\r\nX: y" },
		"role":            func(s *gateway.Vault) { s.Role = "a b" },
	} {
		c := cfg
		s := *cfg.Vault
		change(&s)
		c.Vault = &s
		if _, err := gateway.NewVault(c); err == nil {
			t.Error("accepted:", name)
		}
	}
	// A vault that offers only TLS 1.2: the gateway sends nothing.
	v.take()
	v.Listener.Close()
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("spoke TLS 1.2") }))
	old.TLS = v.TLS.Clone()
	old.TLS.MaxVersion = tls.VersionTLS12
	old.StartTLS()
	defer old.Close()
	cfg.Vault.Address = old.URL
	if _, err := get(t, cfg); err == nil {
		t.Error("TLS 1.2 accepted")
	}
}

func writeValue(w http.ResponseWriter, value string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"value": value}}})
}

// A grant that has expired, correctly signed, never reaches the vault.
func TestAttackVaultExpiredGrant(t *testing.T) {
	l, art := build(t)
	v, cfg := vault(t, l)
	g, err := gateway.New(cfg, []ed25519.PublicKey{l.SignKey.Public().(ed25519.PublicKey)}, l.PolicyKey.Public().(ed25519.PublicKey), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	ask(t, l, l.Key, art)
	list, _, err := l.Client.Grants(ctx, g.Ledger())
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	old := grantOf(t, list[0])
	past := time.Now().Add(-time.Hour)
	old.IssuedAt, old.NotBefore, old.ExpiresAt = past, past, past.Add(time.Minute)
	e, err := grant.Sign(old, l.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	if o := g.Process(ctx, e, l.Signed["lab-org"]); o.Refused == nil || len(v.take()) != 0 {
		t.Error(o)
	}
}
