package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/evidence"
	"guardian/internal/policyfile"
)

// signing makes a key file, and the policy that believes it.
func signing(t *testing.T) (path string, p *policyfile.Policy) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	private, _ := x509.MarshalPKCS8PrivateKey(key)
	public, _ := x509.MarshalPKIXPublicKey(pub)
	path = filepath.Join(t.TempDir(), "scan.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(map[string]any{
		"environments":  map[string]any{"p": map[string]any{"gateway": "g", "projects": []string{"pay"}, "min_level": 1, "mode": "enforce"}},
		"evidence_keys": map[string]any{"scan": map[string]any{"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})), "signer": "independent", "projects": []string{"pay"}, "checks": []string{"secrets"}}}})
	p, err := policyfile.Load(doc)
	if err != nil {
		t.Fatal(err)
	}
	return path, p
}

const aFile = "file:app.tar@sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestSignEvidence(t *testing.T) {
	key, p := signing(t)
	dir := t.TempDir()
	out, report := filepath.Join(dir, "evidence.json"), filepath.Join(dir, "report.json")
	os.WriteFile(report, []byte("[]"), 0o600)
	args := []string{"evidence", "sign", "-key", key, "-check", "secrets", "-tool", "gitleaks", "-tool-version", "8.30.1", "-status", "passed", "-artifact", aFile, "-commit", "c0ffee", "-run", "7", "-report", report, "-out", out}
	var errw strings.Builder
	if code := run(args, io.Discard, &errw); code != 0 {
		t.Fatal(code, errw.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	e, err := evidence.Read(b, p, "pay", time.Now())
	if err != nil || e.Check != "secrets" || e.Status != "passed" || e.Commit != "c0ffee" || e.Run != "7" || e.Report.SHA256 != "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" || time.Since(*e.Finished) > time.Minute {
		t.Fatal(e, err)
	}
	with := func(name, value string) []string {
		a := slices.Clone(args)
		a[slices.Index(a, name)+1] = value
		return a
	}
	public := filepath.Join(dir, "public.pem")
	os.WriteFile(public, []byte(p.EvidenceKeys["scan"].PublicKey), 0o600)
	for name, a := range map[string][]string{
		"no key": with("-key", ""), "missing key": with("-key", dir+"/none"), "public key": with("-key", public), "not a key": with("-key", report), "tag": with("-artifact", "app:latest"),
		"no check": with("-check", ""), "odd status": with("-status", "ok"), "no tool": with("-tool", ""), "missing report": with("-report", dir+"/none"), "more": append(with("-out", dir+"/new"), "s3cret"), "no folder": with("-out", dir+"/a/b"), "over the key": with("-out", key),
	} {
		errw.Reset()
		if code := run(a, io.Discard, &errw); code != exitUsage || errw.Len() == 0 || strings.Contains(errw.String(), "PRIVATE") || strings.Contains(errw.String(), "s3cret") {
			t.Error(name, code, errw.String())
		}
	}
}

func TestSendEvidence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "e.json")
	os.WriteFile(file, []byte(`{"payload":"x"}`), 0o600)
	t.Setenv("UCG_KEY", "ucg_secret")
	for name, c := range map[string]struct {
		status int
		body   string
		want   int
		says   string
	}{
		"saved":       {201, `{"id":"ev_1"}`, 0, "evidence ev_1"},
		"self":        {201, `{"id":"ev_1","self_attested":true}`, 0, "only the build job signed it"},
		"not trusted": {403, `{"error":{"code":"EVIDENCE_NOT_TRUSTED","message":"no key ##[x]"}}`, exitDenied, "no key # #[x]"},
		"not valid":   {400, `{"error":{"code":"INVALID_EVIDENCE","message":"m"}}`, exitUsage, "m"},
		"away":        {503, `{"error":{"code":"UNAVAILABLE","message":"m"}}`, exitUnavailable, "m"},
		"a proxy":     {200, `<html>`, exitUnavailable, "not from UCG"},
	} {
		tries := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tries++
			b, _ := io.ReadAll(r.Body)
			if r.URL.Path != "/api/v1/evidence" || r.Header.Get("Authorization") != "Bearer ucg_secret" || string(b) != `{"evidence":{"payload":"x"},"project":"pay"}` {
				t.Error(r.URL.Path, string(b))
			}
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.body)
		}))
		ca := filepath.Join(t.TempDir(), "ca.crt")
		os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
		var out strings.Builder
		code := run([]string{"evidence", "send", "-server", srv.URL, "-ca", ca, "-project", "pay", file}, &out, &out)
		if code != c.want || !strings.Contains(out.String(), c.says) || c.status < 500 && c.status != 200 && tries != 1 || c.status == 503 && tries != 4 {
			t.Error(name, code, tries, out.String())
		}
		srv.Close()
	}
	for name, a := range map[string][]string{
		"no file": {"-server", "https://127.0.0.1:1", "-project", "pay"}, "missing file": {"-server", "https://127.0.0.1:1", "-project", "pay", "none.json"}, "http": {"-server", "http://x", "-project", "pay", file},
		"two files": {"-server", "https://127.0.0.1:1", "-project", "pay", file, file}, "not JSON": {"-server", "https://127.0.0.1:1", "-project", "pay", os.Args[0]},
	} {
		if code := run(append([]string{"evidence", "send"}, a...), io.Discard, io.Discard); code != exitUsage {
			t.Error(name, code)
		}
	}
	t.Setenv("UCG_TOKEN", "a.b.c")
	if code := run([]string{"evidence", "send", "-server", "https://127.0.0.1:1", "-project", "pay", file}, io.Discard, io.Discard); code != exitUsage {
		t.Error("two keys:", code)
	}
}

func TestMain(m *testing.M) {
	pause = 10 * time.Millisecond
	os.Exit(m.Run())
}
