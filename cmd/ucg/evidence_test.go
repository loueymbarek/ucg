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

// UCG reads what the real scanners write, and signs the few facts that matter.
func TestSignReports(t *testing.T) {
	key, p := signing(t)
	data := "../../internal/report/testdata/"
	broken := filepath.Join(t.TempDir(), "broken.sarif")
	os.WriteFile(broken, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","version":"1"}},"invocations":[{"executionSuccessful":false,"endTimeUtc":"2026-01-02T03:04:05Z"}],"results":[{"level":"note"}]}]}`), 0o600)
	empty := filepath.Join(t.TempDir(), "empty.json")
	os.WriteFile(empty, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"x","version":"1"}]}}`), 0o600)
	sign := func(more ...string) (e evidence.Evidence, list string, said string, code int) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "evidence.json")
		list = out + ".parts"
		for i := range more {
			more[i] = strings.Replace(more[i], "LIST", list, 1)
		}
		var text strings.Builder
		code = run(append([]string{"evidence", "sign", "-key", key, "-check", "secrets", "-artifact", aFile, "-commit", "c", "-run", "7", "-out", out}, more...), &text, &text)
		b, err := os.ReadFile(out)
		if (err == nil) != (code == 0) {
			t.Fatal(code, err, text.String())
		}
		if code == 0 {
			if e, err = evidence.Read(b, p, "pay", time.Now().Add(20*365*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		return e, list, text.String(), code
	}
	for name, c := range map[string]struct {
		args         []string
		status, tool string
		says         string
	}{
		"clean":           {[]string{"-sarif", data + "gitleaks-clean.sarif"}, "passed", "gitleaks v8.0.0", "found: 0 errors"},
		"a right version": {[]string{"-sarif", data + "gitleaks-clean.sarif", "-tool-version", "8.30.1"}, "passed", "gitleaks 8.30.1", "found"},
		"findings":        {[]string{"-sarif", data + "gosec.sarif", "-fail-from", "error"}, "failed", "gosec dev", "3 errors"},
		"a broken scan":   {[]string{"-sarif", broken, "-fail-from", "warning"}, "incomplete", "x 1", "does not say that it finished well"},
		"broken and bad":  {[]string{"-sarif", broken}, "failed", "x 1", "does not say that it finished well"},
		"parts":           {[]string{"-sbom", data + "npm.spdx.json", "-tool", "npm"}, "passed", "npm 10.9.9", "SPDX 2.3 with 2 parts"},
		"no parts":        {[]string{"-sbom", empty}, "incomplete", "x 1", "it has no parts"},
	} {
		e, _, said, code := sign(c.args...)
		if code != 0 || e.Status != c.status || e.Tool.Name+" "+e.Tool.Version != c.tool || !strings.Contains(said, c.says) || e.Report == nil || (e.Findings == nil) == (e.Parts == nil) {
			t.Errorf("%s: %d %+v %s", name, code, e, said)
		}
	}
	// An old good scan must not look new, and a failure must not look old: the newest result decides.
	times := func(results, more string) time.Time {
		t.Helper()
		f := filepath.Join(t.TempDir(), "times.sarif")
		os.WriteFile(f, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","version":"1"}},"invocations":[{"executionSuccessful":true,"endTimeUtc":"2026-01-01T00:00:00Z"},{"executionSuccessful":true,"endTimeUtc":"2026-01-03T00:00:00Z"}`+more+`],"results":[`+results+`]}]}`), 0o600)
		e, _, _, _ := sign("-sarif", f)
		return *e.Finished
	}
	if at := times("", ""); at.Day() != 1 || at.Year() != 2026 {
		t.Error("passed:", at)
	}
	if at := times("{}", ""); at.Day() != 3 || at.Year() != 2026 {
		t.Error("failed:", at)
	}
	if at := times("{}", `,{"executionSuccessful":true}`); time.Since(at) > time.Minute {
		t.Error("failed at an unknown time:", at)
	}
	_, list, said, code := sign("-sbom", data+"syft.cdx.json", "-parts-out", "LIST")
	b, err := os.ReadFile(list)
	if code != 0 || err != nil {
		t.Fatal(said, err)
	}
	e, err := evidence.Read(b, p, "pay", time.Now().Add(20*365*24*time.Hour))
	if err != nil || e.Parts == nil || e.Parts.Count != 3 || e.Check != "" {
		t.Error(e, err)
	}
	for name, args := range map[string][]string{
		"both":                 {"-sarif", broken, "-sbom", empty},
		"and a status":         {"-sarif", broken, "-status", "passed"},
		"and a report":         {"-sbom", empty, "-report", empty},
		"a list without parts": {"-sarif", broken, "-parts-out", "LIST"},
		"an unknown level":     {"-sarif", broken, "-fail-from", "never"},
		"the wrong file":       {"-sarif", empty},
		"the other wrong file": {"-sbom", broken},
		"no file":              {"-sbom", empty + "x"},
	} {
		if _, _, said, code := sign(args...); code != exitUsage || said == "" {
			t.Error(name, code, said)
		}
	}
}

// FR-081: the parts in the file are compared with the parts that the project declares.
func TestSignDependencies(t *testing.T) {
	key, p := signing(t)
	data := "../../internal/report/testdata/dependencies/"
	dir := t.TempDir()
	list := func(name, made string, purls ...string) string {
		parts := []string{}
		for _, x := range purls {
			parts = append(parts, `{"name":"n","version":"1","purl":"`+x+`"}`)
		}
		f := filepath.Join(dir, name)
		os.WriteFile(f, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"`+made+`","tools":[{"name":"x","version":"1"}]},"components":[`+strings.Join(parts, ",")+`]}`), 0o600)
		return f
	}
	old, young := "2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z"
	want := list("declared", old, "pkg:npm/a@1")
	lateWant := list("late", young, "pkg:npm/a@1")
	many := []string{}
	for i := range 25 {
		many = append(many, fmt.Sprintf("pkg:npm/m%d@1", i))
	}
	for name, c := range map[string]struct {
		args   []string
		status string
		says   string
		day    int // when it finished; 0 is now
	}{
		"good":        {[]string{"-sbom", list("1", young, "pkg:npm/a@1"), "-declared", want}, "passed", "declared: 1; 0 unexpected", 1},
		"good, later": {[]string{"-sbom", list("2", old, "pkg:npm/a@1"), "-declared", lateWant}, "passed", "declared: 1; 0 unexpected", 1},
		"unexpected":  {[]string{"-sbom", list("3", young, "pkg:npm/a@1", "pkg:npm/b@1"), "-declared", want}, "failed", "unexpected: pkg:npm/b@1", 0},
		"many":        {[]string{"-sbom", list("4", young, many...), "-declared", want}, "failed", "unexpected: and 5 more", 0},
		"version":     {[]string{"-sbom", list("5", young, "pkg:npm/a@2"), "-declared", want}, "failed", "another version: pkg:npm/a@2", 0},
		"unknown":     {[]string{"-sbom", list("6", young, "pkg:npm/a@1", ""), "-declared", want}, "incomplete", "unknown: n 1", 1},
		"allowed":     {[]string{"-sbom", list("7", young, "pkg:npm/a@1", "pkg:npm/b@1", "pkg:npm/c@1"), "-declared", want, "-allow", "pkg:npm/b", "-allow", "pkg:npm/c"}, "passed", "0 unexpected", 1},
		"C":           {[]string{"-sbom", data + "cc.found.json", "-declared", data + "cc.declared.json", "-tool-version", "1"}, "incomplete", "not complete", -1},
		"Python":      {[]string{"-sbom", data + "python.found.json", "-declared", data + "python.declared.json", "-tool-version", "1"}, "passed", "declared: 5", -1},
	} {
		out := filepath.Join(t.TempDir(), "evidence.json")
		var text strings.Builder
		code := run(append([]string{"evidence", "sign", "-key", key, "-check", "secrets", "-artifact", aFile, "-out", out}, c.args...), &text, &text)
		b, _ := os.ReadFile(out)
		e, err := evidence.Read(b, p, "pay", time.Now().Add(20*365*24*time.Hour))
		if code != 0 || err != nil || e.Status != c.status || e.Dependencies == nil || !strings.Contains(text.String(), c.says) {
			t.Errorf("%s: %d %v %+v %s", name, code, err, e, text.String())
			continue
		}
		if c.day == 0 && time.Since(*e.Finished) > time.Minute || c.day > 0 && e.Finished.Day() != c.day {
			t.Error(name, "finished", e.Finished)
		}
	}
	for name, args := range map[string][]string{
		"no list of the file": {"-declared", want, "-status", "passed", "-tool", "x", "-tool-version", "1"},
		"an empty name":       {"-sbom", want, "-declared", ""},
		"allow alone":         {"-sbom", want, "-allow", "pkg:npm/b"},
		"a bad allow":         {"-sbom", want, "-declared", want, "-allow", ""},
		"no such file":        {"-sbom", want, "-declared", want + "x"},
		"no list":             {"-sbom", want, "-declared", key},
	} {
		out := filepath.Join(t.TempDir(), "evidence.json")
		var text strings.Builder
		if code := run(append([]string{"evidence", "sign", "-key", key, "-check", "secrets", "-artifact", aFile, "-out", out}, args...), &text, &text); code != exitUsage {
			t.Error(name, code, text.String())
		}
		if _, err := os.Stat(out); err == nil {
			t.Error(name, "wrote a file")
		}
	}
}
