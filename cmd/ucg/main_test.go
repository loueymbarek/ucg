package main

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Code 20 promises that nothing new was authorized, so it needs a clear answer.
func TestExitCodeWithoutAnswer(t *testing.T) {
	os.Setenv("UCG_KEY", "k") // t.Setenv does not allow parallel tests
	answer := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); io.WriteString(w, body) }
	}
	unavailable := answer(503, `{"error":{"code":"UNAVAILABLE","message":"m"}}`)
	unsure := answer(503, `{"error":{"code":"OUTCOME_UNKNOWN","message":"m"}}`)
	cut := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	for name, c := range map[string]struct {
		answers []http.HandlerFunc // the last one repeats
		want    int
	}{
		"refused":                 {[]http.HandlerFunc{unavailable}, exitUnavailable},
		"no valid key":            {[]http.HandlerFunc{answer(401, `{"error":{"code":"UNAUTHENTICATED","message":"m"}}`)}, exitDenied},
		"wrong project":           {[]http.HandlerFunc{answer(403, `{"error":{"code":"WRONG_PROJECT","message":"m"}}`)}, exitDenied},
		"not confirmed":           {[]http.HandlerFunc{unsure}, exitUnknown},
		"unsure once":             {[]http.HandlerFunc{unsure, unavailable}, exitUnknown},
		"connection cut":          {[]http.HandlerFunc{cut, unavailable}, exitUnknown},
		"proxy timeout":           {[]http.HandlerFunc{answer(504, "<html>")}, exitUnknown},
		"answer of a proxy":       {[]http.HandlerFunc{answer(200, "<html>"), unavailable}, exitUnknown},
		"answer without release":  {[]http.HandlerFunc{answer(200, "{}"), unavailable}, exitUnknown},
		"found with the same key": {[]http.HandlerFunc{unsure, answer(200, `{"id":"r","status":"succeeded"}`)}, exitDeployed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n, keys := 0, map[string]bool{}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				keys[r.Header.Get("Idempotency-Key")] = true
				h := c.answers[min(n, len(c.answers)-1)]
				n++
				h(w, r)
			}))
			defer srv.Close()
			ca := filepath.Join(t.TempDir(), "ca.crt")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			var errw strings.Builder
			got := request([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, io.Discard, &errw)
			if got != c.want || len(keys) != 1 {
				t.Errorf("exit code %d, want %d, %d idempotency keys: %s", got, c.want, len(keys), errw.String())
			}
		})
	}
}

func TestRefusedBeforeSending(t *testing.T) {
	good := []string{"-server", "https://127.0.0.1:1", "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}
	for name, c := range map[string]struct {
		key  string
		args []string
		want string
	}{
		"no key":          {" ", good, "UCG_TOKEN or UCG_KEY, and an https:// server"},
		"plain http":      {"k", append(slices.Clone(good), "-server", "http://127.0.0.1:1"), "UCG_TOKEN or UCG_KEY, and an https:// server"},
		"extra argument":  {"k", append(slices.Clone(good), "x"), "no extra arguments"},
		"unknown flag":    {"k", append(slices.Clone(good), "-wrong"), "not defined"},
		"artifact by tag": {"k", append(slices.Clone(good), "-artifact", "app:latest"), "ucg:"},
		"no CA file":      {"k", append(slices.Clone(good), "-ca", "gone"), "no such file"},
		"half parameter":  {"k", append(slices.Clone(good), "-param", "a"), "use name=value"},
		"parameter twice": {"k", append(slices.Clone(good), "-param", "a=1", "-param", "a=2"), "given twice"},
	} {
		c0 := os.Getenv("UCG_KEY")
		os.Setenv("UCG_KEY", c.key)
		var errw strings.Builder
		if got := request(c.args, io.Discard, &errw); got != exitUsage || !strings.Contains(errw.String(), c.want) {
			t.Errorf("%s: exit code %d: %s", name, got, errw.String())
		}
		os.Setenv("UCG_KEY", c0)
	}
	var errw strings.Builder
	for _, args := range [][]string{{}, {"digest"}, {"digest", "gone"}, {"release"}} {
		if run(args, io.Discard, &errw) != exitUsage {
			t.Error(args)
		}
	}
	if d := os.Getenv("UCG_NONE"); firstEnv("UCG_NONE", "PATH") != os.Getenv("PATH") || firstEnv("UCG_NONE") != d {
		t.Error("firstEnv")
	}
}

func TestWaiting(t *testing.T) {
	os.Setenv("UCG_KEY", "k")
	const deploying = `{"id":"r","status":"deploying"}`
	for name, c := range map[string]struct {
		reads []string // the answers to GET, the last one repeats; a number is a status
		flags []string
		want  int
		says  string
	}{
		"does not wait":     {nil, []string{"-wait=false"}, 0, ""},
		"waits long enough": {[]string{deploying}, []string{"-timeout", "1ms"}, exitUnknown, "stopped waiting"},
		"short trouble":     {[]string{"503", deploying, `{"id":"r","status":"succeeded"}`}, nil, exitDeployed, ""},
		"key was revoked":   {[]string{"401"}, nil, exitUnknown, "may still be deployed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reads := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				answer := deploying
				if r.Method == "GET" {
					if len(c.reads) == 0 {
						t.Error("asked again")
						return
					}
					answer = c.reads[min(reads, len(c.reads)-1)]
					reads++
				}
				if code, err := strconv.Atoi(answer); err == nil {
					w.WriteHeader(code)
					return
				}
				io.WriteString(w, answer)
			}))
			defer srv.Close()
			ca := filepath.Join(t.TempDir(), "ca.crt")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			var errw strings.Builder
			args := append([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, c.flags...)
			if got := request(args, io.Discard, &errw); got != c.want || !strings.Contains(errw.String(), c.says) {
				t.Errorf("exit code %d, want %d: %s", got, c.want, errw.String())
			}
		})
	}
}

// A clear refusal is final: the client does not try again.
func TestFinalRefusalIsNotRepeated(t *testing.T) {
	os.Setenv("UCG_KEY", "k")
	n := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { n++; w.WriteHeader(403) }))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := request([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, io.Discard, io.Discard); got != exitDenied || n != 1 {
		t.Error(got, n)
	}
}

func TestCommandLine(t *testing.T) {
	t.Parallel()
	os.Setenv("UCG_KEY", "k")
	file := filepath.Join(t.TempDir(), "app")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errw strings.Builder
	if code := run([]string{"digest", file}, &out, &errw); code != 0 || !strings.HasPrefix(out.String(), "sha256:e3b0c442") {
		t.Error(code, out.String(), errw.String())
	}
	// Nobody listens there. That is not a refusal, and nothing was authorized.
	if code := run([]string{"release", "request", "-server", "https://127.0.0.1:1", "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, &out, &errw); code != exitUnavailable {
		t.Error(code, errw.String())
	}
	if code := explain(&apiError{Status: 429}, io.Discard); code != exitUnavailable {
		t.Error("too many requests:", code)
	}
}

// The key goes only to the server in the settings, and only over TLS 1.3.
func TestKeyGoesOnlyToTheServer(t *testing.T) {
	os.Setenv("UCG_KEY", "k")
	other := 0
	start := func(max uint16) int {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/other" {
				other++
				io.WriteString(w, `{"id":"r","status":"succeeded"}`)
				return
			}
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		}))
		srv.TLS = &tls.Config{MaxVersion: max}
		srv.StartTLS()
		defer srv.Close()
		ca := filepath.Join(t.TempDir(), "ca.crt")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		return request([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, io.Discard, io.Discard)
	}
	if code := start(tls.VersionTLS13); code != exitUsage || other != 0 {
		t.Error("followed a redirect:", code, other)
	}
	if code := start(tls.VersionTLS12); code != exitUnavailable {
		t.Error("TLS 1.2:", code)
	}
}

// An identity token asks, and the ticket in the answer reads the result: the token
// may end before the deployment does.
func TestIdentityToken(t *testing.T) {
	t.Setenv("UCG_KEY", "")
	t.Setenv("UCG_TOKEN", " token\n")
	// The token says the run, and Jenkins writes it in another way here.
	for _, n := range []string{"CI_PIPELINE_ID", "GITHUB_RUN_ID"} {
		t.Setenv(n, "")
	}
	t.Setenv("BUILD_TAG", "jenkins-job-1")
	t.Setenv("CI_COMMIT_SHA", "4f2a9c1")
	var got []string
	var run, commit any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.Header.Get("Authorization"))
		if r.Method == "POST" {
			var q map[string]any
			_ = json.NewDecoder(r.Body).Decode(&q)
			run, commit = q["run_id"], q["commit"]
			io.WriteString(w, `{"id":"r","status":"pending","assurance_level":2,"read_token":"ucgr_x"}`)
			return
		}
		io.WriteString(w, `{"id":"r","status":"`+[]string{"deploying", "succeeded"}[min(len(got)-2, 1)]+`"}`)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}
	var out strings.Builder
	if code := request(args, &out, &out); code != exitDeployed || !slices.Equal(got, []string{"POST Bearer token", "GET Bearer ucgr_x", "GET Bearer ucgr_x"}) {
		t.Error(code, got, out.String())
	}
	if strings.Contains(out.String(), "ucgr_") || strings.Contains(out.String(), "token") {
		t.Error("a secret in the log:", out.String())
	}
	if run != "" || commit != "4f2a9c1" {
		t.Error("run and commit:", run, commit)
	}
	if request(append(args, "-run", "7"), io.Discard, io.Discard); run != "7" {
		t.Error("-run was lost:", run)
	}
	// With both, nobody would know which level to expect.
	t.Setenv("UCG_KEY", "k")
	got = nil
	if code := request(args, io.Discard, &out); code != exitUsage || len(got) != 0 {
		t.Error("both were accepted:", code, got)
	}
}

// When the environment needs L3, the job log says why UCG could not confirm the run.
func TestWhyNoLevel3(t *testing.T) {
	needed := 3
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"id":"r","status":"succeeded","assurance_level":2,"cross_check":{"confirmed":false,"detail":"the branch is not protected"},"decision":{"allow":true,"mode":"observe","min_level":%d}}`, needed)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UCG_KEY", "k")
	t.Setenv("UCG_TOKEN", "")
	for _, c := range []struct {
		needed int
		want   string
	}{{3, "no level L3: the branch is not protected\n"}, {2, ""}} {
		needed = c.needed
		var out, errw strings.Builder
		if code := request([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, &out, &errw); code != exitDeployed || errw.String() != c.want {
			t.Errorf("L%d: %d %q", c.needed, code, errw.String())
		}
	}
}

// The job log shows a warning in warn and canary mode. In observe mode only UCG shows the problem.
func TestModeInTheJobLog(t *testing.T) {
	decision := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"id":"r","status":"succeeded","assurance_level":1,"decision":`+decision+`}`)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UCG_KEY", "k")
	t.Setenv("UCG_TOKEN", "")
	for name, c := range map[string]struct{ decision, line, warning string }{
		"warn":       {`{"allow":true,"would_deny":true,"mode":"warn","min_level":2,"reasons":["too low"]}`, "assurance level L1 (needed: L2, mode: warn)\n", "WARNING: enforce mode would block this release: too low\n"},
		"canary":     {`{"allow":true,"would_deny":true,"mode":"canary","min_level":2,"reasons":["too low"]}`, "assurance level L1 (needed: L2, mode: canary)\n", "WARNING: enforce mode would block this release: too low\n"},
		"observe":    {`{"allow":true,"would_deny":true,"mode":"observe","min_level":2,"reasons":["too low"]}`, "assurance level L1\n", ""},
		"enforce":    {`{"allow":true,"mode":"enforce","min_level":1}`, "assurance level L1 (needed: L1, mode: enforce)\n", ""},
		"old server": {`{"allow":true}`, "assurance level L1\n", ""},
	} {
		decision = c.decision
		var out, errw strings.Builder
		code := request([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64)}, &out, &errw)
		if code != exitDeployed || !strings.Contains(out.String(), c.line) || errw.String() != c.warning {
			t.Errorf("%s: %d %q %q", name, code, out.String(), errw.String())
		}
	}
}

// Section 6.5 of the book: 11 while people have not approved, 10 when one of them says no.
func TestWaitingForPeople(t *testing.T) {
	dir := t.TempDir()
	var all sync.WaitGroup
	t.Setenv("UCG_KEY", "k")
	t.Setenv("UCG_TOKEN", "")
	const waiting = "waiting_approval"
	const text = "waiting for approval: release r needs 2 approval(s) in UCG\n"
	for name, c := range map[string]struct {
		states  []string
		code    int
		out, no string
	}{
		"approved":            {[]string{waiting, waiting, "deploying", "succeeded"}, exitDeployed, text + "approved\ndeployed\n", ""},
		"rejected":            {[]string{waiting, "rejected"}, exitDenied, text, "denied: # #why\n"},
		"nobody answers":      {[]string{waiting}, exitWaiting, text, "stopped waiting while the release was waiting_approval"},
		"too late":            {[]string{waiting, "expired"}, exitWaiting, text, "not deployed: # #why\n"},
		"no gateway":          {[]string{"pending", "expired"}, exitUnavailable, "", "not deployed: # #why\n"},
		"approved, then late": {[]string{waiting, "pending", "expired"}, exitUnavailable, text + "approved\n", "not deployed: # #why\n"},
		"approved, then slow": {[]string{waiting, "pending"}, exitUnknown, text + "approved\n", "stopped waiting while the release was pending"},
	} {
		all.Add(1)
		go func() { // each case waits some seconds
			defer all.Done()
			states := c.states
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, `{"id":"r","status":"`+states[0]+`","reason":"##why","decision":{"allow":true,"approvals":2}}`)
				if len(states) > 1 {
					states = states[1:]
				}
			}))
			defer srv.Close()
			ca := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
				t.Error(err)
				return
			}
			var out, errw strings.Builder
			code := request([]string{"-server", srv.URL, "-ca", ca, "-project", "p", "-environment", "e", "-artifact", "file:a@sha256:" + strings.Repeat("a", 64), "-timeout", "2500ms"}, &out, &errw)
			if code != c.code || !strings.HasSuffix(out.String(), c.out) || !strings.HasPrefix(errw.String(), c.no) || c.no == "" && errw.String() != "" {
				t.Errorf("%s: %d %q %q", name, code, out.String(), errw.String())
			}
		}()
	}
	all.Wait()
}

// Azure Pipelines and GitHub run "##vso[...]" and "##[...]" also in the middle of a line. A
// person writes a part of the reason.
func TestReasonIsNoCommandForTheCISystem(t *testing.T) {
	for in, want := range map[string]string{"a ##vso[task.x]b": "a # #vso[task.x]b", "####[x": "# # # #[x", "issue #5": "issue #5", "": ""} {
		if got := harmless(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
