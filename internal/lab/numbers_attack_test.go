//go:build unix

package lab

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

var attackNumber = regexp.MustCompile(`"correlation_id":"([0-9a-f]{32})"`)

// A client cannot choose a number or forge a line of the log.
func TestAttackNumbersAndLogLines(t *testing.T) {
	l, _ := build(t)
	out := &bytes.Buffer{}
	before := log.Writer()
	log.SetOutput(&lockedWriter{w: out})
	defer log.SetOutput(before)
	l.Log = slog.Default() // as the program does it
	restartServer(t, l)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.Pool}}}
	const forged = "0a%0aWARN%20error%20answer%20correlation_id=ffff%0d%1b[2J"
	seen := map[string]bool{}
	for _, x := range []struct{ method, path, body string }{
		{"GET", "/api/v1/release-requests/" + forged, ""},
		{"GET", "/api/v1/release-requests/" + forged, ""},
		{"HEAD", "/api/v1/release-requests/" + forged, ""},
		{"BOGUS", "/api/v1/release-requests/" + forged, ""},
		{"GET", "/" + forged, ""},
		{"POST", "/api/v1/release-requests", `{"a\nWARN forged":1}`},
		{"GET", "/api/v1/gateways/" + forged + "/grants", ""},
		{"GET", "/auth/login/" + forged, ""},
		{"GET", "/auth/callback/" + forged, ""},
		{"POST", "/auth/logout", ""},
		{"GET", "/api/v1/me", ""},
		{"GET", "/api/v1/members", ""},
		{"GET", "/", ""},
	} {
		req, err := http.NewRequest(x.method, l.Web.URL+x.path, strings.NewReader(x.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+l.Key)
		req.Header.Set("X-Correlation-ID", strings.Repeat("f", 32))
		req.Header.Set("Correlation_id", strings.Repeat("f", 32))
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if m := attackNumber.FindSubmatch(b); m != nil {
			n := string(m[1])
			if seen[n] || n == strings.Repeat("f", 32) || !strings.Contains(out.String(), n) {
				t.Error("bad number", x.method, x.path, n)
			}
			seen[n] = true
		}
		t.Log(x.method, x.path[:min(len(x.path), 30)], res.StatusCode, attackNumber.Match(b), strings.Contains(string(b), "Reference:"), res.Header.Get("Cache-Control"))
	}
	stamp := regexp.MustCompile(`^\d{4}/\d\d/\d\d `)
	for line := range strings.Lines(out.String()) {
		if !stamp.MatchString(line) || strings.ContainsAny(line, "\x1b\r") {
			t.Errorf("forged line %q", line)
		}
	}
}

// Too large bodies still close the connection through the wrapper.
func TestAttackWrapperTooLarge(t *testing.T) {
	l, _ := build(t)
	// The comparison with the contract hides that the connection is closed, so
	// this asks twice.
	for name, h := range map[string]http.Handler{"plain": l.Server, "contract": wrap(l.Server)} {
		s := httptest.NewTLSServer(h)
		defer s.Close()
		req, err := http.NewRequest("POST", s.URL+"/api/v1/release-requests", strings.NewReader(strings.Repeat("a", 200<<10)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+l.Key)
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 413 || name == "plain" && !res.Close {
			t.Error(name, res.StatusCode, "close", res.Close)
		}
	}
}

// A gateway that repeats a refused report is recorded once, also after a
// restart, although each answer has a new number.
func TestAttackRepeatedRefusalOnce(t *testing.T) {
	l, _ := build(t)
	send := func() {
		t.Helper()
		r, err := l.Client.HTTP.Post(l.Web.URL+"/api/v1/gateways/gw-a/results", "application/json", strings.NewReader(`{"request_id":"rel_x","grant_id":"gr_x","state":"SUCCEEDED"}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 404 {
			t.Error(r.StatusCode)
		}
	}
	for range 3 {
		send()
	}
	restartServer(t, l)
	send()
	n := 0
	for _, e := range audit(t, l, "lab-org", "") {
		if e.Action == "report refused" {
			n++
			if !strings.Contains(e.Detail, "error number ") {
				t.Error(e.Detail)
			}
		}
	}
	if n != 1 {
		t.Error("recorded", n, "times")
	}
}

// The number of a recorded refusal is in the audit record: a ledger rollback too.
func TestAttackRollbackNumber(t *testing.T) {
	l, _ := build(t)
	var body []byte
	for _, seq := range []string{"5", "1"} {
		req, err := http.NewRequest("GET", l.Web.URL+"/api/v1/gateways/gw-a/grants", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("UCG-Ledger-Epoch", "e")
		req.Header.Set("UCG-Ledger-Seq", seq)
		req.Header.Set("UCG-Ledger-Head", strings.Repeat("a", 64))
		res, err := l.Client.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(res.Body)
		res.Body.Close()
	}
	m := attackNumber.FindSubmatch(body)
	if m == nil {
		t.Fatal(string(body))
	}
	n := 0
	for _, e := range audit(t, l, "lab-org", "") {
		if e.Action == "refused" && strings.Contains(e.Detail, "back in time") {
			n++
			if !strings.Contains(e.Detail, string(m[1])) {
				t.Error("no error number in the record:", e.Detail)
			}
		}
	}
	if n != 1 {
		t.Error(n, "records")
	}
}

// Every weak environment is warned about at the start.
func TestAttackWarningsAtStart(t *testing.T) {
	l, _ := build(t)
	out := &bytes.Buffer{}
	l.Log = slog.New(slog.NewTextHandler(&lockedWriter{w: out}, nil))
	restartServer(t, l)
	for _, org := range []string{"lab-org", "client-b"} {
		for _, env := range []string{"production", "sensitive", "trial", "other-site"} {
			if !strings.Contains(out.String(), "organisation="+org+` environment="`+env+": ") {
				t.Error("no warning", org, env)
			}
		}
	}
}
