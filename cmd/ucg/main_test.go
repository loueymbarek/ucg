package main

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
		"not confirmed":           {[]http.HandlerFunc{unsure}, exitUnknown},
		"unsure once":             {[]http.HandlerFunc{unsure, unavailable}, exitUnknown},
		"connection cut":          {[]http.HandlerFunc{cut, unavailable}, exitUnknown},
		"proxy timeout":           {[]http.HandlerFunc{answer(504, "<html>")}, exitUnknown},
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
