//go:build unix

package lab

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The pages come with strict rules for the browser, whoever asks, and nothing of a person is in them.
func TestWebPages(t *testing.T) {
	s := newStaff(t)
	stranger := newBrowser(t, s.Lab)
	page := func(b *browser, path string) (int, string, http.Header) {
		code, body, res := b.do(http.NewRequest("GET", s.Web.URL+path, nil))
		return code, body, res.Header
	}
	code, empty, h := page(stranger, "/")
	if code != 401 {
		t.Error(code)
	}
	code, full, _ := page(s.who["all tenant-owner"], "/")
	if code != 200 || full != empty || strings.Contains(full, "tenant") {
		t.Error("the page depends on the person:", code, full)
	}
	for name, want := range map[string]string{
		"Content-Security-Policy":      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Referrer-Policy":              "same-origin",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Cache-Control":                "no-store",
		"Content-Type":                 "text/html; charset=utf-8",
	} {
		if h.Get(name) != want {
			t.Errorf("%s: %q", name, h.Get(name))
		}
	}
	// Nothing in the page is a program or a style itself, and everything comes from this server.
	if regexp.MustCompile(`(?i)<script(?: [^>]*)?>[^<]|<style|\son[a-z]+=|style=|https?:|//`).MatchString(empty) {
		t.Error(empty)
	}
	files := regexp.MustCompile(`(?:src|href)="(/[^"]*)"`).FindAllStringSubmatch(empty, -1)
	if len(files) != 3 {
		t.Fatal(files)
	}
	for _, f := range files {
		code, body, h := page(stranger, f[1])
		if want := map[string]string{"js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8", "svg": "image/svg+xml"}[f[1][strings.LastIndex(f[1], ".")+1:]]; code != 200 || len(body) < 100 || h.Get("Content-Type") != want {
			t.Error(f[1], code, h)
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cross-Origin-Resource-Policy") != "same-origin" || h.Get("Content-Security-Policy") != "default-src 'none'" || h.Get("Cache-Control") != "no-cache" {
			t.Error(f[1], h)
		}
		// The browser asks again each time, and gets the file only when it is another one.
		r, err := http.NewRequest("GET", s.Web.URL+f[1], nil)
		r.Header.Set("If-None-Match", h.Get("ETag"))
		if code, body, _ := stranger.do(r, err); code != 304 || body != "" {
			t.Error(f[1], code, len(body))
		}
	}
	for _, path := range []string{"/assets/", "/assets/index.html", "/assets/x.js", "/assets/..%2Fweb.go", "/assets/..%2f..%2fserver.json", "/assets/app.js%00", "/assets/dist/app.js"} {
		if code, body, _ := page(stranger, path); code != 404 || strings.Contains(body, "package") {
			t.Error(path, code, body)
		}
	}
}
