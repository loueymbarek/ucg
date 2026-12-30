//go:build unix

package server

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	"guardian/web"
)

// The rules for the browser: only files of this server, no text that becomes a program or a part of the page, and
// no other website around the pages. React needs no exception.
const appRules = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

type asset struct {
	kind, tag string
	content   []byte
}

var (
	appPage = read("index.html", "text/html; charset=utf-8")
	// Only these files have an address.
	assets = map[string]asset{
		"app.js":   read("app.js", "text/javascript; charset=utf-8"),
		"app.css":  read("app.css", "text/css; charset=utf-8"),
		"icon.svg": read("icon.svg", "image/svg+xml"),
	}
)

func read(name, kind string) asset {
	b, err := web.Files.ReadFile("dist/" + name)
	if err != nil {
		panic(err) // the program was built without its pages
	}
	return asset{kind, fmt.Sprintf(`"%x"`, sha256.Sum256(b)), b}
}

func (s *Server) app(w http.ResponseWriter, code int) {
	h := w.Header()
	h.Set("Content-Type", appPage.kind)
	h.Set("Content-Security-Policy", appRules)
	h.Set("X-Frame-Options", "DENY") // for old browsers
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(code)
	_, _ = w.Write(appPage.content)
}

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	a, there := assets[r.PathValue("file")]
	if !there {
		show(w, 404, page{Title: "Not found", Text: "There is nothing at this address."})
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.kind)
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-cache") // the browser asks each time whether it has the newest
	h.Set("ETag", a.tag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.content))
}
