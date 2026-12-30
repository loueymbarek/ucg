package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	perPage     = 100
	maxAnswer   = 8 << 20
	maxProblem  = 64 << 10
	maxText     = 255 // like in GitLab
	tries       = 3
	longestWait = time.Minute // when the CI system asks to come back later
)

// api asks a CI system through its REST API.
type api struct {
	base  string
	token Token
	sign  func(http.Header, Token) // puts the token into a request
	http  *http.Client
	pause func(context.Context, time.Duration) error // replaced by tests
	may   func() error                               // see New
	// problem can say what an answer means that is no success, and how long to wait; nil leaves it to once.
	problem func(code int, h http.Header, body []byte) (time.Duration, error)
}

func newAPI(base string, token Token, sign func(http.Header, Token), roots *x509.CertPool, may func() error) api {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	t.MaxResponseHeaderBytes = 64 << 10
	return api{base: base, token: token, sign: sign, pause: pause, may: may,
		// An address in an answer is never followed: the token must not go there.
		http: &http.Client{Timeout: 20 * time.Second, Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// get reads one answer. An error never has the token, or a text of the CI system.
func (g *api) get(ctx context.Context, path string, q url.Values, into any) (http.Header, error) {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return g.ask(ctx, http.MethodGet, path, nil, into)
}

func (g *api) ask(ctx context.Context, method, path string, body []byte, into any) (http.Header, error) {
	for try := 1; ; try++ {
		head, wait, err := g.once(ctx, method, path, body, into)
		if err == nil || wait == 0 || try == tries {
			return head, err
		}
		if wait > longestWait {
			return nil, err
		}
		if stopped := g.pause(ctx, wait); stopped != nil {
			return nil, stopped
		}
	}
}

// once returns how long to wait before another try, or 0 when that does not help.
func (g *api) once(ctx context.Context, method, path string, send []byte, into any) (http.Header, time.Duration, error) {
	if err := g.may(); err != nil {
		return nil, 0, err
	}
	r, err := http.NewRequestWithContext(ctx, method, g.base+path, bytes.NewReader(send))
	if err != nil {
		return nil, 0, ErrAnswer
	}
	g.sign(r.Header, g.token)
	r.Header.Set("User-Agent", "ucg")
	res, err := g.http.Do(r)
	if err != nil {
		var cert *tls.CertificateVerificationError
		switch {
		case ctx.Err() != nil:
			return nil, 0, ctx.Err()
		case errors.As(err, &cert):
			return nil, 0, ErrCertificate
		}
		return nil, time.Second, ErrUnreachable
	}
	defer res.Body.Close()
	code := res.StatusCode
	if g.problem != nil && code >= 400 && code < 500 {
		text, _ := io.ReadAll(io.LimitReader(res.Body, maxProblem))
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if wait, err := g.problem(code, res.Header, text); err != nil {
			return nil, wait, err
		}
	}
	switch {
	case code == http.StatusOK && method == http.MethodGet, code == http.StatusCreated && method == http.MethodPost:
	case code == http.StatusUnauthorized:
		return nil, 0, ErrToken
	case code == http.StatusForbidden:
		return nil, 0, ErrForbidden
	case code == http.StatusNotFound:
		return nil, 0, ErrNotFound
	case code == http.StatusTooManyRequests:
		wait := retryAfter(res.Header)
		if wait == 0 {
			wait = 10 * time.Second
		}
		return nil, wait, ErrBusy
	case code >= 500:
		return nil, time.Second, ErrUnreachable
	default: // also a redirect
		return nil, 0, ErrAnswer
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if err != nil {
		return nil, time.Second, ErrUnreachable
	}
	// "null" is no empty list. An answer that repeats the token would bring it into the database.
	if len(body) > maxAnswer || bytes.Equal(bytes.TrimSpace(body), []byte("null")) || repeats(body, g.token.Reveal()) || json.Unmarshal(body, into) != nil {
		return nil, 0, ErrAnswer
	}
	return res.Header, 0, nil
}

// repeats reports whether an answer has a secret, as it is or with the escapes of JSON.
func repeats(body []byte, secret string) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	for {
		t, err := d.Token()
		if err != nil { // the end, or no JSON, which nobody will use
			return false
		}
		if s, ok := t.(string); ok && strings.Contains(s, secret) {
			return true
		}
	}
}

// retryAfter returns how long the CI system asks to wait, or 0.
func retryAfter(h http.Header) time.Duration {
	seconds, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || seconds < 1 || seconds > 1e6 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// pageNumber reads the page of a list that has numbers for them.
func pageNumber(page string) (int, error) {
	if page == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(page)
	if err != nil || n < 1 {
		return 0, ErrAnswer
	}
	return n, nil
}

var number = regexp.MustCompile(`\A[1-9][0-9]{0,18}\z`)

func text(id int64) string {
	if id < 1 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// few is a list in an answer. More than a page is refused before it needs memory: a small text can
// describe millions of empty things.
type few[T any] []T

func (l *few[T]) UnmarshalJSON(b []byte) error {
	*l = nil
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t == nil {
		return err
	} else if t != json.Delim('[') {
		return ErrAnswer
	}
	for d.More() {
		var x T
		if len(*l) == perPage {
			return ErrAnswer
		}
		if err := d.Decode(&x); err != nil {
			return err
		}
		*l = append(*l, x)
	}
	return nil
}

// date leaves out a time that JSON or a person could not use.
func date(t time.Time) time.Time {
	if t = t.UTC(); t.Year() < 1970 || t.Year() > 9998 {
		return time.Time{}
	}
	return t
}

// clean makes a text of the CI system short and harmless to print.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if r := []rune(s); len(r) > maxText {
		return string(r[:maxText]) + "..."
	}
	return s
}
