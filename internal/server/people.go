//go:build unix

package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"guardian/internal/connector"
	"guardian/internal/roles"
	"guardian/internal/signin"
	"guardian/internal/store"
)

const (
	sessionLife = 8 * time.Hour    // a session never lasts longer
	sessionIdle = 30 * time.Minute // without use
	flowLife    = 10 * time.Minute // from the button to the answer of the provider
	maxFlows    = 100_000          // answers that are remembered for an organisation, so that each works once

	// Browsers accept a cookie with this start only over https, from this exact
	// address and for all of it. Another machine of the domain cannot set it.
	sessionCookie = "__Host-ucg_session"
	flowCookie    = "__Host-ucg_flow"

	signInRefused = "SIGN-IN REFUSED: nobody can sign in for this organisation"
)

// Me is what a signed-in person sees.
type Me struct {
	Organisation string    `json:"organisation"`
	Issuer       string    `json:"issuer"`
	Subject      string    `json:"subject"`
	Name         string    `json:"name,omitempty"`
	SignedIn     time.Time `json:"signed_in_at"`
	Ends         time.Time `json:"session_ends_at"` // earlier without use
	roles.Grant            // empty without a role
}

// flow is a sign-in that began. The browser keeps it, encrypted.
type flow struct {
	signin.Flow
	Organisation string    `json:"o"`
	Began        time.Time `json:"t"`
}

// flows protects sign-ins that began. The key is new at each start.
type flows struct {
	aead cipher.AEAD
	mu   sync.Mutex
	used map[string]map[string]time.Time // for each organisation, the state of sign-ins that had their answer
}

func newFlows() (*flows, error) {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return &flows{aead: aead, used: map[string]map[string]time.Time{}}, err
}

func (f *flows) seal(v flow) (string, error) {
	b, err := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(f.aead.Seal(nil, nil, b, []byte(flowCookie))), err
}

func (f *flows) open(s string, now time.Time) (v flow, ok bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return v, false
	}
	if b, err = f.aead.Open(nil, nil, b, []byte(flowCookie)); err != nil || json.Unmarshal(b, &v) != nil {
		return v, false
	}
	return v, !now.Before(v.Began) && now.Before(v.Began.Add(flowLife))
}

// once reports whether this is the first answer to a sign-in.
func (f *flows) once(v flow, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	used := f.used[v.Organisation]
	if used == nil {
		used = map[string]time.Time{}
		f.used[v.Organisation] = used
	}
	if _, there := used[v.State]; there {
		return false
	}
	if len(used) >= maxFlows {
		for s, began := range used {
			if !now.Before(began.Add(flowLife)) {
				delete(used, s)
			}
		}
		if len(used) >= maxFlows {
			return false
		}
	}
	used[v.State] = v.Began
	return true
}

// signIn prepares the identity providers. An organisation without a usable one
// continues to release; only its people cannot sign in.
func (s *Server) signIn(cfg Config) (err error) {
	if s.flows, err = newFlows(); err != nil {
		return err
	}
	registered := map[string][]*organisation{}
	for _, o := range s.organisations {
		if o.SignIn != nil {
			r := o.SignIn.Registration()
			registered[r] = append(registered[r], o)
		}
	}
	for name, o := range s.organisations {
		err := o.SignInProblem
		if o.SignIn != nil && err == nil {
			// The provider says which organisation a person belongs to.
			if len(registered[o.SignIn.Registration()]) > 1 {
				err = errors.New("another organisation uses the same client ID at the same identity provider")
			} else if u, bad := url.Parse(cfg.Address); bad != nil || u.Host == "" || cfg.Address != "https://"+u.Host {
				err = errors.New("\"public_address\" in server.json must look like https://ucg.example.tn:8443")
			} else {
				o.provider, err = signin.New(*o.SignIn, cfg.Address+"/auth/callback/"+name, cfg.Now)
			}
		}
		if err != nil {
			cfg.Log.Error(signInRefused, "organisation", name, "error", err)
		} else if o.provider != nil && len(o.SignIn.ACR) == 0 && len(o.SignIn.AMR) == 0 {
			cfg.Log.Warn("sign-in.json has no acr_values or amr_values: UCG does not check that people use a second factor", "organisation", name)
		}
	}
	s.handle("GET /{$}", s.home)
	s.handle("GET /auth/login/{organisation}", s.login)
	s.handle("GET /auth/callback/{organisation}", s.callback)
	s.handle("POST /auth/logout", s.logout)
	s.handle("GET /api/v1/me", s.me)
	s.handle("GET /api/v1/release-requests", s.listReleases)
	s.handle("POST /api/v1/release-requests/{id}/approvals", s.answer)
	s.handle("GET /api/v1/audit", s.listEvents)
	s.handle("GET /api/v1/members", s.listMembers)
	s.handle("PUT /api/v1/members/{subject}", s.setMember)
	s.handle("DELETE /api/v1/members/{subject}", s.removeMember)
	s.handle("GET /api/v1/integrations", s.listConnections)
	s.handle("POST /api/v1/integrations", s.addConnection)
	s.handle("PUT /api/v1/integrations/{id}/token", s.replaceToken)
	s.handle("DELETE /api/v1/integrations/{id}", s.removeConnection)
	s.handle("POST /api/v1/integrations/{id}/sync", s.syncNow)
	s.handle("POST /api/v1/integrations/{id}/webhook", s.newWebhook)
	s.handle("DELETE /api/v1/integrations/{id}/webhook", s.removeWebhook)
	s.handle("GET /api/v1/integrations/{id}/messages", s.listMessages)
	s.handle("POST "+messagesPath+"gitlab/{id}", s.receive(connector.GitLab))
	s.handle("POST "+messagesPath+"github/{id}", s.receive(connector.GitHub))
	s.handle("GET /api/v1/integrations/{id}/repositories", s.listRepositories)
	s.handle("GET /api/v1/integrations/{id}/repositories/{repository}", s.readRepository)
	s.handle("GET /api/v1/integrations/{id}/repositories/{repository}/runs", s.listRuns)
	s.handle("GET /api/v1/capabilities", s.capabilities)
	return nil
}

func setCookie(w http.ResponseWriter, name, value string, age time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(age.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// cookie returns a value only when the browser sent exactly one.
func cookie(r *http.Request, name string) string {
	if list := r.CookiesNamed(name); len(list) == 1 {
		return list[0].Value
	}
	return ""
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	o := s.organisations[r.PathValue("organisation")]
	if o == nil || o.provider == nil {
		show(w, 404, page{Title: "Not found", Text: "There is no sign-in at this address."})
		return
	}
	if o.Store == nil {
		s.log(r.Context(), o, "cannot sign in", store.ErrCorrupt)
		s.noSignIn(w)
		return
	}
	f := flow{Flow: signin.Flow{State: rand.Text(), Nonce: rand.Text(), Verifier: rand.Text() + rand.Text()}, Organisation: o.name, Began: s.now()}
	target, err := o.provider.Begin(f.Flow)
	var sealed string
	if err == nil {
		sealed, err = s.flows.seal(f)
	}
	if err != nil {
		s.log(r.Context(), o, "cannot sign in", err)
		s.noSignIn(w)
		return
	}
	setCookie(w, flowCookie, sealed, flowLife)
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) noSignIn(w http.ResponseWriter) {
	show(w, 503, page{Title: "Sign-in is not possible now", Text: "Try again later, or ask your administrator. Releases are not affected."})
}

func (s *Server) notSignedIn(w http.ResponseWriter, why string) {
	show(w, 403, page{Title: "You are not signed in", Text: why + ". Start again from the sign-in address of your organisation."})
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	f, ok := s.flows.open(cookie(r, flowCookie), s.now())
	setCookie(w, flowCookie, "", 0)
	o := s.organisations[f.Organisation]
	if !ok || o == nil || o.provider == nil || o.Store == nil {
		s.cfg.Log.Warn("sign-in refused: it did not begin in this browser, or it took too long", "correlation_id", number(r.Context()))
		s.notSignedIn(w, "This sign-in did not begin in this browser, or it took too long")
		return
	}
	// Each provider sends people to its own address. An answer at another one was
	// made by a provider that is not the one where this sign-in began.
	if r.PathValue("organisation") != o.name {
		s.cfg.Log.Warn("sign-in refused: the answer came to the address of another organisation", "organisation", o.name, "correlation_id", number(r.Context()))
		s.notSignedIn(w, "The answer does not belong to this sign-in")
		return
	}
	refuse := func(why, subject string) {
		s.cfg.Log.Warn("sign-in refused", "organisation", o.name, "person", subject, "reason", why, "correlation_id", number(r.Context()))
		if err := o.Store.AddRefusal(r.Context(), store.Refusal{Issuer: o.SignIn.Issuer, Person: subject, Detail: why, Number: number(r.Context())}); err != nil {
			s.log(r.Context(), o, "cannot record a refused sign-in", err)
		}
		s.notSignedIn(w, "The sign-in was refused: "+why)
	}
	answer, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		refuse("the answer was not understood", "")
		return
	}
	if !s.flows.once(f, s.now()) {
		// Only in the log: anybody can repeat an answer without end.
		s.cfg.Log.Warn("sign-in refused: this answer was already used, or there are too many sign-ins now", "organisation", o.name, "correlation_id", number(r.Context()))
		s.notSignedIn(w, "This answer was already used, or there are too many sign-ins now")
		return
	}
	who, err := o.provider.Finish(r.Context(), f.Flow, answer)
	var no *signin.Refused
	switch {
	case errors.As(err, &no):
		refuse(no.Reason, no.Subject)
		return
	case err != nil:
		s.log(r.Context(), o, "cannot sign in", err)
		s.noSignIn(w)
		return
	}
	// The browser forgets its old cookie now, so nobody could sign that session out.
	old, before, err := s.session(r)
	if err == nil {
		err = before.Store.EndSession(r.Context(), old)
	}
	if err != nil && !errors.Is(err, errNobody) && !errors.Is(err, store.ErrNotFound) &&
		!errors.Is(err, errRecords) && !errors.Is(err, store.ErrCorrupt) { // such a session is useless anyway
		s.log(r.Context(), o, "cannot end the session before", err)
		s.noSignIn(w)
		return
	}
	value, now := o.name+"."+rand.Text(), s.now()
	err = o.Store.AddSession(r.Context(), store.Session{Hash: hashCookie(value), Issuer: who.Issuer, Subject: who.Subject, Name: who.Name, Created: now}, now.Add(-sessionLife), now.Add(-sessionIdle))
	if err != nil {
		// Without its audit event there is no session.
		s.log(r.Context(), o, "cannot record a sign-in", err)
		s.noSignIn(w)
		return
	}
	setCookie(w, sessionCookie, value, sessionLife)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func hashCookie(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

var (
	cookieForm = regexp.MustCompile(`\A[a-z0-9-]{1,63}\.[A-Z2-7]{26}\z`)
	otherSites = http.NewCrossOriginProtection()

	errNobody  = errors.New("nobody is signed in")
	errRecords = errors.New("the records of this organisation cannot be used now")
	errWebsite = errors.New("this request was sent by another website")
)

// session returns the session of a request and its organisation, also when nobody
// can sign in there now. A request that can change something is refused when
// another website sent it.
func (s *Server) session(r *http.Request) (store.Session, *organisation, error) {
	// First of all: browsers often leave the cookie out of such a request.
	if otherSites.Check(r) != nil {
		return store.Session{}, nil, errWebsite
	}
	value := cookie(r, sessionCookie)
	if !cookieForm.MatchString(value) {
		return store.Session{}, nil, errNobody
	}
	name, _, _ := strings.Cut(value, ".")
	o := s.organisations[name]
	if o == nil || o.Store == nil {
		return store.Session{}, nil, errRecords
	}
	now := s.now()
	who, err := o.Store.Session(r.Context(), hashCookie(value), now.Add(-sessionLife), now.Add(-sessionIdle), now)
	if errors.Is(err, store.ErrNotFound) {
		return store.Session{}, nil, errNobody
	}
	if err != nil {
		s.log(r.Context(), o, "cannot check who is signed in", err)
	}
	return who, o, err
}

// person returns who is signed in, and the organisation of that person. Every
// request that uses the session cookie comes through here, except the sign-out.
func (s *Server) person(r *http.Request) (store.Session, *organisation, error) {
	who, o, err := s.session(r)
	// The organisation can have another provider now, or none.
	if errors.Is(err, errRecords) || err == nil && (o.provider == nil || who.Issuer != o.SignIn.Issuer) {
		return store.Session{}, nil, errNobody
	}
	return who, o, err
}

// role returns who is signed in and their role, which can be empty.
func (s *Server) role(r *http.Request) (store.Session, *organisation, roles.Grant, error) {
	// Another website may lead a person to a page. But it could use a GET of the API
	// to fill the audit record with refusals of this person.
	if site := r.Header.Get("Sec-Fetch-Site"); strings.HasPrefix(r.URL.Path, "/api/") && site != "" && site != "same-origin" && site != "none" {
		return store.Session{}, nil, roles.Grant{}, errWebsite
	}
	who, o, err := s.person(r)
	if err != nil {
		return who, o, roles.Grant{}, err
	}
	m, err := o.Store.Member(r.Context(), who.Issuer, who.Subject)
	if errors.Is(err, store.ErrNotFound) {
		return who, o, roles.Grant{}, nil
	}
	if err != nil {
		s.log(r.Context(), o, "cannot read a role", err)
	}
	return who, o, m.Grant, err
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	who, o, g, err := s.role(r)
	switch {
	case errors.Is(err, errNobody):
		fail(w, 401, "UNAUTHENTICATED", "sign in first")
	case errors.Is(err, errWebsite):
		fail(w, 403, "OTHER_WEBSITE", "another website sent this request")
	case err != nil:
		fail(w, 503, "UNAVAILABLE", "UCG cannot check who is signed in now")
	default:
		reply(w, 200, Me{o.name, who.Issuer, who.Subject, who.Name, who.Created, who.Created.Add(sessionLife), g})
	}
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	who, o, g, err := s.role(r)
	switch {
	case errors.Is(err, errNobody):
		show(w, 401, page{Title: "You are not signed in", Text: "Open the sign-in address of your organisation. Your administrator knows it."})
	case err != nil:
		s.noSignIn(w)
	default:
		role := string(g.Role)
		if role == "" {
			role = "none. Give your ID to an owner of your organisation"
		}
		show(w, 200, page{Title: "You are signed in", Text: who.Name + ", organisation " + o.name, Person: who.Subject, Role: role})
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	who, o, err := s.session(r)
	if err == nil {
		if err = o.Store.EndSession(r.Context(), who); errors.Is(err, store.ErrNotFound) {
			err = errNobody // signed out in another window
		} else if err != nil {
			s.log(r.Context(), o, "cannot sign out", err)
		}
	}
	switch {
	case errors.Is(err, errWebsite):
		show(w, 403, page{Title: "Refused", Text: "Another website sent this request. You are still signed in."})
	case err != nil && !errors.Is(err, errNobody):
		show(w, 503, page{Title: "You may still be signed in", Text: "UCG could not save the sign-out. Try again."})
	default:
		setCookie(w, sessionCookie, "", 0)
		show(w, 200, page{Title: "You are signed out of UCG", Text: "You may still be signed in at your identity provider."})
	}
}

type page struct {
	Title, Text string
	Person      string // signed in: the ID, the role and a button to sign out
	Role        string
	ID          string
}

var pages = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{{.Title}} - UCG</title></head>
<body><h1>{{.Title}}</h1><p>{{.Text}}</p>
{{if .Person}}<p>Your ID: {{.Person}}</p><p>Your role: {{.Role}}</p>
<form method="post" action="/auth/logout"><button>Sign out</button></form>{{end}}{{if .ID}}<p>Reference: {{.ID}}</p>{{end}}</body></html>
`))

func show(w http.ResponseWriter, code int, p page) {
	if a, ok := w.(*answer); ok && code >= 400 && code != 401 {
		p.ID = a.number
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(code)
	_ = pages.Execute(w, p)
}
