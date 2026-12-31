//go:build unix

// Package server receives release requests, applies the policy and signs grants.
// It has no access to production credentials.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"guardian/internal/artifact"
	"guardian/internal/connector"
	"guardian/internal/grant"
	"guardian/internal/ids"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/signin"
	"guardian/internal/store"
)

// Refused is written to the log for an organisation with damaged records.
const Refused = "ORGANISATION REFUSED: its records are damaged. The others continue"

// PolicyRefused is written to the log for an organisation without a valid policy.
const PolicyRefused = "POLICY REFUSED: every request of this organisation is refused. The others continue"

// What pipelines and gateways send and receive.
type (
	ReleaseRequest = store.ReleaseRequest
	Release        = store.Release
	Result         = store.Result
)

const (
	resultWait    = 2 * time.Hour       // after this, a missing result is shown as unknown
	turnWait      = 5 * time.Second     // how long a request waits for the ones before it
	policyWarning = 14 * 24 * time.Hour // how long before its end the log warns
	maxBody       = 64 << 10
	maxUnfinished = 20      // releases of one key that wait, or whose grant is still valid
	maxNew        = 100     // releases that one answer to a gateway changes
	maxAnswer     = 8 << 20 // grants in one answer; the gateway reads 16 MiB at most
)

// Organisation is what the server needs to decide for one organisation.
type Organisation struct {
	Rules      *policy.Rules
	Problem    error              // why there are no Rules: every request is refused
	Engine     policy.Engine      // defaults to Rules
	SigningKey ed25519.PrivateKey // each organisation has its own
	Store      store.Store        // nil when the records are damaged: every request is refused

	Tokens *connector.Box // for connections; nil: no token can be saved or used

	SignIn        *signin.Config // nil: no person can sign in
	SignInProblem error          // why SignIn cannot be used
}

// Config wires a server.
type Config struct {
	Organisations map[string]Organisation
	Keys          KeyFile
	Address       string // https://... of this server, for people
	Log           *slog.Logger
	Now           func() time.Time
	Connector     Connect // replaced by tests; nil: connector.New
}

// Connect makes the connector of a connection, like connector.New.
type Connect func(connector.Kind, string, connector.Token, *x509.CertPool, func() error) connector.Connector

// organisation is found only with a verified key or certificate. Everything that
// belongs to an organisation is reached through it.
type organisation struct {
	Organisation
	name     string
	provider *signin.Provider // nil: no person can sign in

	// A decision and the change that follows it belong together, so only one
	// request at a time decides. The channel holds one value while one does.
	turn chan struct{}

	asking map[string]*places // by CI system: see cross.go
}

// Server is an http.Handler.
type Server struct {
	cfg           Config
	mux           *http.ServeMux
	routes        []string
	organisations map[string]*organisation
	wait          time.Duration
	flows         *flows
	trusted       map[string]trusted // by issuer and audience
	syncs         *syncs
	rechecks      rechecks
	inbox         *inbox
	recorded      sync.Map // key ID to the PipelineKey that the audit record has
}

// New returns a ready server.
func New(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Connector == nil {
		cfg.Connector = connector.New
	}
	if len(cfg.Organisations) == 0 {
		return nil, errors.New("server: at least one organisation is required")
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), organisations: map[string]*organisation{}, trusted: map[string]trusted{}, wait: turnWait, syncs: newSyncs(), inbox: newInbox(), rechecks: rechecks{list: map[string]*recheck{}}}
	keys, grantKeys := map[string]string{}, map[string]bool{}
	for _, o := range cfg.Organisations {
		if len(o.SigningKey) == ed25519.PrivateKeySize {
			grantKeys[grant.KeyID(o.SigningKey.Public().(ed25519.PublicKey))] = true
		}
	}
	for name, o := range cfg.Organisations {
		if (o.Rules == nil) == (o.Problem == nil) || !ids.ValidName(name) || len(o.SigningKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("server: organisation %q needs a valid name, a policy or a reason why it has none, and a signing key", name)
		}
		if other, used := keys[string(o.SigningKey)]; used {
			return nil, fmt.Errorf("server: organisations %s and %s have the same signing key", name, other)
		}
		keys[string(o.SigningKey)] = name
		if o.Rules != nil && grantKeys[o.Rules.Signer] {
			o.Rules, o.Problem = nil, errors.New("the policy is signed with a key for grants; it needs a key that is not on the server")
		}
		var systems map[string]trusted
		if o.Rules != nil {
			var err error
			if systems, err = s.systems(o.Rules); err != nil {
				o.Rules, o.Problem = nil, err
			}
		}
		// Nothing is decided by a policy that is not in the audit record.
		if o.Store != nil && o.Rules != nil {
			err := o.Store.SetPolicy(context.Background(), store.Policy{Version: o.Rules.Version(), Content: o.Rules.Content, Signer: o.Rules.Signer, SignedAt: o.Rules.SignedAt, Expires: o.Rules.Expires, File: o.Rules.File})
			if errors.Is(err, store.ErrPolicyOld) {
				o.Rules, o.Problem = nil, err
			} else if errors.Is(err, store.ErrCorrupt) { // found after the check at the start; the others still run
				s.log(context.Background(), &organisation{name: name}, Refused, err)
				o.Store = nil
			} else if err != nil {
				return nil, fmt.Errorf("server: cannot record the policy of organisation %s: %w", name, err)
			}
		}
		if o.Rules == nil {
			cfg.Log.Error(PolicyRefused, "organisation", name, "error", o.Problem)
		} else {
			for _, weak := range o.Rules.Warnings() {
				cfg.Log.Warn("the policy is weaker than recommended for production", "organisation", name, "environment", weak)
			}
			if o.Engine == nil {
				o.Engine = o.Rules
			}
		}
		s.organisations[name] = &organisation{Organisation: o, name: name, turn: make(chan struct{}, 1), asking: map[string]*places{}}
		if o.Rules != nil {
			for system := range o.Rules.CISystems {
				s.organisations[name].asking[system] = newPlaces()
			}
		}
		if err := s.endOutdated(s.organisations[name]); errors.Is(err, store.ErrCorrupt) {
			s.log(context.Background(), s.organisations[name], Refused, err)
			s.organisations[name].Store = nil
		} else if err != nil {
			return nil, fmt.Errorf("server: cannot end the releases of the old policy of organisation %s: %w", name, err)
		}
		for id, t := range systems {
			t.o = s.organisations[name]
			s.trusted[id] = t
		}
	}
	s.handle("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	s.handle("POST /api/v1/release-requests", s.create)
	s.handle("GET /api/v1/release-requests/{id}", s.read)
	s.handle("POST "+evidencePath, s.addEvidence)
	s.handle("GET /api/v1/gateways/{gateway}/ledger", s.position)
	s.handle("GET /api/v1/gateways/{gateway}/grants", s.collect)
	s.handle("POST /api/v1/gateways/{gateway}/results", s.result)
	return s, s.signIn(cfg)
}

// endOutdated ends every release without a grant that was asked under another policy, before anybody can ask. Otherwise it would live
// again when that policy comes back, also when its gateway is not in the policy meanwhile.
func (s *Server) endOutdated(o *organisation) error {
	if o.Store == nil || o.Rules == nil {
		return nil
	}
	list, err := o.Store.NotGranted(context.Background())
	if err != nil {
		return err
	}
	for _, rel := range list {
		if o.outdated(rel) {
			if err := expire(context.Background(), o, rel, policyChanged); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) handle(pattern string, f http.HandlerFunc) {
	s.routes = append(s.routes, pattern)
	s.mux.HandleFunc(pattern, f)
}

// Routes lists the addresses of the server.
func (s *Server) Routes() []string { return slices.Clone(s.routes) }

// answer carries the number of a request and remembers how it was answered.
type answer struct {
	http.ResponseWriter
	number, code string
	reason       string
	status       int
}

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

type numberKey struct{}

// number returns the number of the request, which is in its error answer, in the
// log and in the audit record.
func number(ctx context.Context) string {
	n, _ := ctx.Value(numberKey{}).(string)
	return n
}

func (s *Server) ServeHTTP(plain http.ResponseWriter, r *http.Request) {
	w := &answer{ResponseWriter: plain, number: ids.New("")}
	r = r.WithContext(context.WithValue(r.Context(), numberKey{}, w.number))
	defer func() {
		if w.status >= 400 {
			s.cfg.Log.Warn("error answer", "correlation_id", w.number, "status", w.status, "code", w.code, "reason", short(w.reason), "method", short(r.Method), "path", short(place(r)))
		}
	}()
	most := int64(maxBody)
	if strings.HasPrefix(r.URL.Path, messagesPath) {
		most = maxMessage
	}
	if r.URL.Path == evidencePath {
		most = maxProof
	}
	r.Body = http.MaxBytesReader(plain, r.Body, most)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

// lock waits for the turn of this request. A request whose sender has left is
// dropped: the sender was not told that anything was authorized.
func (s *Server) lock(o *organisation, w http.ResponseWriter, r *http.Request) bool {
	limit := time.NewTimer(s.wait)
	defer limit.Stop()
	select {
	case o.turn <- struct{}{}:
		if r.Context().Err() == nil {
			return true
		}
		o.unlock()
	case <-r.Context().Done():
	case <-limit.C:
	}
	s.unavailable(w, r, o, errors.New("a request waited too long or its sender left"))
	return false
}

func (o *organisation) unlock() { <-o.turn }

// usable answers for an organisation whose records cannot be used.
func (s *Server) usable(w http.ResponseWriter, r *http.Request, o *organisation) bool {
	if o.Store == nil {
		s.unavailable(w, r, o, fmt.Errorf("%w: see the log of the start", store.ErrCorrupt))
	}
	if o.Store != nil && o.Rules == nil {
		s.unavailable(w, r, o, fmt.Errorf("no valid policy: %w", o.Problem))
	}
	return o.Store != nil && o.Rules != nil
}

// Usable counts the organisations that have usable records and a valid policy.
func (s *Server) Usable() (n int) {
	for _, o := range s.organisations {
		if o.Store != nil && o.Rules != nil {
			n++
		}
	}
	return n
}

// CheckPolicies writes to the log which policies expired or will expire soon.
func (s *Server) CheckPolicies() {
	for name, o := range s.organisations {
		if o.Rules == nil {
			continue
		}
		if o.Rules.Expired(s.cfg.Now()) {
			s.cfg.Log.Error("POLICY EXPIRED: every release is denied until the policy is signed again", "organisation", name, "expired", o.Rules.Expires)
		} else if o.Rules.Expired(s.cfg.Now().Add(policyWarning)) {
			s.cfg.Log.Warn("the policy expires soon; sign it again", "organisation", name, "expires", o.Rules.Expires)
		}
	}
}

// now has the precision that the database keeps.
func (s *Server) now() time.Time { return s.cfg.Now().UTC().Truncate(time.Microsecond) }

// view returns a copy with the time-dependent status filled in.
func (s *Server) view(r *Release) Release {
	v, now := *r, s.cfg.Now()
	switch {
	case v.Status == store.StatusDeploying && now.After(v.Grant.Expires.Add(resultWait)):
		v.Status, v.Reason = store.StatusUnknown, "the gateway never reported a result; check the target"
	}
	return v
}

// late reports whether r waited too long for people or for its gateway.
func late(r *Release, now time.Time) bool {
	return (r.Status == store.StatusPending || r.Status == store.StatusWaiting) && !now.Before(r.Until())
}

// settle saves that the late ones of these releases are expired, before anybody
// is told so. Then no gateway can get a grant for them any more, whatever the clock does.
func (s *Server) settle(w http.ResponseWriter, r *http.Request, o *organisation, list ...*Release) bool {
	now := s.now()
	if !slices.ContainsFunc(list, func(rel *Release) bool { return late(rel, now) }) {
		return true
	}
	if !s.lock(o, w, r) {
		return false
	}
	defer o.unlock()
	for _, rel := range list {
		if err := expireLate(r.Context(), o, rel, now); err != nil {
			s.unavailable(w, r, o, err)
			return false
		}
	}
	return true
}

// expireLate is settle for one release, when the caller has the lock.
func expireLate(ctx context.Context, o *organisation, rel *Release, now time.Time) error {
	if !late(rel, now) {
		return nil
	}
	if rel.Status == store.StatusWaiting {
		return expire(ctx, o, rel, "not enough people approved this release in time; nothing was deployed")
	}
	if rel.Level > 2 {
		return expire(ctx, o, rel, "there was no grant in time: the deployment gateway did not ask for it, or the CI system did not confirm the run again; nothing was deployed")
	}
	return expire(ctx, o, rel, "the deployment gateway did not collect the grant in time; nothing was deployed")
}

// expire ends a release that waits. If it does not wait any more, rel becomes what it is now.
func expire(ctx context.Context, o *organisation, rel *Release, reason string) error {
	err := o.Store.Expire(ctx, rel.ID, reason)
	if errors.Is(err, store.ErrNotFound) {
		now, err := o.Store.Release(ctx, rel.ID)
		if err == nil {
			*rel = *now
		}
		return err
	}
	if err == nil {
		rel.Status, rel.Reason = store.StatusExpired, reason
	}
	return err
}

// ---- pipeline API

// admit makes sure that the audit record has the key. Call it after the body was
// read: only then does the server notice that a waiting sender has left.
func (s *Server) admit(w http.ResponseWriter, r *http.Request, o *organisation, a asker) bool {
	if a.key == nil {
		return true // the policy names the pipeline, and it is in the audit record
	}
	k := *a.key
	err := s.recordKey(r.Context(), o, k)
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrKey):
		s.log(r.Context(), o, "PIPELINE KEY REFUSED: the key file was edited, or an old copy came back", err, "key", k.ID)
		fail(w, 401, "UNAUTHENTICATED", "a valid pipeline key is required")
	default:
		// Even when it is unsure whether the key was recorded, the request was not made.
		s.log(r.Context(), o, "cannot record a pipeline key", err)
		fail(w, 503, "UNAVAILABLE", "UCG cannot record its decision now; nothing was authorized")
	}
	return false
}

// pipeline returns who asks, after checking the key or the identity token, and the organisation.
func (s *Server) pipeline(w http.ResponseWriter, r *http.Request) (asker, *organisation, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok && !strings.HasPrefix(token, keyPrefix) && !strings.HasPrefix(token, ticketPrefix) {
		return s.identify(w, r, token)
	}
	if ok {
		k, valid, err := s.cfg.Keys.Check(token, s.cfg.Now())
		if err != nil {
			s.cfg.Log.Error("cannot read pipeline keys", "error", err, "correlation_id", number(r.Context()))
			fail(w, 503, "UNAVAILABLE", "UCG cannot check pipeline keys now; nothing was authorized")
			return asker{}, nil, false
		}
		if o := s.organisations[k.Organisation]; valid && o != nil {
			return asker{id: k.ID, projects: []string{k.Project}, level: 1, key: &k}, o, s.usable(w, r, o)
		}
	}
	fail(w, 401, "UNAUTHENTICATED", "a valid pipeline key or identity token is required")
	return asker{}, nil, false
}

var (
	freeText = regexp.MustCompile(`\A[A-Za-z0-9._:/#-]{0,200}\z`)
	paramKey = regexp.MustCompile(`\A[a-z][a-z0-9_]{0,31}\z`)
)

func check(q ReleaseRequest) error {
	if !ids.ValidName(q.Project) || !ids.ValidName(q.Environment) {
		return errors.New("project and environment are required and use lower-case letters, digits and hyphens")
	}
	if _, err := artifact.Parse(q.Artifact); err != nil {
		return err
	}
	if !freeText.MatchString(q.Commit) || !freeText.MatchString(q.RunID) {
		return errors.New("commit or run_id contains characters that are not allowed")
	}
	if len(q.Params) > 16 {
		return errors.New("too many parameters")
	}
	for k, v := range q.Params {
		if !paramKey.MatchString(k) || len(v) > 256 {
			return fmt.Errorf("parameter %q is not valid", k)
		}
	}
	return nil
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	who, o, ok := s.pipeline(w, r)
	if !ok {
		return
	}
	body, tooLarge := io.ReadAll(r.Body)
	if !s.admit(w, r, o, who) {
		return
	}
	refuse := func(status int, code, msg, release, detail string) {
		s.refused(r.Context(), o, store.Refusal{KeyID: who.id, Level: who.level, Release: release, Code: code, Detail: short(detail)})
		fail(w, status, code, msg)
	}
	if tooLarge != nil {
		refuse(413, "TOO_LARGE", "the request is too large", "", "the request is too large, or was cut off")
		return
	}
	var q ReleaseRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		refuse(400, "INVALID_REQUEST", "the request is not valid JSON for a release request: "+err.Error(), "", err.Error())
		return
	}
	if err := check(q); err != nil {
		refuse(400, "INVALID_REQUEST", err.Error(), "", fmt.Sprintf("%s; project %s, environment %s, artifact %s", err, short(q.Project), short(q.Environment), short(q.Artifact)))
		return
	}
	if !who.may(q.Project) {
		refuse(403, "WRONG_PROJECT", "this key or pipeline belongs to another project", "", fmt.Sprintf("project %s, environment %s, artifact %s", q.Project, q.Environment, q.Artifact))
		return
	}
	if problem := who.complete(&q); problem != "" {
		refuse(403, "IDENTITY_MISMATCH", problem, "", problem)
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	if len(idem) > 100 || !utf8.ValidString(idem) {
		refuse(400, "INVALID_REQUEST", "Idempotency-Key is too long or not text", "", "Idempotency-Key is too long or not text")
		return
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	// Before the lock: other requests do not wait for the CI system.
	cross, err := s.crossRequest(r.Context(), o, who, q, idem)
	if errors.Is(err, errTooMany) {
		refuse(429, "TOO_MANY_RELEASES", err.Error()+"; try again later", "", fmt.Sprintf("%s; environment %s, artifact %s", err, q.Environment, q.Artifact))
		return
	}
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	if cross != nil && cross.against != "" {
		refuse(403, "CI_SYSTEM_DISAGREES", "the CI system says something else than the identity token: "+cross.against, "", fmt.Sprintf("run %s, connection %s: %s", q.RunID, cross.Connection, cross.against))
		return
	}

	if !s.lock(o, w, r) {
		return
	}
	defer o.unlock()
	if cross != nil && cross.Confirmed && !s.still(r.Context(), o, *cross) {
		*cross = cross.not(false, "the connection was removed, or got another token, while UCG asked")
	}
	if idem != "" {
		old, err := o.Store.Repeated(r.Context(), who.id, idem)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.unavailable(w, r, o, err)
			return
		}
		if err == nil {
			// The token says run and commit, so they can differ although the body is the same.
			if old.BodyHash != hash || old.Request.RunID != q.RunID || old.Request.Commit != q.Commit {
				refuse(409, "IDEMPOTENCY_CONFLICT", "this Idempotency-Key was used for a different request", old.ID, fmt.Sprintf("environment %s, artifact %s", q.Environment, q.Artifact))
				return
			}
			if err := expireLate(r.Context(), o, old, s.now()); err != nil {
				s.unavailable(w, r, o, err)
				return
			}
			s.accepted(w, 200, o, s.view(old))
			return
		}
	}
	rel := Release{ID: ids.New("rel_"), KeyID: who.id, Level: who.level, Identity: who.identity, Request: q, Created: s.now(), Status: store.StatusDenied, IdempotencyKey: idem, BodyHash: hash}
	if cross != nil {
		if rel.CrossCheck = &cross.CrossCheck; cross.Confirmed {
			rel.Level = 3
		}
	}
	var checks []policy.Check
	if !o.Rules.Expired(rel.Created) {
		if checks, err = judge(r.Context(), o, q, rel.Created); err != nil {
			s.unavailable(w, r, o, err)
			return
		}
	}
	if o.Rules.Expired(rel.Created) {
		rel.Decision = o.Rules.Denied(q.Environment)
	} else if rel.Decision, err = o.Engine.Decide(r.Context(), policy.Input{Project: q.Project, Environment: q.Environment, Level: rel.Level, StarterKnown: who.identity.KnowsStarter(), Checks: checks}); err != nil {
		s.log(r.Context(), o, "POLICY ERROR: the request is denied", err, "id", rel.ID)
		rel.Decision.Allow, rel.Decision.WouldDeny, rel.Decision.Obligations = false, false, nil
	}
	if rel.Decision.Allow {
		rel.Status, rel.Gateway = store.StatusPending, o.Rules.Environments[q.Environment].Gateway
		if rel.Decision.Waits() {
			rel.Status = store.StatusWaiting
		}
		if rel.Gateway == "" || rel.Decision.Version == "" {
			fail(w, 503, "UNAVAILABLE", "no gateway or policy version for this environment; nothing was authorized")
			return
		}
		list, err := o.Store.Unfinished(r.Context(), who.id, rel.Created)
		if err != nil {
			s.unavailable(w, r, o, err)
			return
		}
		n := len(list)
		for _, old := range list {
			if !late(old, rel.Created) {
				continue
			}
			n--
			if err := expireLate(r.Context(), o, old, rel.Created); err != nil {
				s.unavailable(w, r, o, err)
				return
			}
		}
		if n >= maxUnfinished {
			refuse(429, "TOO_MANY_RELEASES", fmt.Sprintf("this pipeline has %d releases that are not finished; try again later", n), "", fmt.Sprintf("%d releases are not finished; environment %s, artifact %s", n, q.Environment, q.Artifact))
			return
		}
	}
	if err := o.Store.AddRelease(r.Context(), &rel); err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	if cross != nil && rel.Decision.Allow {
		s.rechecks.put(rel.ID, *cross, cross.Time)
	}
	s.cfg.Log.Info("release request", "organisation", o.name, "id", rel.ID, "project", q.Project, "environment", q.Environment, "artifact", q.Artifact, "status", rel.Status,
		"level", rel.Level, "needed_level", rel.Decision.MinLevel, "mode", rel.Decision.Mode, "reasons", rel.Decision.Reasons, "cross_check", rel.CrossCheck.String())
	s.accepted(w, 201, o, rel)
}

// accepted answers a request. A pipeline with an identity token also gets a ticket
// to read the result: the token may end before that.
func (s *Server) accepted(w http.ResponseWriter, status int, o *organisation, rel Release) {
	ticket := ""
	if rel.Identity != nil {
		ticket = o.ticket(&rel)
	}
	rel.Approvals = nil
	reply(w, status, struct {
		Release
		ReadToken string `json:"read_token,omitempty"`
	}{rel, ticket})
}

func (s *Server) read(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" && cookie(r, sessionCookie) != "" {
		s.readRelease(w, r)
		return
	}
	id := r.PathValue("id")
	var who asker
	var o *organisation
	token, ticket := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "+ticketPrefix)
	if ticket {
		if o = s.checkTicket(ticketPrefix+token, id); o == nil {
			fail(w, 401, "UNAUTHENTICATED", "this read_token is not valid for this release")
			return
		}
		if !s.usable(w, r, o) {
			return
		}
	} else {
		var ok bool
		if who, o, ok = s.pipeline(w, r); !ok || !s.admit(w, r, o, who) {
			return
		}
	}
	rel, err := o.Store.Release(r.Context(), id)
	other := err == nil && !ticket && !who.may(rel.Request.Project)
	if other {
		s.refused(r.Context(), o, store.Refusal{KeyID: who.id, Level: who.level, Release: rel.ID, Code: "OTHER_PROJECT_RELEASE", Detail: "asked to read a release of another project"})
	}
	if errors.Is(err, store.ErrNotFound) || other {
		fail(w, 404, "NOT_FOUND", "no such release request")
		return
	}
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	if s.settle(w, r, o, rel) {
		v := s.view(rel)
		v.Approvals = nil // the job log does not need the names of people
		reply(w, 200, v)
	}
}

// ---- gateway API

// gateway returns the name in the verified certificate and its organisation.
func (s *Server) gateway(w http.ResponseWriter, r *http.Request) (string, *organisation, bool) {
	name, id, ok := pki.GatewayIdentity(r.TLS)
	if !ok || id != r.PathValue("gateway") {
		fail(w, 403, "GATEWAY_IDENTITY", "this endpoint needs the certificate of that gateway")
		return "", nil, false
	}
	if o := s.organisations[name]; o != nil {
		if o.Rules == nil {
			return "", nil, s.usable(w, r, o) // false: without a policy nobody knows the gateways
		}
		for _, e := range o.Rules.Environments {
			if e.Gateway == id {
				return id, o, s.usable(w, r, o)
			}
		}
	}
	fail(w, 403, "GATEWAY_IDENTITY", "this gateway is not in the policy")
	return "", nil, false
}

// position tells a gateway which ledger entry it showed last. The gateway stops
// if its ledger no longer contains that entry.
func (s *Server) position(w http.ResponseWriter, r *http.Request) {
	id, o, ok := s.gateway(w, r)
	if !ok {
		return
	}
	p, err := o.Store.Position(r.Context(), id)
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	reply(w, 200, p)
}

// collect hands a gateway the grants addressed to it. Each request gets one
// signed grant, once; asking again returns the same grant.
func (s *Server) collect(w http.ResponseWriter, r *http.Request) {
	id, o, ok := s.gateway(w, r)
	if !ok {
		return
	}
	epoch, head := r.Header.Get("UCG-Ledger-Epoch"), r.Header.Get("UCG-Ledger-Head")
	seq, err := strconv.ParseUint(r.Header.Get("UCG-Ledger-Seq"), 10, 63) // the database has no unsigned numbers
	if err != nil || epoch == "" || len(epoch) > 100 || len(head) != 64 || !utf8.ValidString(epoch+head) {
		fail(w, 400, "INVALID_REQUEST", "ledger epoch, sequence and head are required")
		return
	}
	if !s.lock(o, w, r) {
		return
	}
	defer o.unlock()
	last, err := o.Store.Position(r.Context(), id)
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	pos := store.Position{Epoch: epoch, Seq: seq, Head: head}
	if last.Epoch == epoch && (seq < last.Seq || (seq == last.Seq && head != last.Head)) {
		// An older copy of the ledger has forgotten which grants were used.
		err := o.Store.AddRollback(r.Context(), id, pos, number(r.Context()))
		s.cfg.Log.Error("gateway ledger went back in time", "organisation", o.name, "gateway", id, "had", last.Seq, "has", seq, "record_error", err, "correlation_id", number(r.Context()))
		fail(w, 409, "LEDGER_ROLLBACK", "the gateway ledger is older than before; start a new epoch")
		return
	}
	if last != pos {
		if err := o.Store.SetPosition(r.Context(), id, pos); err != nil {
			s.unavailable(w, r, o, err)
			return
		}
	}
	now := s.now()
	open, err := o.Store.Open(r.Context(), id, now)
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	waiting, err := o.Store.Waiting(r.Context(), id)
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	// Those who waited too long end here, also when nobody looks at them.
	waiting = slices.DeleteFunc(waiting, func(rel *Release) bool { return !late(rel, now) })
	keys, err := s.cfg.Keys.load()
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	out, size, changed := []grant.Envelope{}, 0, 0
	proofs := map[string][]json.RawMessage{} // by ID of the grant
	for _, rel := range append(open, waiting...) {
		if size > maxAnswer || changed >= maxNew {
			break // the gateway gets the others next time, or when it has reported some of these
		}
		if rel.Status == store.StatusPending || rel.Status == store.StatusWaiting {
			changed++
		}
		// Nobody may have asked for it. Later the clock could go back, and then it would wait again.
		if late(rel, now) {
			if err := expireLate(r.Context(), o, rel, now); err != nil {
				s.unavailable(w, r, o, err)
				return
			}
			continue
		}
		stopped, err := s.stoppedRelease(r.Context(), o, keys, rel)
		if err != nil {
			s.unavailable(w, r, o, err)
			return
		}
		if stopped != "" {
			// The gateway may have a grant already. Nobody can take that back, but it is not sent again.
			if rel.Status == store.StatusPending {
				if err := expire(r.Context(), o, rel, stopped); err != nil {
					s.unavailable(w, r, o, err)
					return
				}
				s.cfg.Log.Warn("release stopped", "reason", stopped, "organisation", o.name, "id", rel.ID, "key", rel.KeyID)
			}
			continue
		}
		g := rel.Grant
		if o.Rules.Expired(now) {
			continue
		}
		var confirmed *time.Time
		if rel.Status == store.StatusPending {
			if rel.Level > 2 || rel.CrossCheck != nil {
				var ready bool
				if confirmed, ready, stopped = s.confirmed(r.Context(), o, rel, now); stopped != "" {
					if err := expire(r.Context(), o, rel, stopped+"; nothing was deployed"); err != nil {
						s.unavailable(w, r, o, err)
						return
					}
					continue
				}
				if !ready {
					changed-- // many that wait for the CI system must not stop the others
					continue
				}
			}
		}
		checks, err := judge(r.Context(), o, rel.Request, now)
		if err != nil {
			s.unavailable(w, r, o, err)
			return
		}
		if why := lost(o, rel, checks); why != "" {
			if rel.Status == store.StatusPending {
				if err := expire(r.Context(), o, rel, why+"; nothing was deployed"); err != nil {
					s.unavailable(w, r, o, err)
					return
				}
				s.cfg.Log.Warn("release stopped", "reason", why, "organisation", o.name, "id", rel.ID)
			}
			continue // the first answer may be lost; the gateway would refuse this grant now
		}
		if rel.Status == store.StatusPending {
			g, err = s.issue(r.Context(), o, rel, id, epoch, now, confirmed)
			if errors.Is(err, store.ErrNotApproved) {
				g, err = nil, expire(r.Context(), o, rel, err.Error()+"; nothing was deployed")
			}
			if err != nil {
				s.unavailable(w, r, o, err)
				return
			}
		}
		if rel.Status == store.StatusDeploying && rel.Decision.Waits() {
			// The first answer may be lost. It is not sent again after a person lost the right.
			err := o.Store.StillApproved(r.Context(), rel)
			if errors.Is(err, store.ErrNotApproved) {
				continue
			}
			if err != nil {
				s.unavailable(w, r, o, err)
				return
			}
		}
		if g != nil && g.Epoch == epoch && now.Before(g.Expires) {
			out = append(out, g.Envelope)
			size += len(g.Envelope.Payload) + 1000 // and its signature
			for _, c := range checks {
				if c.Evidence == "" {
					continue
				}
				p, err := o.Store.EvidenceEnvelope(r.Context(), c.Evidence)
				if err != nil {
					s.unavailable(w, r, o, err)
					return
				}
				proofs[g.ID] = append(proofs[g.ID], p)
				size += len(p)
			}
		}
	}
	answer := map[string]any{"grants": out}
	if len(out) > 0 {
		answer["policy"] = json.RawMessage(o.Rules.File) // the gateway checks it itself
		if len(proofs) > 0 {
			answer["evidence"] = proofs // this, too
		}
	}
	reply(w, 200, answer)
}

// stopped reports whether a key was revoked, or is not in the file as it was
// recorded. The end of a key is no reason: the request was made in time.
func (s *Server) stopped(ctx context.Context, o *organisation, keys []PipelineKey, id string) (bool, error) {
	i := slices.IndexFunc(keys, func(k PipelineKey) bool { return k.ID == id && k.Organisation == o.name })
	if i < 0 {
		return true, nil
	}
	err := s.recordKey(ctx, o, keys[i])
	if errors.Is(err, store.ErrKey) {
		return true, nil
	}
	return keys[i].Revoked, err
}

func (s *Server) issue(ctx context.Context, o *organisation, rel *Release, gateway, epoch string, now time.Time, confirmed *time.Time) (*store.Grant, error) {
	ref, err := artifact.Parse(rel.Request.Artifact)
	if err != nil {
		return nil, err
	}
	expires := now.Add(grant.MaxLifetime)
	if o.Rules.Expires.Before(expires) {
		expires = o.Rules.Expires // a grant never lives longer than its policy
	}
	g := grant.Grant{
		SchemaVersion: grant.SchemaVersion, ID: ids.New("gr_"), Nonce: ids.New(""),
		Organisation: o.name, Project: rel.Request.Project, RequestID: rel.ID,
		PipelineKeyID: rel.KeyID, RunID: rel.Request.RunID, Commit: rel.Request.Commit,
		Artifact: ref.String(), Digest: ref.Digest, Environment: rel.Request.Environment,
		Operation: grant.OperationDeploy, Params: rel.Request.Params,
		GatewayID: gateway, GatewayEpoch: epoch, PolicyVersion: rel.Decision.Version, Level: rel.Level,
		IssuedAt: now, NotBefore: now, ExpiresAt: expires,
	}
	env, err := grant.Sign(g, o.SigningKey)
	if err != nil {
		return nil, err
	}
	// The grant is on record before it leaves the server.
	out := store.Grant{ID: g.ID, Epoch: epoch, Expires: g.ExpiresAt, Envelope: env, Confirmed: confirmed}
	if err := o.Store.AddGrant(ctx, rel, out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Server) result(w http.ResponseWriter, r *http.Request) {
	id, o, ok := s.gateway(w, r)
	if !ok {
		return
	}
	var res Result
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil || len(res.Reason) > 1000 {
		if err == nil {
			err = errors.New("the reason is too long")
		}
		fail(w, 400, "INVALID_REQUEST", "the result is not valid: "+err.Error())
		return
	}
	if !slices.Contains([]string{"SUCCEEDED", "FAILED", "UNKNOWN", stateRefused}, res.State) {
		fail(w, 400, "INVALID_REQUEST", "state must be SUCCEEDED, FAILED, UNKNOWN or REFUSED")
		return
	}
	if !s.lock(o, w, r) {
		return
	}
	defer o.unlock()
	refusal := store.Refusal{Gateway: id, Release: res.RequestID, GrantID: res.GrantID, Detail: res.Reason}
	if res.State == stateRefused && res.RequestID == "" && res.GrantID == "" {
		s.recordRefusal(w, r, o, refusal) // the signature was wrong, so nothing in the grant is believed
		return
	}
	rel, err := o.Store.Release(r.Context(), res.RequestID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (rel.Gateway != id || rel.Grant == nil || rel.Grant.ID != res.GrantID) {
		// Release stays empty: this gateway must not write in the timeline of another one.
		s.refused(r.Context(), o, store.Refusal{Gateway: id, Code: "UNKNOWN_GRANT", Detail: short(fmt.Sprintf("reported %s for release %s, grant %s: %s", res.State, short(res.RequestID), short(res.GrantID), res.Reason))})
		fail(w, 404, "NOT_FOUND", "no such grant for this gateway")
		return
	}
	if err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	if res.State == stateRefused {
		refusal.Level = rel.Level
		s.recordRefusal(w, r, o, refusal)
		return
	}
	state := strings.ToLower(res.State)
	if rel.Status != store.StatusDeploying {
		if rel.Status == state {
			reply(w, 200, map[string]string{"status": rel.Status}) // the same report again
			return
		}
		s.refused(r.Context(), o, store.Refusal{Gateway: id, Release: rel.ID, GrantID: res.GrantID, Level: rel.Level, Code: "RESULT_CONFLICT", Detail: short(fmt.Sprintf("reported %s, but %s is recorded: %s", res.State, rel.Status, res.Reason))})
		fail(w, 409, "RESULT_CONFLICT", "a different result is already recorded")
		return
	}
	if err := o.Store.AddResult(r.Context(), id, res); err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	s.cfg.Log.Info("deployment result", "organisation", o.name, "id", rel.ID, "state", res.State, "level", rel.Level, "reason", res.Reason)
	reply(w, 200, map[string]string{"status": state})
}

// ---- helpers

func (s *Server) unavailable(w http.ResponseWriter, r *http.Request, o *organisation, err error) {
	s.log(r.Context(), o, "cannot continue", err)
	if errors.Is(err, store.ErrUnsure) {
		fail(w, 503, "OUTCOME_UNKNOWN", "UCG may have recorded this; send it again with the same Idempotency-Key to find out")
		return
	}
	fail(w, 503, "UNAVAILABLE", "UCG cannot decide for this organisation now; nothing was authorized")
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, name, msg string) {
	var number string
	if a, ok := w.(*answer); ok {
		number, a.code, a.reason = a.number, name, msg
	}
	reply(w, code, map[string]any{"error": map[string]string{"code": name, "message": msg, "correlation_id": number}})
}

// stateRefused is reported for a grant that the gateway refused and that does
// not end its release: it was used before, or its signature is wrong.
const stateRefused = "REFUSED"

func (s *Server) recordRefusal(w http.ResponseWriter, r *http.Request, o *organisation, refusal store.Refusal) {
	if err := o.Store.AddRefusal(r.Context(), refusal); err != nil {
		s.unavailable(w, r, o, err)
		return
	}
	s.cfg.Log.Warn("a gateway refused a grant", "organisation", o.name, "gateway", refusal.Gateway, "id", refusal.Release, "reason", refusal.Detail)
	reply(w, 200, map[string]string{"status": "recorded"})
}

// refused records a request that is refused anyway. If that fails, the request
// is still refused.
func (s *Server) refused(ctx context.Context, o *organisation, r store.Refusal) {
	s.cfg.Log.Warn("request refused", "organisation", o.name, "key", r.KeyID, "gateway", r.Gateway, "person", r.Person, "code", r.Code, "detail", r.Detail, "correlation_id", number(ctx))
	r.Number = number(ctx)
	if err := o.Store.AddRefusal(ctx, r); err != nil {
		s.log(ctx, o, "cannot record a refused request", err)
	}
}

func (s *Server) log(ctx context.Context, o *organisation, msg string, err error, more ...any) {
	if errors.Is(err, store.ErrCorrupt) {
		msg = Refused
	}
	s.cfg.Log.Error(msg, append([]any{"organisation", o.name, "error", err, "correlation_id", number(ctx)}, more...)...)
}

// recordKey makes sure that the audit record has the key as it is in the file.
func (s *Server) recordKey(ctx context.Context, o *organisation, k PipelineKey) error {
	if old, ok := s.recorded.Load(k.ID); ok && old == k {
		return nil
	}
	for _, other := range s.organisations {
		if other != o && other.Store != nil && other.Store.HasKey(k.ID) {
			if k.Revoked {
				o = other // the revocation belongs where the key was recorded
				break
			}
			return fmt.Errorf("%w: it belongs to organisation %s", store.ErrKey, other.name)
		}
	}
	err := o.Store.RecordKey(ctx, store.Key{ID: k.ID, Name: k.Name, Project: k.Project, Hash: k.Hash, Expires: k.Expires, Created: k.Created, By: k.CreatedBy, Revoked: k.Revoked, RevokedAt: k.RevokedAt, RevokedBy: k.RevokedBy})
	if err == nil {
		s.recorded.Store(k.ID, k)
	}
	return err
}

// RecordKeys writes new and revoked pipeline keys to the audit record. A new
// key is also recorded before its first use, and a revoked one stops at once.
func (s *Server) RecordKeys(ctx context.Context) {
	list, err := s.cfg.Keys.load()
	if err != nil {
		s.cfg.Log.Error("cannot read pipeline keys", "error", err)
		return
	}
	for _, k := range list {
		if o := s.organisations[k.Organisation]; o != nil && o.Store != nil {
			if err := s.recordKey(ctx, o, k); err != nil {
				s.log(ctx, o, "cannot record a pipeline key", err, "key", k.ID)
			}
		}
	}
}

// WatchKeys repeats RecordKeys until ctx ends.
func (s *Server) WatchKeys(ctx context.Context, every time.Duration) {
	for {
		s.RecordKeys(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// short limits text of a caller in the audit record.
func short(s string) string {
	const most = 500
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "..."
	}
	return s
}
