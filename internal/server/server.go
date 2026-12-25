//go:build unix

// Package server receives release requests, applies the policy and signs grants.
// It has no access to production credentials.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"guardian/internal/artifact"
	"guardian/internal/grant"
	"guardian/internal/ids"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/store"
)

// StatusExpired is shown, never stored: the gateway did not collect the grant in
// time and nothing was deployed. The other values are in package store.
const StatusExpired = "expired"

// What pipelines and gateways send and receive.
type (
	ReleaseRequest = store.ReleaseRequest
	Release        = store.Release
	Result         = store.Result
)

const (
	pendingLife = 10 * time.Minute // how long an allowed request waits for its gateway
	resultWait  = 2 * time.Hour    // after this, a missing result is shown as unknown
	turnWait    = 5 * time.Second  // how long a request waits for the ones before it
	maxBody     = 64 << 10
)

// Config wires a server.
type Config struct {
	Organisation string
	Rules        *policy.Rules
	Engine       policy.Engine // defaults to Rules
	Keys         KeyFile
	SigningKey   ed25519.PrivateKey
	Store        store.Store // closed by the server
	Log          *slog.Logger
	Now          func() time.Time
}

// Server is an http.Handler.
type Server struct {
	cfg Config
	mux *http.ServeMux

	// A decision and the change that follows it belong together, so only one
	// request at a time decides. The channel holds one value while one does.
	turn chan struct{}
	wait time.Duration
}

// New returns a ready server.
func New(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Engine == nil {
		cfg.Engine = cfg.Rules
	}
	if cfg.Rules == nil || cfg.Store == nil || !ids.ValidName(cfg.Organisation) || len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, errors.New("server: organisation, policy, store and signing key are required")
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), turn: make(chan struct{}, 1), wait: turnWait}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	s.mux.HandleFunc("POST /api/v1/release-requests", s.create)
	s.mux.HandleFunc("GET /api/v1/release-requests/{id}", s.read)
	s.mux.HandleFunc("GET /api/v1/gateways/{gateway}/ledger", s.position)
	s.mux.HandleFunc("GET /api/v1/gateways/{gateway}/grants", s.collect)
	s.mux.HandleFunc("POST /api/v1/gateways/{gateway}/results", s.result)
	return s, nil
}

// Close releases the store.
func (s *Server) Close() error { return s.cfg.Store.Close() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

// lock waits for the turn of this request. A request whose sender has left is
// dropped: the sender was not told that anything was authorized.
func (s *Server) lock(w http.ResponseWriter, r *http.Request) bool {
	limit := time.NewTimer(s.wait)
	defer limit.Stop()
	select {
	case s.turn <- struct{}{}:
		if r.Context().Err() == nil {
			return true
		}
		s.unlock()
	case <-r.Context().Done():
	case <-limit.C:
	}
	s.unavailable(w, errors.New("a request waited too long or its sender left"))
	return false
}

func (s *Server) unlock() { <-s.turn }

// now has the precision that the database keeps.
func (s *Server) now() time.Time { return s.cfg.Now().UTC().Truncate(time.Microsecond) }

// view returns a copy with the time-dependent status filled in.
func (s *Server) view(r *Release) Release {
	v, now := *r, s.cfg.Now()
	switch {
	case v.Status == store.StatusPending && !now.Before(v.Created.Add(pendingLife)):
		v.Status, v.Reason = StatusExpired, "the deployment gateway did not collect the grant in time; nothing was deployed"
	case v.Status == store.StatusDeploying && now.After(v.Grant.Expires.Add(resultWait)):
		v.Status, v.Reason = store.StatusUnknown, "the gateway never reported a result; check the target"
	}
	return v
}

// ---- pipeline API

func (s *Server) pipeline(w http.ResponseWriter, r *http.Request) (PipelineKey, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok {
		k, valid, err := s.cfg.Keys.Check(token, s.cfg.Now())
		if err != nil {
			s.cfg.Log.Error("cannot read pipeline keys", "error", err)
			fail(w, 503, "UNAVAILABLE", "UCG cannot check pipeline keys now; nothing was authorized")
			return k, false
		}
		if valid {
			return k, true
		}
	}
	fail(w, 401, "UNAUTHENTICATED", "a valid pipeline key is required")
	return PipelineKey{}, false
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
	key, ok := s.pipeline(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, 413, "TOO_LARGE", "the request is too large")
		return
	}
	var q ReleaseRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		fail(w, 400, "INVALID_REQUEST", "the request is not valid JSON for a release request: "+err.Error())
		return
	}
	if err := check(q); err != nil {
		fail(w, 400, "INVALID_REQUEST", err.Error())
		return
	}
	if q.Project != key.Project {
		fail(w, 403, "WRONG_PROJECT", "this key belongs to another project")
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	if len(idem) > 100 || !utf8.ValidString(idem) {
		fail(w, 400, "INVALID_REQUEST", "Idempotency-Key is too long or not text")
		return
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])

	if !s.lock(w, r) {
		return
	}
	defer s.unlock()
	if idem != "" {
		old, err := s.cfg.Store.Repeated(r.Context(), key.ID, idem)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.unavailable(w, err)
			return
		}
		if err == nil {
			if old.BodyHash != hash {
				fail(w, 409, "IDEMPOTENCY_CONFLICT", "this Idempotency-Key was used for a different request")
				return
			}
			reply(w, 200, s.view(old))
			return
		}
	}
	rel := Release{ID: ids.New("rel_"), KeyID: key.ID, Level: 1, Request: q, Created: s.now(), Status: store.StatusDenied, IdempotencyKey: idem, BodyHash: hash}
	rel.Decision = s.cfg.Engine.Decide(policy.Input{Project: q.Project, Environment: q.Environment, Level: rel.Level})
	if rel.Decision.Allow {
		rel.Status, rel.Gateway = store.StatusPending, s.cfg.Rules.Environments[q.Environment].Gateway
		if rel.Gateway == "" || rel.Decision.Version == "" {
			fail(w, 503, "UNAVAILABLE", "no gateway or policy version for this environment; nothing was authorized")
			return
		}
	}
	if err := s.cfg.Store.AddRelease(r.Context(), &rel); err != nil {
		s.unavailable(w, err)
		return
	}
	s.cfg.Log.Info("release request", "id", rel.ID, "project", q.Project, "environment", q.Environment, "artifact", q.Artifact, "status", rel.Status, "reasons", rel.Decision.Reasons)
	reply(w, 201, rel)
}

func (s *Server) read(w http.ResponseWriter, r *http.Request) {
	key, ok := s.pipeline(w, r)
	if !ok {
		return
	}
	rel, err := s.cfg.Store.Release(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || err == nil && rel.Request.Project != key.Project {
		fail(w, 404, "NOT_FOUND", "no such release request")
		return
	}
	if err != nil {
		s.unavailable(w, err)
		return
	}
	reply(w, 200, s.view(rel))
}

// ---- gateway API

func (s *Server) gateway(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("gateway")
	if !ids.ValidName(id) || !pki.IsGateway(r.TLS, id) {
		fail(w, 403, "GATEWAY_IDENTITY", "this endpoint needs the certificate of that gateway")
		return "", false
	}
	for _, e := range s.cfg.Rules.Environments {
		if e.Gateway == id {
			return id, true
		}
	}
	fail(w, 403, "GATEWAY_IDENTITY", "this gateway is not in the policy")
	return "", false
}

// position tells a gateway which ledger entry it showed last. The gateway stops
// if its ledger no longer contains that entry.
func (s *Server) position(w http.ResponseWriter, r *http.Request) {
	id, ok := s.gateway(w, r)
	if !ok {
		return
	}
	p, err := s.cfg.Store.Position(r.Context(), id)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	reply(w, 200, p)
}

// collect hands a gateway the grants addressed to it. Each request gets one
// signed grant, once; asking again returns the same grant.
func (s *Server) collect(w http.ResponseWriter, r *http.Request) {
	id, ok := s.gateway(w, r)
	if !ok {
		return
	}
	epoch, head := r.Header.Get("UCG-Ledger-Epoch"), r.Header.Get("UCG-Ledger-Head")
	seq, err := strconv.ParseUint(r.Header.Get("UCG-Ledger-Seq"), 10, 63) // the database has no unsigned numbers
	if err != nil || epoch == "" || len(epoch) > 100 || len(head) != 64 || !utf8.ValidString(epoch+head) {
		fail(w, 400, "INVALID_REQUEST", "ledger epoch, sequence and head are required")
		return
	}
	if !s.lock(w, r) {
		return
	}
	defer s.unlock()
	last, err := s.cfg.Store.Position(r.Context(), id)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	pos := store.Position{Epoch: epoch, Seq: seq, Head: head}
	if last.Epoch == epoch && (seq < last.Seq || (seq == last.Seq && head != last.Head)) {
		// An older copy of the ledger has forgotten which grants were used.
		err := s.cfg.Store.AddRollback(r.Context(), id, pos)
		s.cfg.Log.Error("gateway ledger went back in time", "gateway", id, "had", last.Seq, "has", seq, "record_error", err)
		fail(w, 409, "LEDGER_ROLLBACK", "the gateway ledger is older than before; start a new epoch")
		return
	}
	if last != pos {
		if err := s.cfg.Store.SetPosition(r.Context(), id, pos); err != nil {
			s.unavailable(w, err)
			return
		}
	}
	now := s.now()
	open, err := s.cfg.Store.Open(r.Context(), id, now.Add(-pendingLife), now)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	out := []grant.Envelope{}
	for _, rel := range open {
		g := rel.Grant
		if s.view(rel).Status == store.StatusPending {
			if g, err = s.issue(r.Context(), rel, id, epoch, now); err != nil {
				s.unavailable(w, err)
				return
			}
		}
		if g != nil && g.Epoch == epoch && now.Before(g.Expires) {
			out = append(out, g.Envelope)
		}
	}
	reply(w, 200, map[string]any{"grants": out})
}

func (s *Server) issue(ctx context.Context, rel *Release, gateway, epoch string, now time.Time) (*store.Grant, error) {
	ref, err := artifact.Parse(rel.Request.Artifact)
	if err != nil {
		return nil, err
	}
	g := grant.Grant{
		SchemaVersion: grant.SchemaVersion, ID: ids.New("gr_"), Nonce: ids.New(""),
		Organisation: s.cfg.Organisation, Project: rel.Request.Project, RequestID: rel.ID,
		PipelineKeyID: rel.KeyID, RunID: rel.Request.RunID, Commit: rel.Request.Commit,
		Artifact: ref.String(), Digest: ref.Digest, Environment: rel.Request.Environment,
		Operation: grant.OperationDeploy, Params: rel.Request.Params,
		GatewayID: gateway, GatewayEpoch: epoch, PolicyVersion: rel.Decision.Version, Level: rel.Level,
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(grant.MaxLifetime),
	}
	env, err := grant.Sign(g, s.cfg.SigningKey)
	if err != nil {
		return nil, err
	}
	// The grant is on record before it leaves the server.
	out := store.Grant{ID: g.ID, Epoch: epoch, Expires: g.ExpiresAt, Envelope: env}
	if err := s.cfg.Store.AddGrant(ctx, rel, out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Server) result(w http.ResponseWriter, r *http.Request) {
	id, ok := s.gateway(w, r)
	if !ok {
		return
	}
	var res Result
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil || len(res.Reason) > 1000 {
		fail(w, 400, "INVALID_REQUEST", "the result is not valid")
		return
	}
	if res.State != "SUCCEEDED" && res.State != "FAILED" && res.State != "UNKNOWN" {
		fail(w, 400, "INVALID_REQUEST", "state must be SUCCEEDED, FAILED or UNKNOWN")
		return
	}
	if !s.lock(w, r) {
		return
	}
	defer s.unlock()
	rel, err := s.cfg.Store.Release(r.Context(), res.RequestID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (rel.Gateway != id || rel.Grant == nil || rel.Grant.ID != res.GrantID) {
		fail(w, 404, "NOT_FOUND", "no such grant for this gateway")
		return
	}
	if err != nil {
		s.unavailable(w, err)
		return
	}
	state := strings.ToLower(res.State)
	if rel.Status != store.StatusDeploying {
		if rel.Status == state {
			reply(w, 200, map[string]string{"status": rel.Status}) // the same report again
			return
		}
		fail(w, 409, "RESULT_CONFLICT", "a different result is already recorded")
		return
	}
	if err := s.cfg.Store.AddResult(r.Context(), id, res); err != nil {
		s.unavailable(w, err)
		return
	}
	s.cfg.Log.Info("deployment result", "id", rel.ID, "state", res.State, "reason", res.Reason)
	reply(w, 200, map[string]string{"status": state})
}

// ---- helpers

func (s *Server) unavailable(w http.ResponseWriter, err error) {
	s.cfg.Log.Error("cannot continue", "error", err)
	if errors.Is(err, store.ErrUnsure) {
		fail(w, 503, "OUTCOME_UNKNOWN", "UCG may have recorded this; send it again with the same Idempotency-Key to find out")
		return
	}
	fail(w, 503, "UNAVAILABLE", "UCG cannot use its database now; nothing was authorized")
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, name, msg string) {
	reply(w, code, map[string]any{"error": map[string]string{"code": name, "message": msg, "correlation_id": ids.New("")}})
}
