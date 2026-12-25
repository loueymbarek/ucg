//go:build unix

// Package server receives release requests, applies the policy and signs grants.
// It has no access to production credentials.
package server

import (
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
	"sync"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/grant"
	"guardian/internal/ids"
	"guardian/internal/journal"
	"guardian/internal/pki"
	"guardian/internal/policy"
)

// Request status values.
const (
	StatusDenied    = "denied"
	StatusPending   = "pending"   // allowed, waiting for the gateway
	StatusDeploying = "deploying" // the gateway has the grant
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusUnknown   = "unknown"
	StatusExpired   = "expired" // the gateway never collected it; nothing was deployed
)

const (
	pendingLife = 10 * time.Minute // how long an allowed request waits for its gateway
	resultWait  = 2 * time.Hour    // after this, a missing result is shown as unknown
	maxBody     = 64 << 10
)

// ReleaseRequest is what a pipeline sends.
type ReleaseRequest struct {
	Project     string            `json:"project"`
	Environment string            `json:"environment"`
	Artifact    string            `json:"artifact"`
	Commit      string            `json:"commit,omitempty"`
	RunID       string            `json:"run_id,omitempty"`
	Params      map[string]string `json:"params,omitempty"`
}

// Release is a request and everything decided about it.
type Release struct {
	ID       string          `json:"id"`
	KeyID    string          `json:"pipeline_key_id"`
	Level    int             `json:"assurance_level"`
	Request  ReleaseRequest  `json:"request"`
	Decision policy.Decision `json:"decision"`
	Gateway  string          `json:"gateway,omitempty"`
	Created  time.Time       `json:"created"`
	Status   string          `json:"status"`
	Reason   string          `json:"reason,omitempty"`

	idem, bodyHash string
	grantID        string
	epoch          string
	expires        time.Time
	envelope       *grant.Envelope
}

// Result is what a gateway reports.
type Result struct {
	RequestID string `json:"request_id"`
	GrantID   string `json:"grant_id"`
	State     string `json:"state"` // SUCCEEDED, FAILED or UNKNOWN
	Reason    string `json:"reason,omitempty"`
}

// gatewayView is the last ledger position a gateway showed.
type gatewayView struct {
	Epoch string `json:"epoch"`
	Seq   uint64 `json:"seq"`
	Head  string `json:"head"`
}

// event is one line of the audit record. The server's state is rebuilt from it.
type event struct {
	Type     string          `json:"type"` // requested, granted, result, gateway, ledger_rollback
	Release  *Release        `json:"release,omitempty"`
	Idem     string          `json:"idempotency_key,omitempty"`
	BodyHash string          `json:"body_sha256,omitempty"`
	ID       string          `json:"id,omitempty"`
	GrantID  string          `json:"grant_id,omitempty"`
	Envelope *grant.Envelope `json:"envelope,omitempty"`
	Expires  *time.Time      `json:"expires,omitempty"`
	Result   *Result         `json:"result,omitempty"`
	Gateway  string          `json:"gateway,omitempty"`
	Epoch    string          `json:"epoch,omitempty"`
	Seq      uint64          `json:"seq,omitempty"`
	Head     string          `json:"head,omitempty"`
}

// Config wires a server.
type Config struct {
	Organisation string
	Rules        *policy.Rules
	Engine       policy.Engine // defaults to Rules
	Keys         KeyFile
	SigningKey   ed25519.PrivateKey
	JournalPath  string
	Log          *slog.Logger
	Now          func() time.Time
}

// Server is an http.Handler.
type Server struct {
	cfg Config
	mux *http.ServeMux

	mu       sync.Mutex
	j        *journal.Journal
	releases map[string]*Release
	order    []string
	idem     map[string]string
	gateways map[string]gatewayView
}

// New opens the audit record and returns a ready server.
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
	if cfg.Rules == nil || !ids.ValidName(cfg.Organisation) || len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, errors.New("server: organisation, policy and signing key are required")
	}
	s := &Server{cfg: cfg, releases: map[string]*Release{}, idem: map[string]string{}, gateways: map[string]gatewayView{}}
	j, err := journal.Open(cfg.JournalPath, func(e journal.Entry) error {
		var ev event
		if err := json.Unmarshal(e.Data, &ev); err != nil {
			return err
		}
		return s.apply(ev)
	})
	if err != nil {
		return nil, err
	}
	s.j = j
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	s.mux.HandleFunc("POST /api/v1/release-requests", s.create)
	s.mux.HandleFunc("GET /api/v1/release-requests/{id}", s.read)
	s.mux.HandleFunc("GET /api/v1/gateways/{gateway}/ledger", s.position)
	s.mux.HandleFunc("GET /api/v1/gateways/{gateway}/grants", s.collect)
	s.mux.HandleFunc("POST /api/v1/gateways/{gateway}/results", s.result)
	return s, nil
}

// Close releases the audit record.
func (s *Server) Close() error { return s.j.Close() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) write(ev event) error {
	if _, err := s.j.Append(ev); err != nil {
		return err
	}
	return s.apply(ev)
}

func (s *Server) apply(ev event) error {
	switch ev.Type {
	case "requested":
		if ev.Release == nil || ev.Release.ID == "" {
			return errors.New("incomplete request record")
		}
		r := *ev.Release
		r.idem, r.bodyHash = ev.Idem, ev.BodyHash
		s.releases[r.ID] = &r
		s.order = append(s.order, r.ID)
		if r.idem != "" {
			s.idem[r.KeyID+"/"+r.idem] = r.ID
		}
	case "granted":
		r := s.releases[ev.ID]
		if r == nil || r.envelope != nil || ev.Envelope == nil || ev.Expires == nil {
			return errors.New("invalid grant record")
		}
		r.Status, r.grantID, r.epoch, r.expires, r.envelope = StatusDeploying, ev.GrantID, ev.Epoch, *ev.Expires, ev.Envelope
	case "result":
		if ev.Result == nil || s.releases[ev.Result.RequestID] == nil {
			return errors.New("result for an unknown request")
		}
		r := s.releases[ev.Result.RequestID]
		r.Status, r.Reason = strings.ToLower(ev.Result.State), ev.Result.Reason
	case "gateway":
		s.gateways[ev.Gateway] = gatewayView{ev.Epoch, ev.Seq, ev.Head}
	case "ledger_rollback":
	default:
		return fmt.Errorf("unknown record type %q", ev.Type)
	}
	return nil
}

// view returns a copy with the time-dependent status filled in.
func (s *Server) view(r *Release) Release {
	v, now := *r, s.cfg.Now()
	switch {
	case v.Status == StatusPending && !now.Before(v.Created.Add(pendingLife)):
		v.Status, v.Reason = StatusExpired, "the deployment gateway did not collect the grant in time; nothing was deployed"
	case v.Status == StatusDeploying && now.After(v.expires.Add(resultWait)):
		v.Status, v.Reason = StatusUnknown, "the gateway never reported a result; check the target"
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
	if len(idem) > 100 {
		fail(w, 400, "INVALID_REQUEST", "Idempotency-Key is too long")
		return
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	if idem != "" {
		if id, seen := s.idem[key.ID+"/"+idem]; seen {
			old := s.releases[id]
			if old.bodyHash != hash {
				fail(w, 409, "IDEMPOTENCY_CONFLICT", "this Idempotency-Key was used for a different request")
				return
			}
			reply(w, 200, s.view(old))
			return
		}
	}
	rel := Release{ID: ids.New("rel_"), KeyID: key.ID, Level: 1, Request: q, Created: s.cfg.Now().UTC(), Status: StatusDenied}
	rel.Decision = s.cfg.Engine.Decide(policy.Input{Project: q.Project, Environment: q.Environment, Level: rel.Level})
	if rel.Decision.Allow {
		rel.Status, rel.Gateway = StatusPending, s.cfg.Rules.Environments[q.Environment].Gateway
		if rel.Gateway == "" || rel.Decision.Version == "" {
			fail(w, 503, "UNAVAILABLE", "no gateway or policy version for this environment; nothing was authorized")
			return
		}
	}
	if err := s.write(event{Type: "requested", Release: &rel, Idem: idem, BodyHash: hash}); err != nil {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	rel := s.releases[r.PathValue("id")]
	if rel == nil || rel.Request.Project != key.Project {
		fail(w, 404, "NOT_FOUND", "no such release request")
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
	s.mu.Lock()
	defer s.mu.Unlock()
	reply(w, 200, s.gateways[id])
}

// collect hands a gateway the grants addressed to it. Each request gets one
// signed grant, once; asking again returns the same grant.
func (s *Server) collect(w http.ResponseWriter, r *http.Request) {
	id, ok := s.gateway(w, r)
	if !ok {
		return
	}
	epoch, head := r.Header.Get("UCG-Ledger-Epoch"), r.Header.Get("UCG-Ledger-Head")
	seq, err := strconv.ParseUint(r.Header.Get("UCG-Ledger-Seq"), 10, 64)
	if err != nil || epoch == "" || len(epoch) > 100 || len(head) != 64 {
		fail(w, 400, "INVALID_REQUEST", "ledger epoch, sequence and head are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	last := s.gateways[id]
	if last.Epoch == epoch && (seq < last.Seq || (seq == last.Seq && head != last.Head)) {
		// An older copy of the ledger has forgotten which grants were used.
		_ = s.write(event{Type: "ledger_rollback", Gateway: id, Epoch: epoch, Seq: seq})
		s.cfg.Log.Error("gateway ledger went back in time", "gateway", id, "had", last.Seq, "has", seq)
		fail(w, 409, "LEDGER_ROLLBACK", "the gateway ledger is older than before; start a new epoch")
		return
	}
	if last != (gatewayView{epoch, seq, head}) {
		if err := s.write(event{Type: "gateway", Gateway: id, Epoch: epoch, Seq: seq, Head: head}); err != nil {
			s.unavailable(w, err)
			return
		}
	}
	now := s.cfg.Now().UTC()
	out := []grant.Envelope{}
	for _, rid := range s.order {
		rel := s.releases[rid]
		if rel.Gateway != id {
			continue
		}
		if s.view(rel).Status == StatusPending {
			if err := s.issue(rel, id, epoch, now); err != nil {
				s.unavailable(w, err)
				return
			}
		}
		if rel.Status == StatusDeploying && rel.epoch == epoch && now.Before(rel.expires) {
			out = append(out, *rel.envelope)
		}
	}
	reply(w, 200, map[string]any{"grants": out})
}

func (s *Server) issue(rel *Release, gateway, epoch string, now time.Time) error {
	ref, err := artifact.Parse(rel.Request.Artifact)
	if err != nil {
		return err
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
		return err
	}
	// The grant is on record before it leaves the server.
	return s.write(event{Type: "granted", ID: rel.ID, GrantID: g.ID, Epoch: epoch, Expires: &g.ExpiresAt, Envelope: &env})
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
	s.mu.Lock()
	defer s.mu.Unlock()
	rel := s.releases[res.RequestID]
	if rel == nil || rel.Gateway != id || rel.grantID == "" || rel.grantID != res.GrantID {
		fail(w, 404, "NOT_FOUND", "no such grant for this gateway")
		return
	}
	if rel.Status != StatusDeploying {
		if rel.Status == strings.ToLower(res.State) {
			reply(w, 200, map[string]string{"status": rel.Status}) // the same report again
			return
		}
		fail(w, 409, "RESULT_CONFLICT", "a different result is already recorded")
		return
	}
	if err := s.write(event{Type: "result", Result: &res, Gateway: id}); err != nil {
		s.unavailable(w, err)
		return
	}
	s.cfg.Log.Info("deployment result", "id", rel.ID, "state", res.State, "reason", res.Reason)
	reply(w, 200, map[string]string{"status": rel.Status})
}

// ---- helpers

func (s *Server) unavailable(w http.ResponseWriter, err error) {
	s.cfg.Log.Error("cannot continue", "error", err)
	fail(w, 503, "UNAVAILABLE", "UCG cannot record this now; nothing was authorized")
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, name, msg string) {
	reply(w, code, map[string]any{"error": map[string]string{"code": name, "message": msg, "correlation_id": ids.New("")}})
}
