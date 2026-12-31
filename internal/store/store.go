// Package store keeps releases, gateway positions and the audit record.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"guardian/internal/grant"
	"guardian/internal/policy"
	"guardian/internal/roles"
)

// Release status values that are stored.
const (
	StatusDenied    = "denied"
	StatusWaiting   = "waiting_approval" // people must approve it first
	StatusRejected  = "rejected"         // by one of them
	StatusPending   = "pending"          // allowed, waiting for the gateway
	StatusExpired   = "expired"          // the gateway got no grant, and never will
	StatusDeploying = "deploying"        // the gateway has the grant
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusUnknown   = "unknown"
)

const pendingLife = 10 * time.Minute // how long an allowed release waits for its gateway

// ReleaseRequest is what a pipeline sends.
type ReleaseRequest struct {
	Project     string            `json:"project"`
	Environment string            `json:"environment"`
	Artifact    string            `json:"artifact"`
	Commit      string            `json:"commit,omitempty"`
	RunID       string            `json:"run_id,omitempty"`
	Params      map[string]string `json:"params,omitempty"`
}

// Release is a request and everything decided about it. The fields without a
// JSON name are never shown to a pipeline.
type Release struct {
	ID       string    `json:"id"`
	KeyID    string    `json:"pipeline_key_id"`
	Level    int       `json:"assurance_level"`
	Identity *Identity `json:"identity,omitempty"` // nil for a registered key
	// What the CI system itself said. Level L3 needs it. nil: UCG did not ask.
	CrossCheck *CrossCheck     `json:"cross_check,omitempty"`
	Request    ReleaseRequest  `json:"request"`
	Decision   policy.Decision `json:"decision"`
	Gateway    string          `json:"gateway,omitempty"`
	Created    time.Time       `json:"created"`
	Status     string          `json:"status"`
	Reason     string          `json:"reason,omitempty"`

	Approvals []Approval `json:"approvals,omitempty"` // not shown to a pipeline

	IdempotencyKey string `json:"-"`
	BodyHash       string `json:"-"`
	Grant          *Grant `json:"-"` // nil until a gateway collected it
}

// Until is when a release stops waiting for people, or for its gateway.
func (r *Release) Until() time.Time {
	if r.Status == StatusWaiting {
		return r.Created.Add(time.Duration(r.Decision.ApprovalMinutes) * time.Minute)
	}
	if n := len(r.Approvals); n > 0 {
		return r.Approvals[n-1].Time.Add(pendingLife)
	}
	return r.Created.Add(pendingLife)
}

// Identity is what the verified token of a pipeline said, in the words of its CI system.
type Identity struct {
	Pipeline     string `json:"pipeline"`  // name in the policy
	CISystem     string `json:"ci_system"` // name in the policy
	Issuer       string `json:"issuer"`
	Project      string `json:"project"`
	Branch       string `json:"branch"`
	PipelineFile string `json:"pipeline_file"`
	Run          string `json:"run"`
	Commit       string `json:"commit,omitempty"`
	TokenID      string `json:"token_id,omitempty"`

	StarterClaim string `json:"starter_claim,omitempty"` // name of the claim in the token
	Starter      string `json:"starter,omitempty"`       // the person who started the run
}

// KnowsStarter reports whether it is known who started the run.
func (i *Identity) KnowsStarter() bool { return i != nil && i.StarterClaim != "" && i.Starter != "" }

// CrossCheck is what the CI system said when UCG asked about the run of a token.
type CrossCheck struct {
	Confirmed  bool      `json:"confirmed"`
	Time       time.Time `json:"time"`
	Detail     string    `json:"detail,omitempty"` // why it is not confirmed
	Connection string    `json:"connection,omitempty"`
	Commit     string    `json:"commit,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"` // about who can change the branch
}

// String is what the audit record says.
func (c *CrossCheck) String() string {
	switch {
	case c == nil:
		return ""
	case !c.Confirmed:
		return "not confirmed by the CI system: " + c.Detail
	}
	s := "the CI system confirmed the run"
	if len(c.Warnings) > 0 {
		s += ", but " + strings.Join(c.Warnings, ", and ")
	}
	return s
}

// Grant is the one grant that was signed for a release.
type Grant struct {
	ID       string
	Epoch    string
	Expires  time.Time
	Envelope grant.Envelope

	Confirmed *time.Time // when the CI system confirmed the run for the last time; only for level L3
}

// Result is what a gateway reports.
type Result struct {
	RequestID string `json:"request_id"`
	GrantID   string `json:"grant_id"`
	State     string `json:"state"` // SUCCEEDED, FAILED or UNKNOWN
	Reason    string `json:"reason,omitempty"`
}

// Position is the last ledger position a gateway showed.
type Position struct {
	Epoch string `json:"epoch"`
	Seq   uint64 `json:"seq"`
	Head  string `json:"head"`
}

var (
	// ErrNotFound means that there is no such record.
	ErrNotFound = errors.New("not found")
	// ErrUnsure means that the database did not confirm a change. It may be saved.
	ErrUnsure = errors.New("the database did not confirm the change")
	// ErrLocked means that another server uses the database.
	ErrLocked = errors.New("another ucg-server is using this database")
	// ErrCorrupt means that stored records were damaged, edited or lost.
	ErrCorrupt = errors.New("the database was damaged, edited or restored")
	// ErrMigration means that this program and the database do not fit together.
	ErrMigration = errors.New("the database structure does not fit this program")
	// ErrNoOrganisation means that the database has no organisation with this name.
	ErrNoOrganisation = errors.New("this organisation is not in the database; add it with: ucg-server organisation add")
	// ErrPowerful means that the server's database user could get around the separation.
	ErrPowerful = errors.New("the server needs its own database user with only the rights that ucg-server migrate gives")
	// ErrUnprotected means that a protection of the tables was removed or forgotten.
	ErrUnprotected = errors.New("a table lost its row-level security, or the audit events lost their protection")

	errDurable = errors.New("the database does not write safely to disk: fsync and synchronous_commit must be on")
)

// Store is what the server needs, for one organisation. Each change is saved with its audit event, or
// not at all. After ErrUnsure it is one of the two, and reading again shows which.
type Store interface {
	// Release returns ErrNotFound when there is none.
	Release(ctx context.Context, id string) (*Release, error)
	// Repeated finds the release that a pipeline key already made with an idempotency key.
	Repeated(ctx context.Context, keyID, idempotencyKey string) (*Release, error)
	// Open lists, oldest first and at most 1000, the releases of a gateway that wait for a grant, or
	// whose grant has not expired at now.
	Open(ctx context.Context, gateway string, now time.Time) ([]*Release, error)
	// Waiting lists, oldest first and at most 100, the releases of a gateway that wait for people.
	Waiting(ctx context.Context, gateway string) ([]*Release, error)
	// NotGranted lists every release that waits for people or for its gateway.
	NotGranted(ctx context.Context) ([]*Release, error)
	// Unfinished lists, newest first and at most 100, the releases of a pipeline key that wait
	// for people or for a grant, or whose grant has not expired at now.
	Unfinished(ctx context.Context, keyID string, now time.Time) ([]*Release, error)
	// Position returns an empty position for a gateway that never called.
	Position(ctx context.Context, gateway string) (Position, error)

	AddRelease(ctx context.Context, r *Release) error
	// Answer records that a person approves or rejects a waiting release.
	Answer(ctx context.Context, r *Release, a Approval, approve bool) error
	// StillApproved returns ErrNotApproved when r needs approvals and they do not count any more.
	StillApproved(ctx context.Context, r *Release) error
	// AddGrant records the grant of a pending release, once. It returns ErrNotApproved when
	// approvals are needed and do not count any more.
	AddGrant(ctx context.Context, r *Release, g Grant) error
	// Expire records that a waiting or pending release will never get a grant. It returns
	// ErrNotFound when the release is neither any more.
	Expire(ctx context.Context, id, reason string) error
	// AddResult records the result of a release that is being deployed, once.
	AddResult(ctx context.Context, gateway string, r Result) error
	SetPosition(ctx context.Context, gateway string, p Position) error
	// AddRollback records that a gateway showed an old ledger. It has
	// a limit for one hour of its own.
	AddRollback(ctx context.Context, gateway string, p Position, number string) error

	// AddEvidence saves evidence once, and returns the one that is kept.
	AddEvidence(ctx context.Context, e *Evidence) (kept *Evidence, fresh bool, err error)
	// EvidenceOf lists the evidence about a file for a project, without the envelopes.
	EvidenceOf(ctx context.Context, project, digest string) (list []Evidence, more bool, err error)

	// EvidenceFor lists what can decide about a check: first what these keys signed, the newest first.
	EvidenceFor(ctx context.Context, project, digest, check string, keys []string) ([]Evidence, error)
	// EvidenceEnvelope returns the signed text of evidence.
	EvidenceEnvelope(ctx context.Context, id string) (json.RawMessage, error)

	// RecordKey, SetPolicy and AddRefusal only write to the audit record.
	RecordKey(ctx context.Context, k Key) error
	HasKey(id string) bool
	SetPolicy(ctx context.Context, p Policy) error
	AddRefusal(ctx context.Context, r Refusal) error

	AddSession(ctx context.Context, s Session, created, used time.Time) error
	Session(ctx context.Context, hash string, created, used, now time.Time) (Session, error)
	EndSession(ctx context.Context, s Session) error

	Member(ctx context.Context, issuer, subject string) (Member, error)
	Members(ctx context.Context, issuer string) ([]Member, error)
	SetMember(ctx context.Context, by By, m Member) error
	RemoveMember(ctx context.Context, by By, issuer, subject string) error

	// Connections lists the connections to CI systems with their encrypted tokens, the oldest first.
	Connections(ctx context.Context) ([]Connection, error)
	AddConnection(ctx context.Context, by By, c Connection) error
	// ReplaceToken and RemoveConnection return ErrNotFound for a connection that was removed.
	ReplaceToken(ctx context.Context, by By, id, address string, token []byte, now time.Time) error
	RemoveConnection(ctx context.Context, by By, id string, now time.Time) error
	// DeleteConnections deletes what is left of connections that were removed before a time.
	DeleteConnections(ctx context.Context, before time.Time) (int, error)

	// What UCG read from a CI system. The changes need the time of the token that was used, and return
	// ErrNotFound when the connection has another one now, or none.
	Checks(ctx context.Context) (map[string]Check, error)
	SetCheck(ctx context.Context, token time.Time, c Check) error
	SetCopies(ctx context.Context, connection string, token time.Time, repository string, list []Copy) error
	KeepCopies(ctx context.Context, connection string, token time.Time, repositories []string) error
	SetRun(ctx context.Context, connection string, token time.Time, repository, run string, list []Copy) error

	// Secrets for messages of CI systems, and the messages.
	Webhooks(ctx context.Context) (map[string]Webhook, error)
	SetWebhook(ctx context.Context, by By, w Webhook) error
	RemoveWebhook(ctx context.Context, by By, connection string) error
	AddMessage(ctx context.Context, connection string, secret time.Time, m Message) (fresh bool, err error)
	Messages(ctx context.Context, connection, before string, limit int) ([]Message, error)
	WaitingMessages(ctx context.Context, connection string, now time.Time, limit int) ([]Message, error)
	ConnectionsWithMessages(ctx context.Context, now time.Time) (map[string]bool, error)
	SetMessages(ctx context.Context, connection string, token time.Time, list []Message) error
	Copies(ctx context.Context, connection, repository, kind, before string, limit int) ([]Copy, error)
	Releases(ctx context.Context, g roles.Grant, before string, limit int) ([]*Release, error)
	Events(ctx context.Context, before uint64, limit int) (list []AuditEvent, next uint64, err error)
}
