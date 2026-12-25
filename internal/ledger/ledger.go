//go:build unix

// Package ledger is the gateway's own record of used grants. It is the only
// authority on whether a grant was used (ADR-0016).
package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"guardian/internal/ids"
	"guardian/internal/journal"
)

// State of a grant. No state allows a second use.
type State string

const (
	Reserved  State = "RESERVED"
	Succeeded State = "SUCCEEDED"
	Failed    State = "FAILED"
	Unknown   State = "UNKNOWN"
)

// ErrUsed means the grant, or another grant for the same request, was already reserved.
var ErrUsed = errors.New("grant was already used")

// Record is the current state of one grant.
type Record struct {
	GrantID   string `json:"grant_id"`
	RequestID string `json:"request_id"`
	Digest    string `json:"digest"`
	State     State  `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Reported  bool   `json:"reported"`
	Seq       uint64 `json:"seq"`
}

type event struct {
	Type      string `json:"type"` // epoch, reserve, outcome, reported, policy
	Epoch     string `json:"epoch,omitempty"`
	GrantID   string `json:"grant_id,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Digest    string `json:"digest,omitempty"`
	State     State  `json:"state,omitempty"`
	Reason    string `json:"reason,omitempty"`

	SignedAt *time.Time `json:"signed_at,omitempty"`
	Content  string     `json:"content,omitempty"`
}

// policy is the newest policy that was used.
type policy struct {
	at      time.Time
	content string
}

// Ledger is safe for concurrent use.
type Ledger struct {
	mu       sync.Mutex
	j        *journal.Journal
	epoch    string
	grants   map[string]*Record
	requests map[string]string
	policy   policy
	hashes   []string // hash of entry n is at n-1
}

// Open loads a ledger. A new file gets a new random epoch, so a lost ledger can
// never accept a grant made for the old one. Grants left RESERVED by a crash
// become UNKNOWN: the gateway cannot prove what happened to them.
func Open(path string) (*Ledger, error) {
	l := &Ledger{grants: map[string]*Record{}, requests: map[string]string{}}
	j, err := journal.Open(path, l.replay)
	if err != nil {
		return nil, err
	}
	l.j = j
	if l.epoch == "" {
		if err := l.write(event{Type: "epoch", Epoch: ids.New("ep_")}); err != nil {
			j.Close()
			return nil, err
		}
	}
	for _, r := range l.Records() {
		if r.State == Reserved {
			if err := l.Finish(r.GrantID, Unknown, "gateway stopped during the deployment; check the target"); err != nil {
				j.Close()
				return nil, err
			}
		}
	}
	return l, nil
}

func (l *Ledger) replay(e journal.Entry) error {
	var ev event
	if err := json.Unmarshal(e.Data, &ev); err != nil {
		return err
	}
	return l.apply(ev, e)
}

func (l *Ledger) apply(ev event, e journal.Entry) error {
	if err := l.change(ev, e.Seq); err != nil {
		return err
	}
	l.hashes = append(l.hashes, e.Hash)
	return nil
}

func (l *Ledger) change(ev event, seq uint64) error {
	if ev.Type == "epoch" {
		if l.epoch != "" || ev.Epoch == "" {
			return errors.New("unexpected epoch record")
		}
		l.epoch = ev.Epoch
		return nil
	}
	if l.epoch == "" {
		return errors.New("ledger does not start with an epoch")
	}
	if ev.Type == "reserve" {
		if l.used(ev.GrantID, ev.RequestID) {
			return ErrUsed
		}
		l.grants[ev.GrantID] = &Record{GrantID: ev.GrantID, RequestID: ev.RequestID, Digest: ev.Digest, State: Reserved, Seq: seq}
		l.requests[ev.RequestID] = ev.GrantID
		return nil
	}
	if ev.Type == "policy" {
		if ev.SignedAt == nil || ev.Content == "" || !ev.SignedAt.After(l.policy.at) {
			return errors.New("invalid policy record")
		}
		l.policy = policy{*ev.SignedAt, ev.Content}
		return nil
	}
	r := l.grants[ev.GrantID]
	switch {
	case r == nil:
		return fmt.Errorf("%s for an unknown grant", ev.Type)
	case ev.Type == "outcome" && r.State == Reserved && (ev.State == Succeeded || ev.State == Failed || ev.State == Unknown):
		r.State, r.Reason, r.Seq = ev.State, ev.Reason, seq
	case ev.Type == "reported" && r.State != Reserved:
		r.Reported, r.Seq = true, seq
	default:
		return fmt.Errorf("invalid %s record", ev.Type)
	}
	return nil
}

func (l *Ledger) used(grantID, requestID string) bool {
	_, g := l.grants[grantID]
	_, r := l.requests[requestID]
	return g || r
}

// Used reports whether a grant, or another one for the same request, was reserved.
func (l *Ledger) Used(grantID, requestID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.used(grantID, requestID)
}

// write stores the event first and only then changes the state in memory.
func (l *Ledger) write(ev event) error {
	e, err := l.j.Append(ev)
	if err != nil {
		return err
	}
	return l.apply(ev, e)
}

// Reserve claims a grant. When it returns nil the claim is on disk, and no other
// call can ever claim the same grant or the same release request.
func (l *Ledger) Reserve(grantID, requestID, digest string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if grantID == "" || requestID == "" {
		return errors.New("grant and request identifiers are required")
	}
	if l.used(grantID, requestID) {
		return ErrUsed
	}
	return l.write(event{Type: "reserve", GrantID: grantID, RequestID: requestID, Digest: digest})
}

// Finish records the outcome of a reserved grant.
func (l *Ledger) Finish(grantID string, s State, reason string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.grants[grantID]
	if r == nil || r.State != Reserved || s == Reserved {
		return errors.New("only a reserved grant can be finished")
	}
	return l.write(event{Type: "outcome", GrantID: grantID, State: s, Reason: reason})
}

// MarkReported notes that the server has received the outcome.
func (l *Ledger) MarkReported(grantID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.grants[grantID]
	if r == nil || r.State == Reserved {
		return errors.New("grant has no outcome yet")
	}
	if r.Reported {
		return nil
	}
	return l.write(event{Type: "reported", GrantID: grantID})
}

// ErrPolicyOld means a newer policy was used before.
var ErrPolicyOld = errors.New("the policy is older than one that this gateway already used")

// ErrNoPolicy means that nothing says which policy was the newest.
var ErrNoPolicy = errors.New("no earlier policy is known")

// KnowsPolicy reports whether a policy was ever used.
func (l *Ledger) KnowsPolicy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.policy.content != ""
}

// UsePolicy remembers the newest policy, by when it was signed and by the hash of
// its content. It refuses an older one, and another one of the same time.
func (l *Ledger) UsePolicy(signedAt time.Time, content string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if signedAt.IsZero() || content == "" {
		return errors.New("the policy has no time or content")
	}
	if signedAt.Equal(l.policy.at) && content == l.policy.content {
		return nil
	}
	if !signedAt.After(l.policy.at) {
		return ErrPolicyOld
	}
	return l.write(event{Type: "policy", SignedAt: &signedAt, Content: content})
}

// Records returns every grant, oldest change first.
func (l *Ledger) Records() []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Record, 0, len(l.grants))
	for _, r := range l.grants {
		out = append(out, *r)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Seq < out[b].Seq })
	return out
}

func (l *Ledger) Epoch() string { return l.epoch }

// Position returns the number and hash of the last entry.
func (l *Ledger) Position() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.hashes)
	return uint64(n), l.hashes[n-1]
}

// Contains reports whether entry seq exists and has this hash. An older copy of
// the ledger, or one that continued differently, does not.
func (l *Ledger) Contains(seq uint64, hash string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return seq > 0 && seq <= uint64(len(l.hashes)) && l.hashes[seq-1] == hash
}

func (l *Ledger) Close() error { return l.j.Close() }

// NewEpoch archives the ledger at path and starts an empty one with a new epoch.
// It must be used after a ledger was restored from a backup. The newest policy
// stays known. The old ledger stays in place until the new one is complete.
// damage says what could not be read in the old one, or that it knew no policy, or
// is nil. With an epoch and an error, the new ledger is active, but may not survive
// a power failure.
func NewEpoch(path string) (epoch, archive string, damage, err error) {
	var newest policy
	_, err = os.Stat(path)
	there := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", nil, err
	}
	if there {
		var lock *journal.Journal
		lock, damage = journal.Open(path, func(journal.Entry) error { return nil })
		if errors.Is(damage, journal.ErrLocked) {
			return "", "", nil, damage // the gateway is still running
		}
		if lock != nil {
			defer lock.Close()
		}
		if newest, err = newestPolicy(path); err != nil {
			return "", "", nil, err
		}
	}
	if newest.content == "" {
		damage = errors.Join(damage, ErrNoPolicy)
	}
	next := path + ".new"
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) { // of an earlier try
		return "", "", nil, err
	}
	l, err := Open(next)
	if err != nil {
		return "", "", nil, err
	}
	if newest.content != "" {
		err = l.UsePolicy(newest.at, newest.content)
	}
	if err = errors.Join(err, l.Close()); err != nil {
		return "", "", nil, err
	}
	if there {
		archive = fmt.Sprintf("%s.%s.old", path, time.Now().UTC().Format("20060102T150405.000000000"))
		if err := os.Link(path, archive); err != nil {
			return "", "", nil, err
		}
	}
	if there {
		err = os.Rename(next, path)
	} else if err = os.Link(next, path); err == nil { // unlike a rename, never replaces the file of a gateway that starts now
		err = os.Remove(next)
	}
	if err != nil {
		return "", archive, damage, err
	}
	// The new ledger is active now, so an error must not hide the rest.
	dir, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = errors.Join(dir.Sync(), dir.Close())
	}
	return l.Epoch(), archive, damage, err
}

// newestPolicy looks at every entry that is still intact, also after a damaged one.
func newestPolicy(path string) (newest policy, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return newest, err
	}
	for line := range bytes.Lines(b) {
		var e journal.Entry
		var ev event
		if json.Unmarshal(line, &e) != nil || !e.Intact() || json.Unmarshal(e.Data, &ev) != nil {
			continue
		}
		if ev.Type == "policy" && ev.SignedAt != nil && ev.SignedAt.After(newest.at) {
			newest = policy{*ev.SignedAt, ev.Content}
		}
	}
	return newest, nil
}
