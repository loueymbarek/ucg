//go:build unix

// Package ledger is the gateway's own record of used grants. It is the only
// authority on whether a grant was used (ADR-0016).
package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	Type      string `json:"type"` // epoch, reserve, outcome, reported
	Epoch     string `json:"epoch,omitempty"`
	GrantID   string `json:"grant_id,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Digest    string `json:"digest,omitempty"`
	State     State  `json:"state,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Ledger is safe for concurrent use.
type Ledger struct {
	mu       sync.Mutex
	j        *journal.Journal
	epoch    string
	grants   map[string]*Record
	requests map[string]string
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
// It must be used after a ledger was restored from a backup.
func NewEpoch(path string) (epoch, archive string, err error) {
	if _, err := os.Stat(path); err == nil {
		lock, err := journal.Open(path, func(journal.Entry) error { return nil })
		if errors.Is(err, journal.ErrLocked) {
			return "", "", err // the gateway is still running
		}
		if lock != nil {
			defer lock.Close()
		}
		archive = fmt.Sprintf("%s.%s.old", path, time.Now().UTC().Format("20060102T150405.000000000"))
		if err := os.Rename(path, archive); err != nil {
			return "", "", err
		}
	}
	l, err := Open(path)
	if err != nil {
		return "", archive, err
	}
	defer l.Close()
	return l.Epoch(), archive, nil
}
