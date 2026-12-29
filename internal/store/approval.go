package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/journal"
	"guardian/internal/roles"
)

var (
	// ErrNotApprover means that the person may not approve releases of this project and environment.
	ErrNotApprover = errors.New("you may not approve releases of this project in this environment")
	// ErrNoAccount means that nobody can tell whether the person started the run.
	ErrNoAccount = errors.New("UCG does not know your account in the CI system of this release; an owner must save it")
	// ErrOwnRelease means that the person started the run.
	ErrOwnRelease = errors.New("you started this release, so somebody else must approve it")
	// ErrNotWaiting means that the release does not wait for approvals (any more).
	ErrNotWaiting = errors.New("this release does not wait for an approval")
	// ErrNotApproved means that the approvals of a release are not enough now.
	ErrNotApproved = errors.New("a person who approved this release may not do that any more")
)

// Approval is the answer of one person to a release.
type Approval struct {
	Event   uint64    `json:"event,omitempty"` // its number in the audit record
	Time    time.Time `json:"time"`
	Issuer  string    `json:"issuer"`
	Person  string    `json:"subject"`
	Account string    `json:"account,omitempty"` // of the person in the CI system
	Comment string    `json:"comment,omitempty"`
}

// approver returns the account of a person who may approve r now. It was compared
// with who started the run. With ErrNoAccount and ErrOwnRelease, the person may still reject.
func (o *Organisation) approver(id personID, r *Release) (account string, err error) {
	m := o.admin.members[id]
	if !m.In(roles.ApproveReleases, r.Request.Project) || !slices.Contains(m.Approves, r.Request.Environment) {
		return "", ErrNotApprover
	}
	if !r.Identity.KnowsStarter() {
		return "", nil // so two different people are needed
	}
	account = m.Accounts[r.Identity.Issuer]
	name, same := strings.CutPrefix(account, r.Identity.StarterClaim+":")
	if !same {
		return "", ErrNoAccount
	}
	if strings.EqualFold(name, r.Identity.Starter) {
		return "", ErrOwnRelease
	}
	return account, nil
}

// enough reports whether the approvals of enough different people count now. People of
// another identity provider do not count: one person can be at both. Members who
// share a CI account are one person, also through another member.
func (o *Organisation) enough(r *Release, list []Approval) bool {
	n, counted := 0, map[personID]bool{}
	for _, a := range list {
		id := personID{a.Issuer, a.Person}
		if _, err := o.approver(id, r); err != nil || a.Issuer != list[len(list)-1].Issuer || counted[id] {
			continue
		}
		n++
		o.samePerson(id, counted)
	}
	return r.Decision.Approvals > 0 && n >= r.Decision.Approvals
}

// samePerson adds id and all members who share a CI account with it to seen.
func (o *Organisation) samePerson(id personID, seen map[personID]bool) {
	accounts := map[string]bool{}
	for more := []personID{id}; len(more) > 0; {
		for _, m := range more {
			seen[m] = true
			for issuer, a := range o.admin.members[m].Accounts {
				accounts[issuer+" "+strings.ToLower(a)] = true
			}
		}
		more = nil
		for other, m := range o.admin.members {
			for issuer, a := range m.Accounts {
				if !seen[other] && accounts[issuer+" "+strings.ToLower(a)] {
					more = append(more, other)
					break
				}
			}
		}
	}
}

// StillApproved returns ErrNotApproved when r needs approvals and they do not count any more.
func (o *Organisation) StillApproved(ctx context.Context, r *Release) error {
	return o.change(ctx, func() (*event, error) {
		if r.Decision.Waits() && !o.enough(r, r.Approvals) {
			return nil, ErrNotApproved
		}
		return nil, nil
	}, func(context.Context, pgx.Tx, uint64) error { return nil })
}

// Answer records that a person approves or rejects r, which waits for that. The rights of
// the person are those of this moment. An approval that changes nothing is not saved again.
func (o *Organisation) Answer(ctx context.Context, r *Release, a Approval, approve bool) error {
	id := personID{a.Issuer, a.Person}
	status, list := StatusRejected, r.Approvals
	return o.change(ctx, func() (*event, error) {
		account, err := o.approver(id, r)
		if err != nil && (approve || errors.Is(err, ErrNotApprover)) {
			return nil, err
		}
		a.Event, a.Account = 0, account
		if !approve {
			return &event{Type: "rejected", ID: r.ID, Approval: &a}, nil
		}
		before := slices.ContainsFunc(list, func(b Approval) bool { return personID{b.Issuer, b.Person} == id })
		list = append(slices.Clone(list), a)
		ready := o.enough(r, list)
		if before && !ready {
			return nil, nil
		}
		if status = StatusWaiting; ready {
			status = StatusPending
		}
		return &event{Type: "approved", ID: r.ID, Approval: &a, Enough: ready}, nil
	}, func(ctx context.Context, tx pgx.Tx, seq uint64) error {
		if seq == 0 {
			return nil
		}
		now, err := scan(tx.QueryRow(ctx, columns+"where id = $1", r.ID))
		if err != nil {
			return err
		}
		if now.Status != StatusWaiting || !same(now, r) {
			return ErrNotWaiting
		}
		if !approve {
			_, err = tx.Exec(ctx, "update releases set status = $2, reason = $3 where id = $1", r.ID, status, a.rejection())
			return err
		}
		list[len(list)-1].Event = seq
		b, err := json.Marshal(list)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "update releases set status = $2, approvals = $3 where id = $1", r.ID, status, b)
		return err
	})
}

// rejection is what the pipeline sees. It does not name the person.
func (a Approval) rejection() string {
	if a.Comment == "" {
		return "a person rejected this release"
	}
	return "a person rejected this release: " + a.Comment
}

// approved makes sure that the audit record has each approval of r, and no end of r after them.
func approved(ctx context.Context, tx pgx.Tx, r *Release) error {
	for _, a := range r.Approvals {
		var ev event
		e, err := entry(tx.QueryRow(ctx, entries+"where seq = $1", int64(a.Event)))
		if err == nil {
			ev, err = decode(e)
		}
		if err != nil || !e.Intact() || ev.Type != "approved" || ev.ID != r.ID || ev.Approval == nil {
			return fmt.Errorf("%w: release %s has an approval that nobody gave", ErrCorrupt, r.ID)
		}
		if ev.Approval.Event = a.Event; !same(ev.Approval, a) {
			return fmt.Errorf("%w: release %s has an approval that nobody gave", ErrCorrupt, r.ID)
		}
	}
	if len(r.Approvals) == 0 {
		return nil // it needed none
	}
	rows, err := tx.Query(ctx, entries+"where seq > $1 and position($2 in data::text) > 0 order by seq", int64(r.Approvals[0].Event), r.ID)
	if err != nil {
		return err
	}
	later, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (journal.Entry, error) { return entry(row) })
	if err != nil {
		return err
	}
	for _, e := range later {
		if ev, err := decode(e); err != nil || ev.ID == r.ID && (ev.Type == "rejected" || ev.Type == "expired") {
			return fmt.Errorf("%w: release %s ended already", ErrCorrupt, r.ID)
		}
	}
	return nil
}
