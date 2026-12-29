package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"guardian/internal/journal"
	"guardian/internal/roles"
)

var (
	// ErrNotAllowed means that this person may not change this (any more).
	ErrNotAllowed = errors.New("only a tenant owner can change this")
	// ErrOwnApprovals means that somebody changes what they may approve, or their own accounts.
	ErrOwnApprovals = errors.New("nobody can change their own approves and accounts; another owner must do it")
	// ErrLastOwner means that nobody would be left who can change members.
	ErrLastOwner = errors.New("this is the last tenant owner; add another one first")
)

// Member is a person with a role, by the fixed ID at one identity provider.
type Member struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
	roles.Grant
}

func (m Member) id() personID { return personID{m.Issuer, m.Subject} }

type personID struct{ issuer, subject string }

// By says who changes a member: a signed-in person, or a command on the server.
type By struct {
	Issuer   string `json:"issuer,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Computer string `json:"computer_user,omitempty"` // a claim
}

type memberChange struct {
	Member
	By By `json:"by"`
}

// can reports whether by may do something at this moment.
func (o *Organisation) can(by By, a roles.Action) bool {
	if by.Subject == "" && by.Issuer == "" {
		return by.Computer != ""
	}
	return o.admin.members[personID{by.Issuer, by.Subject}].May(a)
}

// lastOwner reports whether nobody else at this provider can change members.
func (o *Organisation) lastOwner(id personID) bool {
	if !o.admin.members[id].May(roles.ManageMembers) {
		return false
	}
	for other, m := range o.admin.members {
		if other != id && other.issuer == id.issuer && m.May(roles.ManageMembers) {
			return false
		}
	}
	return true
}

// approvals is the part of a role that decides about approvals.
func approvals(m Member) roles.Grant { return roles.Grant{Approves: m.Approves, Accounts: m.Accounts} }

const removeMember = "delete from members where issuer = $1 and subject = $2"

// SetMember gives a person a role, instead of the one before.
func (o *Organisation) SetMember(ctx context.Context, by By, m Member) error {
	if m.Issuer == "" || m.Subject == "" {
		return errors.New("a member needs an identity provider and an ID")
	}
	if err := m.Check(); err != nil {
		return err
	}
	return o.change(ctx, func() (*event, error) {
		switch old, there := o.admin.members[m.id()]; {
		case !o.can(by, roles.ManageMembers):
			return nil, ErrNotAllowed
		case there && same(old, m):
			return nil, nil
		case by.Subject != "" && personID{by.Issuer, by.Subject} == m.id() && !same(approvals(old), approvals(m)):
			return nil, ErrOwnApprovals
		case o.lastOwner(m.id()) && !m.May(roles.ManageMembers):
			return nil, ErrLastOwner
		}
		return &event{Type: "member_set", Member: &memberChange{m, by}}, nil
	}, func(ctx context.Context, tx pgx.Tx, seq uint64) error {
		if seq == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, removeMember, m.Issuer, m.Subject); err != nil {
			return err
		}
		accounts := []byte("{}")
		if len(m.Accounts) > 0 {
			var err error
			if accounts, err = json.Marshal(m.Accounts); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "insert into members (tenant_id, issuer, subject, role, projects, all_projects, approves, accounts) values ($1, $2, $3, $4, $5, $6, $7, $8)",
			o.id, m.Issuer, m.Subject, string(m.Role), append([]string{}, m.Projects...), m.AllProjects, append([]string{}, m.Approves...), accounts)
		return err
	})
}

// RemoveMember takes every right of a person away, and ends their sessions.
func (o *Organisation) RemoveMember(ctx context.Context, by By, issuer, subject string) error {
	id := personID{issuer, subject}
	err := o.change(ctx, func() (*event, error) {
		m, there := o.admin.members[id]
		switch {
		case !o.can(by, roles.ManageMembers):
			return nil, ErrNotAllowed
		case !there:
			return nil, ErrNotFound
		case o.lastOwner(id):
			return nil, ErrLastOwner
		}
		return &event{Type: "member_removed", Member: &memberChange{m, by}}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		if _, err := tx.Exec(ctx, removeMember, issuer, subject); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "delete from sessions where issuer = $1 and subject = $2", issuer, subject)
		return err
	})
	if err != nil {
		return err
	}
	o.forget(id)
	return nil
}

// forget ends the sessions of a person in memory. A row that was hidden from the
// removal can then not come back.
func (o *Organisation) forget(id personID) {
	o.sessions.Range(func(hash, person any) bool {
		if person == id {
			o.sessions.Delete(hash)
		}
		return true
	})
}

func members(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Member, error) {
	rows, _ := tx.Query(ctx, "select issuer, subject, role, projects, all_projects, approves, accounts from members "+where, args...)
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (m Member, err error) {
		var accounts []byte
		if err := row.Scan(&m.Issuer, &m.Subject, &m.Role, &m.Projects, &m.AllProjects, &m.Approves, &accounts); err != nil || json.Unmarshal(accounts, &m.Accounts) != nil {
			// UCG never writes such a row. Only this organisation stops.
			return m, fmt.Errorf("%w: a member cannot be read", ErrCorrupt)
		}
		if len(m.Projects) == 0 {
			m.Projects = nil
		}
		if len(m.Approves) == 0 {
			m.Approves = nil
		}
		if len(m.Accounts) == 0 {
			m.Accounts = nil
		}
		return m, nil
	})
}

// recorded compares rows with the audit events, for the people that belongs selects.
func (a *admin) recorded(list []Member, belongs func(personID) bool) error {
	n := 0
	for id := range a.members {
		if belongs(id) {
			n++
		}
	}
	if n != len(list) {
		return fmt.Errorf("%w: a member is missing or was added", ErrCorrupt)
	}
	for _, m := range list {
		if want, there := a.members[m.id()]; !there || !same(want, m) {
			return fmt.Errorf("%w: a member differs from the audit events", ErrCorrupt)
		}
	}
	return nil
}

// Member returns the role of a person now, or ErrNotFound.
func (o *Organisation) Member(ctx context.Context, issuer, subject string) (m Member, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err := members(ctx, tx, "where issuer = $1 and subject = $2", issuer, subject)
		if err != nil {
			return err
		}
		if err := o.admin.recorded(list, func(id personID) bool { return id == personID{issuer, subject} }); err != nil {
			return err
		}
		if len(list) == 0 {
			return ErrNotFound
		}
		m = list[0]
		return nil
	})
	return m, err
}

// Members lists the people of one identity provider who have a role.
func (o *Organisation) Members(ctx context.Context, issuer string) (list []Member, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		if list, err = members(ctx, tx, `where issuer = $1 order by subject collate "C"`, issuer); err != nil {
			return err
		}
		return o.admin.recorded(list, func(id personID) bool { return id.issuer == issuer })
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// Releases lists the newest releases of the projects in g, older than the release before.
func (o *Organisation) Releases(ctx context.Context, g roles.Grant, before string, limit int) (list []*Release, err error) {
	if !storable(before) {
		return nil, nil
	}
	where, args := releasesOf(g, before, limit)
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = releases(ctx, tx, where, args...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// releasesOf makes the condition for Releases.
func releasesOf(g roles.Grant, before string, limit int) (string, []any) {
	args := []any{before, limit}
	mine := ""
	if !g.AllProjects {
		mine = " and project = any($3)"
		args = append(args, append([]string{}, g.Projects...))
	}
	// "before" of another project is like one that does not exist.
	return "where ($1 = '' or requested_seq < (select requested_seq from releases where id = $1" + mine + "))" + mine + " order by requested_seq desc limit $2", args
}

// Events returns the audit events before an event, or the newest ones when
// before is 0: at most limit, oldest first. next is the value of before for the
// events before these, or 0. It checks what it returns and its place in the
// chain; Audit checks everything.
func (o *Organisation) Events(ctx context.Context, before uint64, limit int) (list []AuditEvent, next uint64, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		seq, hash := o.seq, o.head // the end of the chain that this server knows
		if before > 0 && before <= seq {
			e, err := entry(tx.QueryRow(ctx, entries+"where seq = $1", int64(before)))
			if err != nil {
				return err
			}
			if !e.Intact() {
				return fmt.Errorf("%w: audit event %d", ErrCorrupt, before)
			}
			seq, hash = e.Seq-1, e.Prev
		}
		rows, _ := tx.Query(ctx, entries+"where seq <= $1 order by seq desc limit $2", int64(seq), limit)
		found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (journal.Entry, error) { return entry(row) })
		if err != nil {
			return err
		}
		if len(found) != int(min(seq, uint64(limit))) {
			return fmt.Errorf("%w: an audit event is missing", ErrCorrupt)
		}
		releases := map[string]origin{}
		for _, e := range found {
			ev, err := decode(e)
			if err != nil || e.Seq != seq || e.Hash != hash || !e.Intact() {
				return fmt.Errorf("%w: audit event %d", ErrCorrupt, seq)
			}
			seq, hash = e.Seq-1, e.Prev
			if slices.Contains([]string{"granted", "result", "expired", "approved", "rejected"}, ev.Type) {
				var r origin
				if err := tx.QueryRow(ctx, "select gateway, assurance_level from releases where id = $1", ev.release()).Scan(&r.gateway, &r.level); err != nil {
					return err
				}
				releases[ev.release()] = r
			}
			list = append(o.lines(e, ev, releases), list...)
		}
		if seq > 0 {
			next = seq + 1
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return list, next, nil
}
