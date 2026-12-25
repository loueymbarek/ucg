package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Session is one signed-in person in one browser.
type Session struct {
	Hash    string // of the cookie
	Issuer  string
	Subject string // the fixed ID of the person at the issuer
	Name    string // only to show, and not in the audit record
	Created time.Time
	Used    time.Time
}

// signed is what the audit record keeps about a session.
type signed struct {
	Issuer  string    `json:"issuer"`
	Subject string    `json:"subject"`
	Session string    `json:"session_sha256"`
	Created time.Time `json:"created"`
}

func (s Session) signed() *signed { return &signed{s.Issuer, s.Subject, s.Hash, s.Created.UTC()} }

// useStep is how exactly the last use of a session is saved.
const useStep = time.Minute

// maxSkew is how far in the future a session can be. The clock was set back
// when it is more, and then nobody knows how old the session is.
const maxSkew = 5 * time.Minute

// AddSession records that a person signed in. It removes the sessions that were
// created before created, or last used before used.
func (o *Organisation) AddSession(ctx context.Context, s Session, created, used time.Time) error {
	var old []string
	err := o.tx(ctx, &event{Type: "signed_in", Person: s.signed()}, func(ctx context.Context, tx pgx.Tx, seq uint64) error {
		rows, _ := tx.Query(ctx, "delete from sessions where created <= $1 or used <= $2 returning cookie_sha256", created, used)
		var err error
		if old, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "insert into sessions (tenant_id, cookie_sha256, signed_in_seq, issuer, subject, name, created, used) values ($1, $2, $3, $4, $5, $6, $7, $7)",
			o.id, s.Hash, seq, s.Issuer, s.Subject, s.Name, s.Created)
		return err
	})
	if err != nil {
		return err
	}
	for _, h := range old {
		o.sessions.Delete(h)
	}
	o.sessions.Store(s.Hash, personID{s.Issuer, s.Subject})
	return nil
}

// Session finds a session that was created after created and used after used, and
// notes that it is used now. It returns ErrNotFound when there is none. A session
// that is seen too late, or before it began, ends for good.
func (o *Organisation) Session(ctx context.Context, hash string, created, used, now time.Time) (Session, error) {
	s := Session{Hash: hash}
	if _, there := o.sessions.Load(hash); !there {
		return s, ErrNotFound // without work for the database: anybody can send a cookie
	}
	late := false
	err := o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		var seq int64
		err := tx.QueryRow(ctx, "select signed_in_seq, issuer, subject, name, created, used from sessions where cookie_sha256 = $1", hash).
			Scan(&seq, &s.Issuer, &s.Subject, &s.Name, &s.Created, &s.Used)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		limit := now.Add(maxSkew)
		if late = !s.Created.After(created) || !s.Used.After(used) || s.Created.After(limit) || s.Used.After(limit); late {
			_, err = tx.Exec(ctx, "delete from sessions where cookie_sha256 = $1", hash)
			return err
		}
		// A person is only who the audit record says.
		e, err := entry(tx.QueryRow(ctx, entries+"where seq = $1", seq))
		if err != nil {
			return err
		}
		if ev, err := decode(e); err != nil || !e.Intact() || ev.Type != "signed_in" || ev.Person == nil || !same(ev.Person, s.signed()) {
			return fmt.Errorf("%w: a session is not the one that was recorded", ErrCorrupt)
		}
		s.Created, s.Used = s.Created.UTC(), s.Used.UTC()
		if now.Sub(s.Used) < useStep {
			return nil
		}
		s.Used = now
		_, err = tx.Exec(ctx, "update sessions set used = $2 where cookie_sha256 = $1", hash, now)
		return err
	})
	if err == nil && late {
		o.sessions.Delete(hash)
		return s, ErrNotFound
	}
	return s, err
}

// EndSession records that a person signed out. The cookie never works again.
func (o *Organisation) EndSession(ctx context.Context, s Session) error {
	err := o.tx(ctx, &event{Type: "signed_out", Person: s.signed()}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		tag, err := tx.Exec(ctx, "delete from sessions where cookie_sha256 = $1", s.Hash)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return err
	})
	if err == nil {
		o.sessions.Delete(s.Hash)
	}
	return err
}

// loadSessions remembers which cookies exist. A row whose session ended in the
// audit record was put back, and does not count.
func (o *Organisation) loadSessions(ctx context.Context, tx pgx.Tx) error {
	rows, _ := tx.Query(ctx, "select cookie_sha256 from sessions")
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, h := range list {
		if person, open := o.admin.signedIn[h]; open {
			o.sessions.Store(h, person)
		}
	}
	o.admin.signedIn = nil // needed only now
	return err
}
