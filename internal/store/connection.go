package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/roles"
)

var (
	// ErrName means that another connection has the name.
	ErrName = errors.New("another connection has this name")
	// ErrTooMany means that an organisation has too many connections.
	ErrTooMany = errors.New("there are too many connections; remove one first")
	// ErrTooManyKept means that too many removed connections are still kept.
	ErrTooManyKept = errors.New("there are too many removed connections; wait, or make keep_removed_connections_days in the policy shorter")
)

const (
	maxConnections = 100  // that are in use
	maxKept        = 1000 // with the removed ones
)

// Connection is a CI system that UCG may ask. Its token is encrypted before it comes here.
type Connection struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	CISystem   string    `json:"ci_system"` // its name in the policy
	Address    string    `json:"address"`   // where the token goes
	Created    time.Time `json:"created"`
	TokenSince time.Time `json:"token_since"`
	Removed    time.Time `json:"removed,omitzero"` // then there is no token any more
	Token      []byte    `json:"-"`                // encrypted
}

type connectionChange struct {
	Connection
	Token string `json:"encrypted_token_sha256,omitempty"` // to notice a row that was changed
	By    By     `json:"by,omitzero"`
}

func (c Connection) change(by By) *connectionChange {
	v := &connectionChange{Connection: c, By: by}
	v.Connection.Token = nil
	if c.Removed.IsZero() {
		sum := sha256.Sum256(c.Token)
		v.Token = hex.EncodeToString(sum[:])
	}
	return v
}

// possible reports whether a change of a connection can come after the ones before it.
func (a *admin) possibleConnection(kind string, c *connectionChange) bool {
	if c == nil || c.ID == "" || c.Removed.IsZero() != (c.Token != "") {
		return false
	}
	old, there := a.connections[c.ID]
	switch kind {
	case "connection_added":
		return !there && c.Removed.IsZero()
	case "connection_token":
		return there && old.Removed.IsZero() && c.Removed.IsZero()
	case "connection_removed":
		return there && old.Removed.IsZero() && !c.Removed.IsZero()
	}
	return !old.Removed.IsZero() // connection_deleted; one that never was has no time
}

const deleteConnection = "delete from connections where id = $1"

// setConnection writes the row of a connection instead of the one before.
func (o *Organisation) setConnection(ctx context.Context, tx pgx.Tx, c Connection) error {
	if _, err := tx.Exec(ctx, deleteConnection, c.ID); err != nil {
		return err
	}
	var removed *time.Time
	if !c.Removed.IsZero() {
		removed, c.Token = &c.Removed, nil
	}
	_, err := tx.Exec(ctx, "insert into connections (tenant_id, id, name, kind, ci_system, address, created, token_since, token, removed) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
		o.id, c.ID, c.Name, c.Kind, c.CISystem, c.Address, c.Created, c.TokenSince, c.Token, removed)
	return err
}

func exact(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// AddConnection saves a new connection. The table refuses one that is not complete.
func (o *Organisation) AddConnection(ctx context.Context, by By, c Connection) error {
	c.Created, c.TokenSince, c.Removed = exact(c.Created), exact(c.Created), time.Time{}
	return o.change(ctx, func() (*event, error) {
		if !o.can(by, roles.ManageConnections) {
			return nil, ErrNotAllowed
		}
		used := 0
		for _, other := range o.admin.connections {
			if !other.Removed.IsZero() {
				continue
			}
			if used++; other.Name == c.Name {
				return nil, ErrName
			}
		}
		if len(o.admin.connections) >= maxKept {
			return nil, ErrTooManyKept
		}
		if used >= maxConnections {
			return nil, ErrTooMany
		}
		return &event{Type: "connection_added", Connection: c.change(by)}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error { return o.setConnection(ctx, tx, c) })
}

// ReplaceToken gives a connection another token, for this address.
func (o *Organisation) ReplaceToken(ctx context.Context, by By, id, address string, token []byte, now time.Time) error {
	var c Connection
	return o.change(ctx, func() (ev *event, err error) {
		if c, err = o.used(by, id); err != nil {
			return nil, err
		}
		c.Address, c.Token, c.TokenSince = address, token, exact(now)
		return &event{Type: "connection_token", Connection: c.change(by)}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error { return o.setConnection(ctx, tx, c) })
}

// RemoveConnection deletes the token of a connection at once. What else is known about it
// stays until DeleteConnections.
func (o *Organisation) RemoveConnection(ctx context.Context, by By, id string, now time.Time) error {
	var c Connection
	return o.change(ctx, func() (ev *event, err error) {
		if c, err = o.used(by, id); err != nil {
			return nil, err
		}
		c.Removed = exact(now)
		return &event{Type: "connection_removed", Connection: c.change(by)}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		if _, err := tx.Exec(ctx, deleteWebhook, id); err != nil {
			return err
		}
		return o.setConnection(ctx, tx, c)
	})
}

// used returns a connection that was not removed, for a person who may change it.
func (o *Organisation) used(by By, id string) (Connection, error) {
	if !o.can(by, roles.ManageConnections) {
		return Connection{}, ErrNotAllowed
	}
	c, there := o.admin.connections[id]
	if !there || !c.Removed.IsZero() {
		return Connection{}, ErrNotFound
	}
	return c.Connection, nil
}

// DeleteConnections deletes what is left of the connections that were removed before a time.
func (o *Organisation) DeleteConnections(ctx context.Context, before time.Time) (n int, err error) {
	for {
		id := ""
		for more := true; more; { // first the copies and messages, in small steps
			err := o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) (err error) {
				for _, c := range o.admin.connections {
					if id == "" && !c.Removed.IsZero() && c.Removed.Before(before) {
						id = c.ID
					}
				}
				if more, err = deleteSome(ctx, tx, "copies", "connection = $1", id); err != nil || more {
					return err
				}
				more, err = deleteSome(ctx, tx, "messages", "connection = $1", id)
				return err
			})
			if err != nil {
				return n, err
			}
		}
		if id == "" {
			return n, nil
		}
		err := o.change(ctx, func() (*event, error) {
			c := o.admin.connections[id] // a removed one stays removed, and only this function deletes it
			return &event{Type: "connection_deleted", Connection: c.Connection.change(By{})}, nil
		}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
			for _, q := range []string{"delete from copies where connection = $1", "delete from messages where connection = $1", "delete from connection_checks where connection = $1", deleteConnection} {
				if _, err := tx.Exec(ctx, q, id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return n, err
		}
		n++
	}
}

func (o *Organisation) connections(ctx context.Context, tx pgx.Tx) ([]Connection, error) {
	rows, _ := tx.Query(ctx, "select id, name, kind, ci_system, address, created, token_since, token, removed from connections order by created, id")
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Connection, err error) {
		var removed *time.Time
		err = row.Scan(&c.ID, &c.Name, &c.Kind, &c.CISystem, &c.Address, &c.Created, &c.TokenSince, &c.Token, &removed)
		if c.Created, c.TokenSince = c.Created.UTC(), c.TokenSince.UTC(); removed != nil {
			c.Removed = removed.UTC()
		}
		return c, err
	})
	if err != nil {
		return nil, err
	}
	if len(list) != len(o.admin.connections) {
		return nil, fmt.Errorf("%w: a connection is missing or was added", ErrCorrupt)
	}
	for _, c := range list {
		want := o.admin.connections[c.ID] // empty when there is none
		if want.By = (By{}); !same(want, *c.change(By{})) || !c.Removed.IsZero() && c.Token != nil {
			return nil, fmt.Errorf("%w: a connection differs from the audit events", ErrCorrupt)
		}
	}
	return list, nil
}

// Connections lists all connections, the oldest first.
func (o *Organisation) Connections(ctx context.Context) (list []Connection, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = o.connections(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}
