package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Webhook is the secret with which a CI system signs its messages for one connection.
type Webhook struct {
	Connection string    `json:"connection"`
	Since      time.Time `json:"since"`
	Secret     []byte    `json:"-"` // encrypted
}

type webhookChange struct {
	Webhook
	Secret string `json:"encrypted_secret_sha256,omitempty"` // empty when it was removed
	By     By     `json:"by,omitzero"`
}

func (w Webhook) change(by By) *webhookChange {
	sum := sha256.Sum256(w.Secret)
	return &webhookChange{Webhook: Webhook{Connection: w.Connection, Since: w.Since}, Secret: hex.EncodeToString(sum[:]), By: by}
}

func (a *admin) possibleWebhook(kind string, w *webhookChange) bool {
	if w == nil {
		return false
	}
	if kind == "webhook_secret_removed" {
		_, there := a.webhooks[w.Connection]
		return there && w.Secret == ""
	}
	c, there := a.connections[w.Connection]
	return there && c.Removed.IsZero() && w.Secret != "" && !w.Since.IsZero()
}

const deleteWebhook = "delete from webhook_secrets where connection = $1"

// SetWebhook gives a connection a new secret for messages. The one before is useless at once.
func (o *Organisation) SetWebhook(ctx context.Context, by By, w Webhook) error {
	w.Since = exact(w.Since)
	return o.change(ctx, func() (*event, error) {
		if _, err := o.used(by, w.Connection); err != nil {
			return nil, err
		}
		return &event{Type: "webhook_secret_set", Webhook: w.change(by)}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		if _, err := tx.Exec(ctx, deleteWebhook, w.Connection); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "insert into webhook_secrets (tenant_id, connection, since, secret) values ($1, $2, $3, $4)", o.id, w.Connection, w.Since, w.Secret)
		return err
	})
}

// RemoveWebhook deletes the secret of a connection. Then no message is accepted.
func (o *Organisation) RemoveWebhook(ctx context.Context, by By, connection string) error {
	return o.change(ctx, func() (*event, error) {
		if _, err := o.used(by, connection); err != nil {
			return nil, err
		}
		w, there := o.admin.webhooks[connection]
		if !there {
			return nil, ErrNotFound
		}
		return &event{Type: "webhook_secret_removed", Webhook: &webhookChange{Webhook: w.Webhook, By: by}}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		_, err := tx.Exec(ctx, deleteWebhook, connection)
		return err
	})
}

func (o *Organisation) webhooks(ctx context.Context, tx pgx.Tx) (map[string]Webhook, error) {
	rows, _ := tx.Query(ctx, "select connection, since, secret from webhook_secrets")
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (w Webhook, err error) {
		err = row.Scan(&w.Connection, &w.Since, &w.Secret)
		w.Since = w.Since.UTC()
		return w, err
	})
	if err != nil {
		return nil, err
	}
	if len(list) != len(o.admin.webhooks) {
		return nil, fmt.Errorf("%w: a secret for messages is missing or was added", ErrCorrupt)
	}
	all := map[string]Webhook{}
	for _, w := range list {
		want := o.admin.webhooks[w.Connection] // empty when there is none
		if want.By = (By{}); !same(want, *w.change(By{})) {
			return nil, fmt.Errorf("%w: a secret for messages differs from the audit events", ErrCorrupt)
		}
		all[w.Connection] = w
	}
	return all, nil
}

// Webhooks returns the secrets of all connections that have one.
func (o *Organisation) Webhooks(ctx context.Context) (all map[string]Webhook, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		all, err = o.webhooks(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}

// The status of a message.
const (
	MessageWaiting       = "waiting"
	MessageDone          = "done"
	MessageIgnored       = "ignored"
	MessageFailed        = "failed"
	MessageNotUnderstood = "not_understood"
)

const (
	keepMessages = 7 * 24 * time.Hour
	// maxMessages is how many stay for one connection. A message is refused when it is older than some
	// minutes, so an ID must stay longer than that; the server limits how many can come in that time.
	maxMessages = 5000
)

// Message is one that a CI system sent. Nothing in it is believed.
type Message struct {
	ID         string    `json:"id"`
	Received   time.Time `json:"received"`
	Sent       time.Time `json:"sent"`
	Kind       string    `json:"kind"`
	Repository string    `json:"repository,omitempty"`
	Run        string    `json:"run,omitempty"`
	Status     string    `json:"status"`
	Tries      int       `json:"tries"`
	Next       time.Time `json:"next_try,omitzero"` // of a waiting one
	Detail     string    `json:"detail,omitempty"`
}

// AddMessage saves a message once. It reports false when it was there before. ErrNotFound means that
// the secret with this time is not in use any more.
func (o *Organisation) AddMessage(ctx context.Context, connection string, secret time.Time, m Message) (fresh bool, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		if w, there := o.admin.webhooks[connection]; !there || !w.Since.Equal(secret) {
			return ErrNotFound
		}
		done, err := tx.Exec(ctx, `insert into messages (tenant_id, connection, id, received, sent, kind, repository, run, status, tries, next, detail)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, $4, $10) on conflict do nothing`, o.id, connection, m.ID, m.Received, m.Sent, m.Kind, m.Repository, m.Run, m.Status, m.Detail)
		if err != nil {
			return err
		}
		if fresh = done.RowsAffected() == 1; !fresh {
			return nil
		}
		_, err = tx.Exec(ctx, "delete from messages where ctid = any (array(select ctid from messages where connection = $1 and received < $2 limit 200) || array(select ctid from messages where connection = $1 order by received desc, id desc offset $3 limit 200))",
			connection, m.Received.Add(-keepMessages), maxMessages)
		return err
	})
	return fresh && err == nil, err
}

const messageFields = "select id, received, sent, kind, repository, run, status, tries, next, detail from messages where connection = $1 "

func (o *Organisation) messages(ctx context.Context, q string, args ...any) (list []Message, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		rows, _ := tx.Query(ctx, messageFields+q, args...)
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (m Message, err error) {
			err = row.Scan(&m.ID, &m.Received, &m.Sent, &m.Kind, &m.Repository, &m.Run, &m.Status, &m.Tries, &m.Next, &m.Detail)
			if m.Received, m.Sent, m.Next = m.Received.UTC(), m.Sent.UTC(), m.Next.UTC(); m.Status != MessageWaiting {
				m.Next = time.Time{}
			}
			return m, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// Messages lists the messages of a connection, the newest first, after the one with the ID before.
func (o *Organisation) Messages(ctx context.Context, connection, before string, limit int) ([]Message, error) {
	return o.messages(ctx, `and ($2 = '' or (received, id) < (select received, id from messages where connection = $1 and id = $2)) order by received desc, id desc limit $3`, connection, before, limit)
}

// WaitingMessages lists those that can be handled now, the oldest first.
func (o *Organisation) WaitingMessages(ctx context.Context, connection string, now time.Time, limit int) ([]Message, error) {
	return o.messages(ctx, "and status = 'waiting' and next <= $2 order by next, id limit $3", connection, now, limit)
}

// ConnectionsWithMessages returns the connections that have some for WaitingMessages.
func (o *Organisation) ConnectionsWithMessages(ctx context.Context, now time.Time) (map[string]bool, error) {
	all := map[string]bool{}
	err := o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		rows, _ := tx.Query(ctx, "select distinct connection from messages where status = 'waiting' and next <= $1", now)
		var id string
		_, err := pgx.ForEachRow(rows, []any{&id}, func() error { all[id] = true; return nil })
		return err
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}

// SetMessages saves what happened to waiting messages.
func (o *Organisation) SetMessages(ctx context.Context, connection string, token time.Time, list []Message) error {
	return o.asked(ctx, connection, token, func(ctx context.Context, tx pgx.Tx) error {
		for _, m := range list {
			if m.Next.IsZero() {
				m.Next = m.Received
			}
			if _, err := tx.Exec(ctx, "update messages set status = $3, tries = $4, next = $5, detail = $6 where connection = $1 and id = $2 and status = 'waiting'", connection, m.ID, m.Status, m.Tries, m.Next, m.Detail); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetRun replaces the copies of one run, which are all in list and have its ID.
func (o *Organisation) SetRun(ctx context.Context, connection string, token time.Time, repository, run string, list []Copy) error {
	return o.asked(ctx, connection, token, func(ctx context.Context, tx pgx.Tx) error {
		for _, c := range list {
			if len(c.Data) > MaxCopies/8 {
				return ErrTooLarge
			}
			if _, err := tx.Exec(ctx, "delete from copies where connection = $1 and repository = $2 and kind = $3 and id = $4", connection, repository, c.Kind, run); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "insert into copies (tenant_id, connection, repository, kind, id, data) values ($1, $2, $3, $4, $5, $6::text::jsonb)", o.id, connection, repository, c.Kind, run, string(c.Data)); err != nil {
				return err
			}
		}
		var size int
		if err := tx.QueryRow(ctx, "select sum(size) from copies where connection = $1 and repository = $2", connection, repository).Scan(&size); err != nil {
			return err
		}
		if size > MaxCopies+MaxCopies/4 { // the database counts some spaces more than a copy
			return ErrTooLarge
		}
		return nil
	})
}
