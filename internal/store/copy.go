package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxCopies is the most data, in bytes, that one repository can have. Releases wait while it is saved.
const MaxCopies = 8 << 20

// ErrTooLarge means that there is more data than MaxCopies.
var ErrTooLarge = errors.New("too much data for one repository")

// Check is what UCG saw when it last asked a CI system.
type Check struct {
	Connection string
	Status     string
	Detail     string
	Checked    time.Time
	Copied     time.Time // when the last complete copy ended
}

// Copy is one thing that a CI system told, such as a run.
type Copy struct {
	Kind string
	ID   string
	Data json.RawMessage
}

// asked runs do when a connection still has the token with which its CI system was
// asked. Otherwise the answer is late, and ErrNotFound says so.
func (o *Organisation) asked(ctx context.Context, connection string, token time.Time, do func(context.Context, pgx.Tx) error) error {
	return o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		c, there := o.admin.connections[connection]
		if !there || !c.Removed.IsZero() || !c.TokenSince.Equal(token) {
			return ErrNotFound
		}
		return do(ctx, tx)
	})
}

// SetCheck saves the result of a check, with the time of the token that was used. It keeps a newer one.
func (o *Organisation) SetCheck(ctx context.Context, token time.Time, c Check) error {
	return o.asked(ctx, c.Connection, token, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "delete from connection_checks where connection = $1 and checked <= $2", c.Connection, c.Checked); err != nil {
			return err
		}
		var copied *time.Time
		if !c.Copied.IsZero() {
			copied = &c.Copied
		}
		_, err := tx.Exec(ctx, "insert into connection_checks (tenant_id, connection, status, detail, checked, copied) values ($1, $2, $3, $4, $5, $6) on conflict do nothing", o.id, c.Connection, c.Status, c.Detail, c.Checked, copied)
		return err
	})
}

// Checks returns the last check of each connection that had one.
func (o *Organisation) Checks(ctx context.Context) (map[string]Check, error) {
	all := map[string]Check{}
	err := o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		rows, _ := tx.Query(ctx, "select connection, status, detail, checked, copied from connection_checks")
		var c Check
		var copied *time.Time
		_, err := pgx.ForEachRow(rows, []any{&c.Connection, &c.Status, &c.Detail, &c.Checked, &copied}, func() error {
			c.Checked, c.Copied = c.Checked.UTC(), time.Time{}
			if copied != nil {
				c.Copied = copied.UTC()
			}
			all[c.Connection] = c
			return nil
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}

// SetCopies replaces everything that is known about one repository, or with an empty
// repository the list of them. All of it changes, or nothing. Only new and changed rows are written.
func (o *Organisation) SetCopies(ctx context.Context, connection string, token time.Time, repository string, list []Copy) error {
	kinds, ids, data := make([]string, len(list)), make([]string, len(list)), make([]string, len(list))
	size := 0
	for i, c := range list {
		if size += len(c.Data); size > MaxCopies {
			return ErrTooLarge
		}
		kinds[i], ids[i], data[i] = c.Kind, c.ID, string(c.Data)
	}
	return o.asked(ctx, connection, token, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from copies c where connection = $1 and repository = $2 and not exists (
			select from unnest($3::text[], $4::text[], $5::text[]) as n (kind, id, data) where n.kind = c.kind and n.id = c.id and n.data::jsonb = c.data)`,
			connection, repository, kinds, ids, data); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into copies (tenant_id, connection, repository, kind, id, data)
			select $1, $2, $3, n.kind, n.id, n.data::jsonb from unnest($4::text[], $5::text[], $6::text[]) as n (kind, id, data) on conflict do nothing`,
			o.id, connection, repository, kinds, ids, data)
		return err
	})
}

// KeepCopies deletes what is known about all repositories but these.
func (o *Organisation) KeepCopies(ctx context.Context, connection string, token time.Time, repositories []string) error {
	for more := true; more; {
		err := o.asked(ctx, connection, token, func(ctx context.Context, tx pgx.Tx) (err error) {
			more, err = deleteSome(ctx, tx, "copies", "connection = $1 and repository <> '' and repository <> all ($2)", connection, append([]string{}, repositories...))
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

const deletedAtOnce = 200

// deleteSome deletes a few rows, so that releases can go on between two calls.
func deleteSome(ctx context.Context, tx pgx.Tx, table, which string, args ...any) (more bool, err error) {
	done, err := tx.Exec(ctx, fmt.Sprintf("delete from %[1]s where ctid = any (array(select ctid from %[1]s where %[2]s limit %[3]d))", table, which, deletedAtOnce), args...)
	return done.RowsAffected() == deletedAtOnce, err
}

// Copies lists one kind of one repository, or all kinds when it is empty. The highest IDs come first,
// after the one in before. 0 means no limit.
func (o *Organisation) Copies(ctx context.Context, connection, repository, kind, before string, limit int) (list []Copy, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		// The IDs are numbers without zeros in front, so the longer one is higher.
		rows, _ := tx.Query(ctx, `select kind, id, data::text from copies where connection = $1 and repository = $2 and ($3 = '' or kind = $3)
			and ($4 = '' or (length(id), id collate "C") < (length($4), $4 collate "C")) order by length(id) desc, id collate "C" desc, kind limit nullif($5, 0)`,
			connection, repository, kind, before, limit)
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Copy, err error) {
			var data string
			err = row.Scan(&c.Kind, &c.ID, &data)
			c.Data = json.RawMessage(data)
			return c, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}
