package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"guardian/internal/ids"
	"guardian/internal/journal"
)

// The functions in this file work as the owner of the database structure. The
// server never does.

type migration struct {
	Version   int
	Name, Sum string
}

// known lists the migrations in this program.
func known(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "migrations/*.sql") // sorted by name
	if err != nil {
		return nil, err
	}
	var list []migration
	for i, path := range names {
		text, err := fs.ReadFile(files, path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(text)
		m := migration{i + 1, strings.TrimPrefix(path, "migrations/"), hex.EncodeToString(sum[:])}
		if !strings.HasPrefix(m.Name, fmt.Sprintf("%04d_", m.Version)) {
			return nil, fmt.Errorf("%w: %s should have number %d", ErrMigration, m.Name, m.Version)
		}
		list = append(list, m)
	}
	return list, nil
}

// applied lists the migrations that were run on the database.
func applied(ctx context.Context, c *pgx.Conn) ([]migration, error) {
	// CollectRows also returns the error of the query.
	rows, _ := c.Query(ctx, "select version, name, sha256 from ucg.schema_migrations order by version")
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[migration])
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "3F000" || pg.Code == "42501") { // no table, no schema, no right
		return nil, fmt.Errorf("%w: run ucg-server migrate first (%s)", ErrMigration, pg.Message)
	}
	return list, err
}

// Migrate brings the structure up to date and gives serverUser its rights. The
// first migration run also adds the first organisation. The server must be stopped.
func Migrate(ctx context.Context, owner, serverUser, first string) error {
	cfg, err := parse(owner)
	if err != nil {
		return err
	}
	if serverUser == "" || serverUser == cfg.User {
		return ErrPowerful
	}
	if !ids.ValidName(first) {
		return fmt.Errorf("%q is not a valid name for an organisation", first)
	}
	c, err := lock(ctx, cfg)
	if err != nil {
		return err
	}
	defer release(c)
	if err := migrate(ctx, c, migrations, first); err != nil {
		return err
	}
	var there bool
	if err := c.QueryRow(ctx, "select exists (select from organisations where id = $1)", first).Scan(&there); err != nil {
		return err
	}
	if !there {
		return fmt.Errorf("%q: %w", first, ErrNoOrganisation)
	}
	// Nothing here allows to delete anything but sessions, members, connections, copies and messages, or to change an audit event or a request.
	user := pgx.Identifier{serverUser}.Sanitize()
	_, err = c.Exec(ctx, strings.ReplaceAll(`begin;
		revoke all on all tables in schema ucg from USER;
		revoke all on schema ucg from USER;
		grant usage on schema ucg to USER;
		grant select on schema_migrations, organisations, audit_events, releases, gateways, sessions, members, connections, connection_checks, copies, webhook_secrets, messages, evidence, evidence_files to USER;
		grant insert on audit_events, releases, gateways, sessions, members, connections, connection_checks, copies, webhook_secrets, messages, evidence, evidence_files to USER;
		grant update (status, reason, grant_id, grant_epoch, grant_expires, grant_envelope, approvals) on releases to USER;
		grant update (epoch, seq, head) on gateways to USER;
		grant update (used), delete on sessions to USER;
		grant update (status, tries, next, detail) on messages to USER;
		grant delete on members, connections, connection_checks, copies, webhook_secrets, messages to USER;
		commit`, "USER", user))
	if err != nil {
		return fmt.Errorf("cannot give the server's database user its rights: %w", err)
	}
	return nil
}

// migrate runs the migrations that the database does not have yet, each in its
// own transaction.
func migrate(ctx context.Context, c *pgx.Conn, files fs.FS, first string) error {
	want, err := known(files)
	if err != nil {
		return err
	}
	if _, err := c.Exec(ctx, `create schema if not exists ucg;
		create table if not exists ucg.schema_migrations (version integer primary key, name text not null, sha256 text not null, applied timestamptz not null default now())`); err != nil {
		return err
	}
	done, err := applied(ctx, c)
	if err != nil {
		return err
	}
	if len(done) > len(want) {
		return fmt.Errorf("%w: the database was made by a newer version", ErrMigration)
	}
	if !slices.Equal(done, want[:len(done)]) {
		return fmt.Errorf("%w: a migration was edited after it was run", ErrMigration)
	}
	for _, m := range want[len(done):] {
		text, err := fs.ReadFile(files, "migrations/"+m.Name)
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "select set_config('ucg.first_organisation', $1, true)", first); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(text)); err != nil {
				return err
			}
			if m.Name == "0002_organisations.sql" {
				// The older events belong to the first organisation; there is no other yet.
				if _, err := tx.Exec(ctx, setTenant, first); err != nil {
					return err
				}
				seq, head, err := last(ctx, tx)
				if err != nil {
					return err
				}
				if err := nameChain(ctx, tx, first, seq, head); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, "insert into schema_migrations (version, name, sha256) values ($1, $2, $3)", m.Version, m.Name, m.Sum)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", m.Name, err)
		}
	}
	return nil
}

// nameChain adds, after the given event, the one that says which organisation a chain belongs to.
func nameChain(ctx context.Context, tx pgx.Tx, name string, seq uint64, head string) error {
	if _, err := tx.Exec(ctx, setTenant, name); err != nil {
		return err
	}
	data, err := json.Marshal(event{Type: "organisation_added", Tenant: name})
	if err != nil {
		return err
	}
	return insert(ctx, tx, name, journal.Next(seq, head, stamp(), data))
}

// asOwner runs do on a connection of the owner, when the structure is up to date.
// It takes no lock, so the server can keep running.
func asOwner(ctx context.Context, owner string, do func(*pgx.Conn) error) error {
	cfg, err := parse(owner)
	if err != nil {
		return err
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("cannot connect to the database: %w", err)
	}
	defer closeConn(c)
	done, err := applied(ctx, c)
	if err != nil {
		return err
	}
	want, err := known(migrations)
	if err != nil {
		return err
	}
	if !slices.Equal(done, want) {
		return fmt.Errorf("%w: run ucg-server migrate first", ErrMigration)
	}
	return do(c)
}

// AddOrganisation adds an empty organisation.
func AddOrganisation(ctx context.Context, owner, name string) error {
	if !ids.ValidName(name) {
		return fmt.Errorf("%q is not a valid name: use lower-case letters, digits and hyphens", name)
	}
	return asOwner(ctx, owner, func(c *pgx.Conn) error {
		return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, "insert into organisations (id) values ($1) on conflict do nothing", name)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("organisation %s exists already", name)
			}
			return nameChain(ctx, tx, name, 0, "") // a superuser sees every chain, so do not ask for the last event
		})
	})
}

// Organisations lists the names of all organisations.
func Organisations(ctx context.Context, owner string) (list []string, err error) {
	err = asOwner(ctx, owner, func(c *pgx.Conn) error {
		rows, err := c.Query(ctx, "select id from organisations order by id")
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return list, err
}
