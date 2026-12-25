package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"guardian/internal/grant"
	"guardian/internal/journal"
)

//go:embed migrations/*.sql
var migrations embed.FS

const (
	timeout = 5 * time.Second // for one operation, with waiting and reconnecting
	lockKey = 0x55434721      // advisory lock of the one server that may use a database
)

// event is one audit record. The other tables can be rebuilt from the events.
type event struct {
	Type     string          `json:"type"` // requested, granted, result, gateway, ledger_rollback
	Release  *Release        `json:"release,omitempty"`
	Idem     string          `json:"idempotency_key,omitempty"`
	BodyHash string          `json:"body_sha256,omitempty"`
	ID       string          `json:"id,omitempty"`
	GrantID  string          `json:"grant_id,omitempty"`
	Envelope *grant.Envelope `json:"envelope,omitempty"`
	Expires  *time.Time      `json:"expires,omitempty"`
	Result   *Result         `json:"result,omitempty"`
	Gateway  string          `json:"gateway,omitempty"`
	Epoch    string          `json:"epoch,omitempty"`
	Seq      uint64          `json:"seq,omitempty"`
	Head     string          `json:"head,omitempty"`
}

// Postgres is a Store. It does all its work on the one connection that holds the
// lock, so a server that lost the lock cannot write.
type Postgres struct {
	cfg     *pgx.ConnConfig
	timeout time.Duration
	commit  func(context.Context, pgx.Tx) error // replaced by tests

	mu     sync.Mutex
	conn   *pgx.Conn
	seq    uint64 // the last audit event this server knows
	head   string
	unsure *journal.Entry // saved or not: the connection was lost during commit
	fail   error
}

var _ Store = (*Postgres)(nil)

func commit(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }

// Open connects, upgrades the database structure and checks every record.
func Open(ctx context.Context, address string) (*Postgres, error) {
	cfg, err := parse(address)
	if err != nil {
		return nil, err
	}
	p := &Postgres{cfg: cfg, timeout: timeout, commit: commit}
	if p.conn, err = p.connect(ctx); err != nil {
		return nil, err
	}
	if err = migrate(ctx, p.conn, migrations); err == nil {
		err = p.verify(ctx)
	}
	if err != nil {
		p.drop()
		return nil, err
	}
	return p, nil
}

func parse(address string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(address)
	if err != nil {
		// The original error can repeat parts of the address, and so a password.
		return nil, errors.New("the database address is not valid")
	}
	safe := func(host string, encrypted bool) bool {
		return strings.HasPrefix(host, "/") || host == "localhost" || net.ParseIP(host).IsLoopback() || encrypted
	}
	// Only verify-full sets a server name to check and leaves the checks on.
	ok := safe(cfg.Host, cfg.TLSConfig != nil && cfg.TLSConfig.ServerName != "" && !cfg.TLSConfig.InsecureSkipVerify)
	for _, f := range cfg.Fallbacks {
		ok = ok && safe(f.Host, f.TLSConfig != nil && f.TLSConfig.ServerName != "" && !f.TLSConfig.InsecureSkipVerify)
	}
	if !ok {
		return nil, errors.New("a database on another machine needs sslmode=verify-full in its address")
	}
	cfg.ConnectTimeout = timeout
	delete(cfg.RuntimeParams, "options")
	for k, v := range map[string]string{
		"application_name": "ucg-server", "search_path": "ucg", "synchronous_commit": "on", "lock_timeout": "5s",
		// Lets PostgreSQL release the lock soon after this machine disappears.
		"idle_in_transaction_session_timeout": "30s", "tcp_keepalives_idle": "10", "tcp_keepalives_interval": "5", "tcp_keepalives_count": "3", "tcp_user_timeout": "30s",
	} {
		cfg.RuntimeParams[k] = v
	}
	return cfg, nil
}

func (p *Postgres) connect(ctx context.Context) (*pgx.Conn, error) {
	c, err := pgx.ConnectConfig(ctx, p.cfg.Copy())
	if err != nil {
		return nil, fmt.Errorf("cannot connect to the database: %w", err)
	}
	var locked, durable bool
	err = c.QueryRow(ctx, "select pg_try_advisory_lock($1), current_setting('fsync')::bool and current_setting('synchronous_commit') = 'on'", int64(lockKey)).Scan(&locked, &durable)
	switch {
	case err != nil:
	case !locked:
		err = ErrLocked
	case !durable:
		err = errors.New("the database does not write safely to disk: fsync and synchronous_commit must be on")
	default:
		return c, nil
	}
	closeConn(c)
	return nil, err
}

func closeConn(c *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.Close(ctx)
}

func (p *Postgres) drop() {
	if p.conn != nil {
		closeConn(p.conn)
		p.conn = nil
	}
}

// Close releases the database for another server.
func (p *Postgres) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.drop()
	if p.fail == nil {
		p.fail = errors.New("the store is closed")
	}
	return nil
}

// begin starts a transaction, on a new connection if the old one is gone.
func (p *Postgres) begin(ctx context.Context) (pgx.Tx, error) {
	if p.fail != nil {
		return nil, p.fail
	}
	if p.conn != nil {
		if tx, err := p.conn.Begin(ctx); err == nil {
			return tx, nil
		}
		p.drop()
	}
	c, err := p.connect(ctx)
	if err != nil {
		return nil, err
	}
	// The old connection has ended, because this one has its lock. An unsure
	// commit is therefore decided now.
	seq, head, err := last(ctx, c)
	if err != nil {
		closeConn(c)
		return nil, err
	}
	switch u := p.unsure; {
	case seq == p.seq && head == p.head:
	case u != nil && seq == u.Seq && head == u.Hash:
		p.seq, p.head = seq, head
	default:
		closeConn(c)
		p.fail = fmt.Errorf("%w: it does not end with the last event of this server", ErrCorrupt)
		return nil, p.fail
	}
	p.unsure, p.conn = nil, c
	return c.Begin(ctx)
}

func last(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (seq uint64, head string, err error) {
	err = q.QueryRow(ctx, "select seq, hash from audit_events order by seq desc limit 1").Scan(&seq, &head)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return seq, head, err
}

// tx runs do in one transaction. It does not stop when the caller goes away,
// because that would close the connection. With an event, the event is saved in
// the same transaction, before do runs.
func (p *Postgres) tx(ctx context.Context, ev *event, do func(context.Context, pgx.Tx, uint64) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
	defer cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("waited too long for the database: %w", err) // using ctx now would close the connection
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	var next journal.Entry
	err = func() error {
		if ev == nil {
			return do(ctx, tx, 0)
		}
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		next = journal.Next(p.seq, p.head, time.Now().UTC().Truncate(time.Microsecond), data)
		seq, head, err := last(ctx, tx)
		if err != nil {
			return err
		}
		if seq != p.seq || head != p.head {
			p.fail = fmt.Errorf("%w: someone else changed the audit events", ErrCorrupt)
			return p.fail
		}
		if _, err := tx.Exec(ctx, "insert into audit_events (seq, time, prev, data, hash) values ($1, $2, $3, $4, $5)", next.Seq, next.Time, next.Prev, []byte(next.Data), next.Hash); err != nil {
			return err
		}
		return do(ctx, tx, next.Seq)
	}()
	if err != nil {
		if tx.Rollback(ctx) != nil {
			p.drop()
		}
		return err
	}
	if err := p.commit(ctx, tx); err != nil {
		if ev != nil {
			p.unsure = &next
			err = errors.Join(ErrUnsure, err)
		}
		p.drop()
		return fmt.Errorf("cannot save to the database: %w", err)
	}
	if ev != nil {
		p.seq, p.head = next.Seq, next.Hash
	}
	return nil
}

// ---- reading

const columns = `select id, pipeline_key_id, coalesce(idempotency_key, ''), body_sha256, assurance_level, request, decision, gateway, created, status, reason,
	coalesce(grant_id, ''), coalesce(grant_epoch, ''), grant_expires, grant_envelope from releases `

func scan(row pgx.Row) (*Release, error) {
	var (
		r                           Release
		g                           Grant
		request, decision, envelope []byte
		expires                     *time.Time
	)
	err := row.Scan(&r.ID, &r.KeyID, &r.IdempotencyKey, &r.BodyHash, &r.Level, &request, &decision, &r.Gateway, &r.Created, &r.Status, &r.Reason, &g.ID, &g.Epoch, &expires, &envelope)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Created = r.Created.UTC()
	err = errors.Join(json.Unmarshal(request, &r.Request), json.Unmarshal(decision, &r.Decision))
	if expires != nil {
		g.Expires = expires.UTC()
		err = errors.Join(err, json.Unmarshal(envelope, &g.Envelope))
		r.Grant = &g
	}
	if err != nil {
		return nil, fmt.Errorf("%w: release %s", ErrCorrupt, r.ID)
	}
	return &r, nil
}

// storable reports whether PostgreSQL can hold s as text.
func storable(s string) bool { return utf8.ValidString(s) && !strings.Contains(s, "\x00") }

func (p *Postgres) one(ctx context.Context, where string, args ...string) (r *Release, err error) {
	list := make([]any, len(args))
	for i, a := range args {
		if !storable(a) {
			return nil, ErrNotFound
		}
		list[i] = a
	}
	err = p.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		r, err = scan(tx.QueryRow(ctx, columns+where, list...))
		return err
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (p *Postgres) Release(ctx context.Context, id string) (*Release, error) {
	return p.one(ctx, "where id = $1", id)
}

func (p *Postgres) Repeated(ctx context.Context, keyID, idempotencyKey string) (*Release, error) {
	return p.one(ctx, "where pipeline_key_id = $1 and idempotency_key = $2", keyID, idempotencyKey)
}

func (p *Postgres) Open(ctx context.Context, gateway string, created, now time.Time) (list []*Release, err error) {
	err = p.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = releases(ctx, tx, `where gateway = $1 and status in ('pending', 'deploying')
			and (status = 'pending' and created > $2 or status = 'deploying' and grant_expires > $3) order by requested_seq`, gateway, created, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

func releases(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]*Release, error) {
	rows, err := tx.Query(ctx, columns+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Release, error) { return scan(row) })
}

func (p *Postgres) Position(ctx context.Context, gateway string) (pos Position, err error) {
	err = p.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		err := tx.QueryRow(ctx, "select epoch, seq, head from gateways where id = $1", gateway).Scan(&pos.Epoch, &pos.Seq, &pos.Head)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return pos, err
}

// ---- changing

func (p *Postgres) AddRelease(ctx context.Context, r *Release) error {
	request, err := json.Marshal(r.Request)
	if err != nil {
		return err
	}
	decision, err := json.Marshal(r.Decision)
	if err != nil {
		return err
	}
	return p.tx(ctx, &event{Type: "requested", Release: r, Idem: r.IdempotencyKey, BodyHash: r.BodyHash}, func(ctx context.Context, tx pgx.Tx, seq uint64) error {
		_, err := tx.Exec(ctx, `insert into releases (id, requested_seq, pipeline_key_id, idempotency_key, body_sha256, assurance_level, request, decision, gateway, created, status, reason)
			values ($1, $2, $3, nullif($4, ''), $5, $6, $7, $8, $9, $10, $11, $12)`,
			r.ID, seq, r.KeyID, r.IdempotencyKey, r.BodyHash, r.Level, request, decision, r.Gateway, r.Created, r.Status, r.Reason)
		return err
	})
}

func (p *Postgres) AddGrant(ctx context.Context, r *Release, g Grant) error {
	envelope, err := json.Marshal(g.Envelope)
	if err != nil {
		return err
	}
	return p.tx(ctx, &event{Type: "granted", ID: r.ID, GrantID: g.ID, Epoch: g.Epoch, Expires: &g.Expires, Envelope: &g.Envelope}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		// Never grant what the audit record does not say was requested and allowed.
		var requested int64
		err := tx.QueryRow(ctx, `update releases set status = 'deploying', grant_id = $2, grant_epoch = $3, grant_expires = $4, grant_envelope = $5
			where id = $1 and status = 'pending' returning requested_seq`, r.ID, g.ID, g.Epoch, g.Expires, envelope).Scan(&requested)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("release %s is not waiting for a grant", r.ID)
		}
		if err != nil {
			return err
		}
		e, err := entry(tx.QueryRow(ctx, entries+"where seq = $1", requested))
		if err != nil {
			return err
		}
		var ev event
		if err := json.Unmarshal(e.Data, &ev); err != nil || !e.Intact() || ev.Type != "requested" || ev.Release == nil || !same(ev.Release, r) {
			return fmt.Errorf("%w: release %s is not what was requested", ErrCorrupt, r.ID)
		}
		return nil
	})
}

func (p *Postgres) AddResult(ctx context.Context, gateway string, r Result) error {
	// PostgreSQL cannot store a zero byte. The event and the table must agree.
	r.Reason = strings.ReplaceAll(strings.ToValidUTF8(r.Reason, "\uFFFD"), "\x00", "\uFFFD")
	return p.tx(ctx, &event{Type: "result", Result: &r, Gateway: gateway}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		tag, err := tx.Exec(ctx, "update releases set status = $1, reason = $2 where id = $3 and grant_id = $4 and gateway = $5 and status = 'deploying'",
			strings.ToLower(r.State), r.Reason, r.RequestID, r.GrantID, gateway)
		if err == nil && tag.RowsAffected() != 1 {
			err = fmt.Errorf("release %s is not being deployed with this grant", r.RequestID)
		}
		return err
	})
}

func (p *Postgres) SetPosition(ctx context.Context, gateway string, pos Position) error {
	return p.tx(ctx, &event{Type: "gateway", Gateway: gateway, Epoch: pos.Epoch, Seq: pos.Seq, Head: pos.Head}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		_, err := tx.Exec(ctx, `insert into gateways (id, epoch, seq, head) values ($1, $2, $3, $4)
			on conflict (id) do update set epoch = excluded.epoch, seq = excluded.seq, head = excluded.head`, gateway, pos.Epoch, pos.Seq, pos.Head)
		return err
	})
}

func (p *Postgres) AddRollback(ctx context.Context, gateway string, pos Position) error {
	return p.tx(ctx, &event{Type: "ledger_rollback", Gateway: gateway, Epoch: pos.Epoch, Seq: pos.Seq}, func(context.Context, pgx.Tx, uint64) error { return nil })
}

// ---- checking

const entries = "select seq, time, prev, data, hash from audit_events "

func entry(row pgx.Row) (e journal.Entry, err error) {
	var data []byte
	err = row.Scan(&e.Seq, &e.Time, &e.Prev, &data, &e.Hash)
	e.Data = data
	return e, err
}

// same compares by JSON, so the hidden fields of a release are not included.
func same(a, b any) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && string(x) == string(y)
}

// verify checks the hash chain, rebuilds the other tables from the events and
// compares them. It finds damage and simple edits, not an attacker who rewrites
// every table.
func (p *Postgres) verify(ctx context.Context) error {
	tx, err := p.conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	want, positions := map[string]*Release{}, map[string]Position{}
	rows, err := tx.Query(ctx, entries+"order by seq")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := entry(rows)
		if err != nil {
			return err
		}
		var ev event
		if !e.Follows(p.seq, p.head) || json.Unmarshal(e.Data, &ev) != nil || !apply(ev, want, positions) {
			return fmt.Errorf("%w: audit event %d", ErrCorrupt, p.seq+1)
		}
		p.seq, p.head = e.Seq, e.Hash
	}
	if err := rows.Err(); err != nil {
		return err
	}

	list, err := releases(ctx, tx, "")
	if err != nil {
		return err
	}
	for _, r := range list {
		w := want[r.ID]
		if w == nil || !same(w, r) || w.IdempotencyKey != r.IdempotencyKey || w.BodyHash != r.BodyHash || !same(w.Grant, r.Grant) {
			return fmt.Errorf("%w: release %s differs from the audit events", ErrCorrupt, r.ID)
		}
		delete(want, r.ID)
	}
	for id := range want {
		return fmt.Errorf("%w: release %s is missing", ErrCorrupt, id)
	}
	rows, err = tx.Query(ctx, "select id, epoch, seq, head from gateways")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var pos Position
		if err := rows.Scan(&id, &pos.Epoch, &pos.Seq, &pos.Head); err != nil {
			return err
		}
		if w, ok := positions[id]; !ok || w != pos {
			return fmt.Errorf("%w: position of gateway %s differs from the audit events", ErrCorrupt, id)
		}
		delete(positions, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id := range positions {
		return fmt.Errorf("%w: position of gateway %s is missing", ErrCorrupt, id)
	}
	return nil
}

// apply repeats what an event did. It reports false when that is impossible.
func apply(ev event, releases map[string]*Release, positions map[string]Position) bool {
	switch ev.Type {
	case "requested":
		if ev.Release == nil || ev.Release.ID == "" || releases[ev.Release.ID] != nil {
			return false
		}
		ev.Release.IdempotencyKey, ev.Release.BodyHash = ev.Idem, ev.BodyHash
		releases[ev.Release.ID] = ev.Release
	case "granted":
		r := releases[ev.ID]
		if r == nil || r.Status != StatusPending || ev.Envelope == nil || ev.Expires == nil {
			return false
		}
		r.Status, r.Grant = StatusDeploying, &Grant{ev.GrantID, ev.Epoch, *ev.Expires, *ev.Envelope}
	case "result":
		if ev.Result == nil {
			return false
		}
		r := releases[ev.Result.RequestID]
		if r == nil || r.Status != StatusDeploying || r.Grant.ID != ev.Result.GrantID {
			return false
		}
		r.Status, r.Reason = strings.ToLower(ev.Result.State), ev.Result.Reason
	case "gateway":
		positions[ev.Gateway] = Position{ev.Epoch, ev.Seq, ev.Head}
	case "ledger_rollback":
	default:
		return false
	}
	return true
}

// ---- structure

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// migrate runs the numbered files that the database does not have yet, each in
// its own transaction.
func migrate(ctx context.Context, c *pgx.Conn, files fs.FS) error {
	names, err := fs.Glob(files, "migrations/*.sql") // sorted by name
	if err != nil {
		return err
	}
	if _, err := c.Exec(ctx, `create schema if not exists ucg;
		create table if not exists ucg.schema_migrations (version integer primary key, name text not null, sha256 text not null, applied timestamptz not null default now())`); err != nil {
		return err
	}
	rows, err := c.Query(ctx, "select version, name, sha256 from schema_migrations order by version")
	if err != nil {
		return err
	}
	type migration struct {
		Version   int
		Name, Sum string
	}
	done, err := pgx.CollectRows(rows, pgx.RowToStructByPos[migration])
	if err != nil {
		return err
	}
	if len(done) > len(names) {
		return fmt.Errorf("%w: the database was made by a newer version", ErrMigration)
	}
	for i, path := range names {
		text, err := fs.ReadFile(files, path)
		if err != nil {
			return err
		}
		m := migration{i + 1, strings.TrimPrefix(path, "migrations/"), sum(text)}
		if !strings.HasPrefix(m.Name, fmt.Sprintf("%04d_", m.Version)) {
			return fmt.Errorf("%w: %s should have number %d", ErrMigration, m.Name, m.Version)
		}
		if i < len(done) {
			if done[i] != m {
				return fmt.Errorf("%w: %s is not the migration that was run", ErrMigration, m.Name)
			}
			continue
		}
		err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(text)); err != nil {
				return err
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
