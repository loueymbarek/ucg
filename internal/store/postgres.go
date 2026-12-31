package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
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

// setTenant names the organisation of the current transaction, and only of that one.
const setTenant = "select set_config('ucg.tenant', $1, true)"

// event is one audit record. The other tables can be rebuilt from the events.
type event struct {
	Type       string            `json:"type"` // see apply
	Release    *Release          `json:"release,omitempty"`
	Idem       string            `json:"idempotency_key,omitempty"`
	BodyHash   string            `json:"body_sha256,omitempty"`
	ID         string            `json:"id,omitempty"`
	GrantID    string            `json:"grant_id,omitempty"`
	Envelope   *grant.Envelope   `json:"envelope,omitempty"`
	Confirmed  *time.Time        `json:"confirmed,omitempty"` // see Grant
	Expires    *time.Time        `json:"expires,omitempty"`
	Result     *Result           `json:"result,omitempty"`
	Gateway    string            `json:"gateway,omitempty"`
	Epoch      string            `json:"epoch,omitempty"`
	Seq        uint64            `json:"seq,omitempty"`
	Head       string            `json:"head,omitempty"`
	Tenant     string            `json:"organisation,omitempty"`
	Key        *Key              `json:"key,omitempty"`
	Revocation *revocation       `json:"revocation,omitempty"`
	Policy     string            `json:"policy,omitempty"`
	Signed     *Policy           `json:"signed,omitempty"`
	Refusal    *Refusal          `json:"refusal,omitempty"`
	Person     *signed           `json:"person,omitempty"`
	Member     *memberChange     `json:"member,omitempty"`
	Connection *connectionChange `json:"connection,omitempty"`
	Webhook    *webhookChange    `json:"webhook,omitempty"`
	Evidence   *evidenceChange   `json:"evidence,omitempty"`
	Reason     string            `json:"reason,omitempty"`         // of an expired release
	Approval   *Approval         `json:"approval,omitempty"`       // or a rejection
	Enough     bool              `json:"enough,omitempty"`         // with this approval, the release can go
	Number     string            `json:"correlation_id,omitempty"` // of a ledger_rollback; a Refusal has its own
}

// Postgres is one database. It does all its work on the one connection that holds
// the lock, so a server that lost the lock cannot write.
type Postgres struct {
	cfg     *pgx.ConnConfig
	timeout time.Duration
	commit  func(context.Context, pgx.Tx) error // replaced by tests

	mu     sync.Mutex
	conn   *pgx.Conn
	opened int // number of the connection
	closed bool
}

// Organisation is the Store of one organisation. Each has its own audit chain.
type Organisation struct {
	*Postgres
	id      string
	checked int            // the connection on which the end of the chain was compared
	seq     uint64         // the last audit event this server knows
	head    string         //
	unsure  *journal.Entry // saved or not: the connection was lost during commit
	fail    error
	admin   admin

	sessions sync.Map // hash of each cookie that is in the database, to its personID
}

var _ Store = (*Organisation)(nil)

func commit(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }

// Open connects as the server's restricted database user.
func Open(ctx context.Context, address string) (*Postgres, error) {
	cfg, err := parse(address)
	if err != nil {
		return nil, err
	}
	p := &Postgres{cfg: cfg, timeout: timeout, commit: commit, opened: 1}
	if p.conn, err = p.connect(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// Organisation checks every record of an organisation and returns its store.
// Call it once for each organisation.
func (p *Postgres) Organisation(ctx context.Context, name string) (*Organisation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o := &Organisation{Postgres: p, id: name}
	tx, err := p.begin(ctx, name)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if err := errors.Join(o.check(ctx, tx, nil), o.loadSessions(ctx, tx)); err != nil {
		return nil, err
	}
	o.checked = p.opened
	return o, nil
}

// check verifies every record of the organisation, if it is known, and gives each event to see.
func (o *Organisation) check(ctx context.Context, tx pgx.Tx, see func(journal.Entry, event)) error {
	var known bool
	if err := tx.QueryRow(ctx, "select exists (select from organisations where id = $1)", o.id).Scan(&known); err != nil {
		return err
	}
	if !known {
		return fmt.Errorf("%q: %w", o.id, ErrNoOrganisation)
	}
	return o.verify(ctx, tx, see)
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

// User returns the user in a database address.
func User(address string) (string, error) {
	cfg, err := parse(address)
	if err != nil {
		return "", err
	}
	return cfg.User, nil
}

func (p *Postgres) connect(ctx context.Context) (*pgx.Conn, error) {
	c, err := lock(ctx, p.cfg)
	if err != nil {
		return nil, err
	}
	if err := usable(ctx, c); err != nil {
		closeConn(c)
		return nil, err
	}
	return c, nil
}

// usable checks that the program, the database and its user fit together.
func usable(ctx context.Context, c *pgx.Conn) error {
	done, err := applied(ctx, c)
	if err != nil {
		return err
	}
	want, err := known(migrations)
	if err != nil {
		return err
	}
	if !slices.Equal(done, want) {
		return fmt.Errorf("%w: run ucg-server migrate, or use the version of ucg-server that made it", ErrMigration)
	}
	return restricted(ctx, c)
}

// lock connects and makes sure that nobody else changes the database.
func lock(ctx context.Context, cfg *pgx.ConnConfig) (*pgx.Conn, error) {
	c, err := pgx.ConnectConfig(ctx, cfg.Copy())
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
		err = errDurable
	default:
		return c, nil
	}
	closeConn(c)
	return nil, err
}

// restricted checks that the current user cannot get around row-level security
// or change the audit record, and that the protections of the tables are there.
func restricted(ctx context.Context, c *pgx.Conn) error {
	var powerful, unprotected bool
	err := c.QueryRow(ctx, `select
		session_user <> current_user
		or exists (select from pg_roles r where pg_has_role(current_user, r.oid, 'MEMBER') and (
			r.rolsuper or r.rolbypassrls or r.rolcreaterole or r.rolreplication
			or r.rolname in ('pg_execute_server_program', 'pg_write_server_files', 'pg_read_server_files')
			or exists (select from pg_database where datname = current_database() and datdba = r.oid)
			or exists (select from pg_namespace where nspname = 'ucg' and nspowner = r.oid)
			or exists (select from pg_class where relnamespace = 'ucg'::regnamespace and relowner = r.oid)
			or has_schema_privilege(r.oid, 'ucg', 'CREATE')
			or exists (select from pg_class t where relnamespace = 'ucg'::regnamespace and relkind in ('r', 'p') and (
				has_table_privilege(r.oid, t.oid, 'TRUNCATE, TRIGGER')
				or relname not in ('sessions', 'members', 'connections', 'connection_checks', 'copies', 'webhook_secrets', 'messages') and has_table_privilege(r.oid, t.oid, 'DELETE')
				or exists (select from pg_attribute where attrelid = t.oid and attnum > 0 and not attisdropped and has_column_privilege(r.oid, t.oid, attnum, 'UPDATE')
					and relname || '.' || attname not in ('releases.status', 'releases.reason', 'releases.grant_id', 'releases.grant_epoch', 'releases.grant_expires', 'releases.grant_envelope', 'releases.approvals',
						'gateways.epoch', 'gateways.seq', 'gateways.head', 'sessions.used', 'messages.status', 'messages.tries', 'messages.next', 'messages.detail'))
				or relname in ('organisations', 'schema_migrations') and has_any_column_privilege(r.oid, t.oid, 'INSERT'))))),
		exists (select from pg_class t where relnamespace = 'ucg'::regnamespace and relkind in ('r', 'p') and relname <> 'schema_migrations' and not (
			relrowsecurity and (relforcerowsecurity or relname = 'organisations') and (
				select count(*) = 1 and bool_and(polcmd = '*' and polroles = '{0}'
					and pg_get_expr(polqual, polrelid) = '(' || case relname when 'organisations' then 'id' else 'tenant_id' end || ' = current_setting(''ucg.tenant''::text, true))'
					and pg_get_expr(polwithcheck, polrelid) = case relname when 'organisations' then 'false' else pg_get_expr(polqual, polrelid) end)
				from pg_policy where polrelid = t.oid)))
		-- A view or a security definer function works with the rights of its owner.
		or exists (select from pg_class where relnamespace = 'ucg'::regnamespace and relkind in ('v', 'm', 'f'))
		or exists (select from pg_proc where pronamespace = 'ucg'::regnamespace and prosecdef)
		or not exists (select from pg_trigger where tgrelid = 'ucg.audit_events'::regclass and tgname = 'audit_events_are_final' and tgenabled in ('O', 'A'))`).Scan(&powerful, &unprotected)
	switch {
	case err != nil:
		return err
	case powerful:
		return ErrPowerful
	case unprotected:
		return ErrUnprotected
	}
	return nil
}

func closeConn(c *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.Close(ctx)
}

// release ends a connection on purpose. PostgreSQL frees the lock of a closed
// connection a moment later, and a server that starts at once would be refused.
// Never use it when a commit is unsure: then the lock shows that the old work has ended.
func release(c *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _ = c.Exec(ctx, "select pg_advisory_unlock_all()")
	closeConn(c)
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
	if p.conn != nil {
		release(p.conn)
		p.conn = nil
	}
	p.closed = true
	return nil
}

// begin starts a transaction for one organisation, on a new connection if the old one is gone.
func (p *Postgres) begin(ctx context.Context, tenant string) (pgx.Tx, error) {
	if p.closed {
		return nil, errors.New("the store is closed")
	}
	var tx pgx.Tx
	if p.conn != nil {
		var err error
		if tx, err = p.conn.Begin(ctx); err != nil {
			p.drop()
		}
	}
	if p.conn == nil {
		c, err := p.connect(ctx)
		if err != nil {
			return nil, err
		}
		p.conn = c
		p.opened++
		if tx, err = c.Begin(ctx); err != nil {
			p.drop()
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, setTenant, tenant); err != nil {
		p.drop()
		return nil, err
	}
	return tx, nil
}

// resume compares the end of the chain with what this server knows, once for
// each new connection. The old connection has ended, because the new one has its
// lock. An unsure commit is therefore decided now.
func (o *Organisation) resume(ctx context.Context, tx pgx.Tx) error {
	seq, head, err := last(ctx, tx)
	if err != nil {
		return err
	}
	switch u := o.unsure; {
	case seq == o.seq && head == o.head:
	case u != nil && seq == u.Seq && head == u.Hash:
		// It was saved, so remember it like any other event.
		if ev, err := decode(*u); err != nil || !o.admin.note(ev, u.Time) {
			o.fail = fmt.Errorf("%w: event %d", ErrCorrupt, u.Seq)
			return o.fail
		} else if ev.Type == "member_removed" {
			o.forget(ev.Member.id())
		}
		o.seq, o.head = seq, head
	default:
		o.fail = fmt.Errorf("%w: it does not end with the last event of this server", ErrCorrupt)
		return o.fail
	}
	o.unsure, o.checked = nil, o.opened
	return nil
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

// stamp is the current time with the precision that the database keeps.
func stamp() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func insert(ctx context.Context, tx pgx.Tx, tenant string, e journal.Entry) error {
	_, err := tx.Exec(ctx, "insert into audit_events (tenant_id, seq, time, prev, data, hash) values ($1, $2, $3, $4, $5, $6)", tenant, e.Seq, e.Time, e.Prev, []byte(e.Data), e.Hash)
	return err
}

// tx runs do in one transaction. It does not stop when the caller goes away,
// because that would close the connection. With an event, the event is saved in
// the same transaction, before do runs.
func (o *Organisation) tx(ctx context.Context, ev *event, do func(context.Context, pgx.Tx, uint64) error) error {
	return o.change(ctx, func() (*event, error) { return ev, nil }, do)
}

// change is like tx, but decide chooses the event when everything before it is
// known, also the result of an unsure commit.
func (o *Organisation) change(ctx context.Context, decide func() (*event, error), do func(context.Context, pgx.Tx, uint64) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.timeout)
	defer cancel()
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("waited too long for the database: %w", err) // using ctx now would close the connection
	}
	if o.fail != nil {
		return o.fail
	}
	tx, err := o.begin(ctx, o.id)
	if err != nil {
		return err
	}
	var next journal.Entry
	var ev *event
	err = func() error {
		if o.checked != o.opened {
			if err := o.resume(ctx, tx); err != nil {
				return err
			}
		}
		var err error
		if ev, err = decide(); err != nil {
			return err
		}
		if ev == nil {
			return do(ctx, tx, 0)
		}
		if !o.admin.possible(*ev) {
			// The next start would call this event damage.
			return fmt.Errorf("the event %s is not possible now", ev.Type)
		}
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		next = journal.Next(o.seq, o.head, stamp(), data)
		seq, head, err := last(ctx, tx)
		if err != nil {
			return err
		}
		if seq != o.seq || head != o.head {
			o.fail = fmt.Errorf("%w: someone else changed the audit events", ErrCorrupt)
			return o.fail
		}
		if err := insert(ctx, tx, o.id, next); err != nil {
			return err
		}
		return do(ctx, tx, next.Seq)
	}()
	if err != nil {
		if tx.Rollback(ctx) != nil {
			o.drop()
		}
		return err
	}
	if err := o.commit(ctx, tx); err != nil {
		if ev != nil {
			o.unsure = &next
			err = errors.Join(ErrUnsure, err)
		}
		o.drop()
		return fmt.Errorf("cannot save to the database: %w", err)
	}
	if ev != nil {
		o.seq, o.head = next.Seq, next.Hash
		o.admin.note(*ev, next.Time)
	}
	return nil
}

// ---- reading

const columns = `select id, pipeline_key_id, coalesce(idempotency_key, ''), body_sha256, assurance_level, request, decision, gateway, created, status, reason,
	coalesce(grant_id, ''), coalesce(grant_epoch, ''), grant_expires, grant_envelope, identity, approvals, cross_check from releases `

func scan(row pgx.Row) (*Release, error) {
	var (
		r                           Release
		g                           Grant
		request, decision, envelope []byte
		identity, approvals, cross  []byte
		expires                     *time.Time
	)
	err := row.Scan(&r.ID, &r.KeyID, &r.IdempotencyKey, &r.BodyHash, &r.Level, &request, &decision, &r.Gateway, &r.Created, &r.Status, &r.Reason, &g.ID, &g.Epoch, &expires, &envelope, &identity, &approvals, &cross)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Created = r.Created.UTC()
	err = errors.Join(json.Unmarshal(request, &r.Request), json.Unmarshal(decision, &r.Decision))
	if identity != nil {
		err = errors.Join(err, json.Unmarshal(identity, &r.Identity))
	}
	if cross != nil {
		err = errors.Join(err, json.Unmarshal(cross, &r.CrossCheck))
	}
	if approvals != nil {
		err = errors.Join(err, json.Unmarshal(approvals, &r.Approvals))
	}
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

func (o *Organisation) one(ctx context.Context, where string, args ...string) (r *Release, err error) {
	list := make([]any, len(args))
	for i, a := range args {
		if !storable(a) {
			return nil, ErrNotFound
		}
		list[i] = a
	}
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		r, err = scan(tx.QueryRow(ctx, columns+where, list...))
		return err
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (o *Organisation) Release(ctx context.Context, id string) (*Release, error) {
	return o.one(ctx, "where id = $1", id)
}

func (o *Organisation) Repeated(ctx context.Context, keyID, idempotencyKey string) (*Release, error) {
	return o.one(ctx, "where pipeline_key_id = $1 and idempotency_key = $2", keyID, idempotencyKey)
}

// maxOpen limits one list. Without it, a gateway that was away for long could have more
// releases than the database can read in time, and then no call would make progress.
const maxOpen = 1000

func (o *Organisation) Open(ctx context.Context, gateway string, now time.Time) (list []*Release, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = releases(ctx, tx, "where gateway = $1 and (status = 'pending' or status = 'deploying' and grant_expires > $2) order by requested_seq limit $3", gateway, now, maxOpen)
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (o *Organisation) Waiting(ctx context.Context, gateway string) (list []*Release, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = releases(ctx, tx, "where gateway = $1 and status = 'waiting_approval' order by requested_seq limit 100", gateway)
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (o *Organisation) NotGranted(ctx context.Context) (list []*Release, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = releases(ctx, tx, "where status in ('waiting_approval', 'pending') order by requested_seq")
		return err
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (o *Organisation) Unfinished(ctx context.Context, keyID string, now time.Time) (list []*Release, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		list, err = releases(ctx, tx, `where pipeline_key_id = $1 and (status in ('pending', 'waiting_approval') or status = 'deploying' and grant_expires > $2)
			order by requested_seq desc limit 100`, keyID, now)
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

func (o *Organisation) Position(ctx context.Context, gateway string) (pos Position, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		err := tx.QueryRow(ctx, "select epoch, seq, head from gateways where id = $1", gateway).Scan(&pos.Epoch, &pos.Seq, &pos.Head)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return pos, err
}

// ---- changing

func (o *Organisation) AddRelease(ctx context.Context, r *Release) error {
	request, err := json.Marshal(r.Request)
	if err != nil {
		return err
	}
	decision, err := json.Marshal(r.Decision)
	if err != nil {
		return err
	}
	var identity []byte // null for a registered key
	if r.Identity != nil {
		if identity, err = json.Marshal(r.Identity); err != nil {
			return err
		}
	}
	var cross []byte // null when UCG did not ask
	if r.CrossCheck != nil {
		if cross, err = json.Marshal(r.CrossCheck); err != nil {
			return err
		}
	}
	return o.tx(ctx, &event{Type: "requested", Release: r, Idem: r.IdempotencyKey, BodyHash: r.BodyHash}, func(ctx context.Context, tx pgx.Tx, seq uint64) error {
		_, err := tx.Exec(ctx, `insert into releases (tenant_id, id, requested_seq, pipeline_key_id, idempotency_key, body_sha256, assurance_level, request, decision, gateway, created, status, reason, identity, cross_check)
			values ($1, $2, $3, $4, nullif($5, ''), $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
			o.id, r.ID, seq, r.KeyID, r.IdempotencyKey, r.BodyHash, r.Level, request, decision, r.Gateway, r.Created, r.Status, r.Reason, identity, cross)
		return err
	})
}

func (o *Organisation) AddGrant(ctx context.Context, r *Release, g Grant) error {
	envelope, err := json.Marshal(g.Envelope)
	if err != nil {
		return err
	}
	return o.change(ctx, func() (*event, error) {
		if r.Decision.Waits() && !o.enough(r, r.Approvals) {
			return nil, ErrNotApproved
		}
		if (r.Level > 2) != (g.Confirmed != nil) {
			return nil, errors.New("a grant with level L3 needs a new answer of the CI system, and only that")
		}
		return &event{Type: "granted", ID: r.ID, GrantID: g.ID, Epoch: g.Epoch, Expires: &g.Expires, Envelope: &g.Envelope, Confirmed: g.Confirmed}, nil
	}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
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
		asked := *r
		if r.Decision.Waits() {
			asked.Status, asked.Approvals = StatusWaiting, nil
		}
		var ev event
		if err := json.Unmarshal(e.Data, &ev); err != nil || !e.Intact() || ev.Type != "requested" || ev.Release == nil || !same(ev.Release, asked) {
			return fmt.Errorf("%w: release %s is not what was requested", ErrCorrupt, r.ID)
		}
		return approved(ctx, tx, r, requested)
	})
}

func (o *Organisation) Expire(ctx context.Context, id, reason string) error {
	return o.tx(ctx, &event{Type: "expired", ID: id, Reason: reason}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		tag, err := tx.Exec(ctx, "update releases set status = 'expired', reason = $2 where id = $1 and status in ('pending', 'waiting_approval')", id, reason)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrNotFound
		}
		return err
	})
}

func (o *Organisation) AddResult(ctx context.Context, gateway string, r Result) error {
	// PostgreSQL cannot store a zero byte. The event and the table must agree.
	r.Reason = strings.ReplaceAll(strings.ToValidUTF8(r.Reason, "\uFFFD"), "\x00", "\uFFFD")
	return o.tx(ctx, &event{Type: "result", Result: &r, Gateway: gateway}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		tag, err := tx.Exec(ctx, "update releases set status = $1, reason = $2 where id = $3 and grant_id = $4 and gateway = $5 and status = 'deploying'",
			strings.ToLower(r.State), r.Reason, r.RequestID, r.GrantID, gateway)
		if err == nil && tag.RowsAffected() != 1 {
			err = fmt.Errorf("release %s is not being deployed with this grant", r.RequestID)
		}
		return err
	})
}

func (o *Organisation) SetPosition(ctx context.Context, gateway string, pos Position) error {
	return o.tx(ctx, &event{Type: "gateway", Gateway: gateway, Epoch: pos.Epoch, Seq: pos.Seq, Head: pos.Head}, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		_, err := tx.Exec(ctx, `insert into gateways (tenant_id, id, epoch, seq, head) values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, id) do update set epoch = excluded.epoch, seq = excluded.seq, head = excluded.head`, o.id, gateway, pos.Epoch, pos.Seq, pos.Head)
		return err
	})
}

func (o *Organisation) AddRollback(ctx context.Context, gateway string, pos Position, number string) error {
	return o.change(ctx, func() (*event, error) {
		return o.admin.limit(Refusal{Gateway: gateway, Code: oldLedger}, event{Type: "ledger_rollback", Gateway: gateway, Epoch: pos.Epoch, Seq: pos.Seq, Number: number}), nil
	}, nothing)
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
func (o *Organisation) verify(ctx context.Context, tx pgx.Tx, see func(journal.Entry, event)) error {
	named := false
	o.admin = newAdmin()
	want, positions, proofs := map[string]*Release{}, map[string]Position{}, map[uint64]*evidenceChange{}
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
		ev, err := decode(e)
		// A chain that was copied from another organisation names that one.
		if !e.Follows(o.seq, o.head) || err != nil || !apply(e.Seq, ev, want, positions) || !o.admin.note(ev, e.Time) || ev.Type == "organisation_added" && ev.Tenant != o.id {
			return fmt.Errorf("%w: audit event %d", ErrCorrupt, o.seq+1)
		}
		if ev.Type == "evidence" {
			proofs[e.Seq] = ev.Evidence
		}
		o.seq, o.head = e.Seq, e.Hash
		if see != nil {
			see(e, ev)
		}
		named = named || ev.Type == "organisation_added"
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !named {
		return fmt.Errorf("%w: the audit events do not name the organisation", ErrCorrupt)
	}

	people, err := members(ctx, tx, "")
	if err != nil {
		return err
	}
	if err := o.admin.recorded(people, func(personID) bool { return true }); err != nil {
		return err
	}
	if _, err := o.connections(ctx, tx); err != nil {
		return err
	}
	if _, err := o.webhooks(ctx, tx); err != nil {
		return err
	}
	if err := checkEvidence(ctx, tx, proofs); err != nil {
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
func apply(seq uint64, ev event, releases map[string]*Release, positions map[string]Position) bool {
	switch ev.Type {
	case "requested":
		if ev.Release == nil || ev.Release.ID == "" || releases[ev.Release.ID] != nil {
			return false
		}
		ev.Release.IdempotencyKey, ev.Release.BodyHash = ev.Idem, ev.BodyHash
		releases[ev.Release.ID] = ev.Release
	case "granted":
		r := releases[ev.ID]
		if r == nil || r.Status != StatusPending || ev.Envelope == nil || ev.Expires == nil || (r.Level > 2) != (ev.Confirmed != nil) {
			return false
		}
		r.Status, r.Grant = StatusDeploying, &Grant{ID: ev.GrantID, Epoch: ev.Epoch, Expires: *ev.Expires, Envelope: *ev.Envelope}
	case "approved", "rejected":
		r := releases[ev.ID]
		if r == nil || r.Status != StatusWaiting || ev.Approval == nil {
			return false
		}
		if ev.Type == "rejected" {
			r.Status, r.Reason = StatusRejected, ev.Approval.rejection()
			break
		}
		a := *ev.Approval
		a.Event = seq
		if r.Approvals = append(r.Approvals, a); ev.Enough {
			r.Status = StatusPending
		}
	case "expired":
		r := releases[ev.ID]
		if r == nil || r.Status != StatusPending && r.Status != StatusWaiting {
			return false
		}
		r.Status, r.Reason = StatusExpired, ev.Reason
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
	case "ledger_rollback", "organisation_added", "key_created", "key_revoked", "policy", "refused", "refusals_limited", "signed_in", "signed_out", "member_set", "member_removed",
		"connection_added", "connection_token", "connection_removed", "connection_deleted", "webhook_secret_set", "webhook_secret_removed", "evidence":
	default:
		return false
	}
	return true
}
