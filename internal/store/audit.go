package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/journal"
	"guardian/internal/policyfile"
)

// maxRefusals is how many refusals of one pipeline key or gateway are saved in
// one hour, so that nobody hides the real events between them. It does not
// limit well-formed release requests, which are all saved.
const maxRefusals = 60

// ErrKey means that a pipeline key is not the one that was recorded.
var ErrKey = errors.New("the pipeline key differs from the audit record, or was revoked before")

// Key is what the audit record keeps about a pipeline key.
type Key struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Project   string    `json:"project"`
	Hash      string    `json:"sha256"`
	Expires   time.Time `json:"expires"`
	Created   time.Time `json:"created,omitzero"`
	By        string    `json:"created_by,omitempty"` // a claim: nobody signs in yet
	Revoked   bool      `json:"-"`
	RevokedAt time.Time `json:"-"`
	RevokedBy string    `json:"-"`
}

// ErrPolicyOld means that a newer policy was already used.
var ErrPolicyOld = errors.New("a policy that was signed later was already used; sign this one again to go back to it")

// Policy is a signed policy that decides from now on.
type Policy struct {
	Version  string    `json:"-"`
	Content  string    `json:"content"` // hash of the key and of what was signed
	Signer   string    `json:"key_id"`
	SignedAt time.Time `json:"signed_at"`
	Expires  time.Time `json:"expires_at"`
	File     []byte    `json:"file,omitempty"` // the signed file, so that somebody can go back to it
}

type revocation struct {
	KeyID string    `json:"key_id"`
	At    time.Time `json:"at,omitzero"`
	By    string    `json:"by,omitempty"`
}

// Refusal is something that a pipeline key, a gateway or a person tried and that
// was refused, or a grant that a gateway refused.
type Refusal struct {
	KeyID   string `json:"key_id,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Release string `json:"release,omitempty"`
	GrantID string `json:"grant_id,omitempty"`
	Issuer  string `json:"issuer,omitempty"` // of a sign-in
	Person  string `json:"person,omitempty"` // at the issuer; empty when it is not known who it was
	Code    string `json:"code,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Level   int    `json:"assurance_level,omitempty"` // of the pipeline or its release, when it is known
	Number  string `json:"correlation_id,omitempty"`  // in the error answer and in the log
}

// oldLedger is the Code that counts old ledgers apart from the refusals that a
// gateway reports. Otherwise it could hide an old ledger behind many reports.
const oldLedger = "LEDGER_ROLLBACK"

// same is the refusal without its number, which is always new.
func (r Refusal) same() Refusal { r.Number, r.Level = "", 0; return r }

func (r Refusal) actor() string {
	if r.KeyID != "" {
		return "key " + r.KeyID
	}
	if r.Issuer != "" {
		return "person " + r.Person
	}
	if r.Code == oldLedger {
		return "ledger of gateway " + r.Gateway
	}
	return "gateway " + r.Gateway
}

type window struct {
	hour  int64
	n     int
	bytes int
}

// admin is what the server must remember from the audit events, so that it
// records each thing once.
type admin struct {
	keys    map[string]Key
	policy  Policy           // in use
	newest  Policy           // the last signed one; before task 1.6 they were not signed
	seen    map[Refusal]bool // grants that a gateway refused
	windows map[string]window
	sent    map[string]window // evidence, by pipeline

	members     map[personID]Member
	connections map[string]connectionChange
	webhooks    map[string]webhookChange // by connection
	signedIn    map[string]personID      // cookies without a sign-out; only while the records are read
}

func newAdmin() admin {
	return admin{keys: map[string]Key{}, seen: map[Refusal]bool{}, windows: map[string]window{}, sent: map[string]window{}, members: map[personID]Member{}, connections: map[string]connectionChange{}, webhooks: map[string]webhookChange{}, signedIn: map[string]personID{}}
}

func (a *admin) window(r Refusal, at time.Time) window {
	w := a.windows[r.actor()]
	if hour := at.Unix() / 3600; w.hour != hour {
		w = window{hour: hour}
	}
	return w
}

// limit returns the event to record for a refusal of r's actor: ev, or once that
// there are too many in this hour, or nothing.
func (a *admin) limit(r Refusal, ev event) *event {
	switch n := a.window(r, stamp()).n; {
	case n > maxRefusals:
		return nil
	case n == maxRefusals:
		limited := &Refusal{KeyID: r.KeyID, Gateway: r.Gateway, Issuer: r.Issuer, Person: r.Person}
		if r.Code == oldLedger {
			limited.Code = oldLedger
		}
		return &event{Type: "refusals_limited", Refusal: limited}
	}
	return &ev
}

// possible reports whether an event can come after the ones before it.
func (a *admin) possible(ev event) bool {
	switch ev.Type {
	case "key_created":
		return ev.Key != nil && ev.Key.ID != "" && a.keys[ev.Key.ID].ID == ""
	case "key_revoked":
		return ev.Revocation != nil && a.keys[ev.Revocation.KeyID].ID != "" && !a.keys[ev.Revocation.KeyID].Revoked
	case "policy":
		return ev.Policy != "" && (ev.Signed == nil || !ev.Signed.SignedAt.Before(a.newest.SignedAt))
	case "refused", "refusals_limited":
		return ev.Refusal != nil
	case "evidence":
		return ev.Evidence != nil && ev.Evidence.ID != "" && len(ev.Evidence.Digests) > 0 && (ev.Evidence.Check == "" || ev.Evidence.Tool != nil && ev.Evidence.Finished != nil)
	case "member_set":
		return ev.Member != nil && ev.Member.Issuer != "" && ev.Member.Subject != "" && ev.Member.Role != ""
	case "member_removed":
		return ev.Member != nil && a.members[ev.Member.id()].Subject != ""
	case "connection_added", "connection_token", "connection_removed", "connection_deleted":
		return a.possibleConnection(ev.Type, ev.Connection)
	case "webhook_secret_set", "webhook_secret_removed":
		return a.possibleWebhook(ev.Type, ev.Webhook)
	case "signed_in", "signed_out":
		return ev.Person != nil && ev.Person.Subject != "" && ev.Person.Session != ""
	}
	return true
}

// note remembers an event. It reports false when the event is impossible.
func (a *admin) note(ev event, at time.Time) bool {
	if !a.possible(ev) {
		return false
	}
	switch ev.Type {
	case "key_created":
		k := *ev.Key
		k.Revoked = false // that is an event of its own
		a.keys[k.ID] = k
	case "key_revoked":
		k := a.keys[ev.Revocation.KeyID]
		k.Revoked = true
		a.keys[k.ID] = k
	case "policy":
		a.policy = Policy{Version: ev.Policy}
		if ev.Signed != nil {
			a.policy = *ev.Signed
			a.policy.Version, a.policy.File = ev.Policy, nil // that can be large, and it is in the database
			a.newest = a.policy
		}
	case "evidence":
		w := a.evidence(ev.Evidence.KeyID, at)
		w.n, w.bytes = w.n+1, w.bytes+ev.Evidence.Size
		a.sent[ev.Evidence.KeyID] = w
	case "signed_in":
		if a.signedIn != nil {
			a.signedIn[ev.Person.Session] = personID{ev.Person.Issuer, ev.Person.Subject}
		}
	case "member_set":
		a.members[ev.Member.id()] = ev.Member.Member
	case "member_removed":
		delete(a.members, ev.Member.id())
		for h, id := range a.signedIn {
			if id == ev.Member.id() {
				delete(a.signedIn, h)
			}
		}
	case "connection_added", "connection_token", "connection_removed":
		a.connections[ev.Connection.ID] = *ev.Connection
		if ev.Type == "connection_removed" {
			delete(a.webhooks, ev.Connection.ID)
		}
	case "webhook_secret_set":
		a.webhooks[ev.Webhook.Connection] = *ev.Webhook
	case "webhook_secret_removed":
		delete(a.webhooks, ev.Webhook.Connection)
	case "connection_deleted":
		delete(a.connections, ev.Connection.ID)
	case "signed_out":
		delete(a.signedIn, ev.Person.Session)
	case "refused", "refusals_limited", "ledger_rollback":
		r := Refusal{Gateway: ev.Gateway, Code: oldLedger}
		if ev.Refusal != nil {
			r = *ev.Refusal
		}
		w := a.window(r, at)
		w.n++
		a.windows[r.actor()] = w
		if ev.Type == "refused" && ev.Refusal.Gateway != "" {
			a.seen[ev.Refusal.same()] = true
		}
	}
	return true
}

func nothing(context.Context, pgx.Tx, uint64) error { return nil }

// RecordKey makes sure that the audit record has a pipeline key, and its
// revocation. It returns ErrKey for a key that was edited or that came back.
func (o *Organisation) RecordKey(ctx context.Context, k Key) error {
	if k.ID == "" {
		return ErrKey
	}
	err := o.change(ctx, func() (*event, error) {
		old, there := o.admin.keys[k.ID]
		if !there {
			return &event{Type: "key_created", Key: &k}, nil
		}
		if !same(old, k) && !k.Revoked { // a revocation always counts
			return nil, ErrKey
		}
		return nil, nil
	}, nothing)
	if err != nil {
		return err
	}
	return o.change(ctx, func() (*event, error) {
		if revoked := o.admin.keys[k.ID].Revoked; revoked && !k.Revoked {
			return nil, ErrKey
		} else if revoked == k.Revoked {
			return nil, nil
		}
		return &event{Type: "key_revoked", Revocation: &revocation{k.ID, k.RevokedAt, k.RevokedBy}}, nil
	}, nothing)
}

// HasKey reports whether the audit record has a key with this ID.
func (o *Organisation) HasKey(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, there := o.admin.keys[id]
	return there
}

// SetPolicy records the policy that decides from now on, if it is another one. It
// returns ErrPolicyOld for a policy that is older than one that was used. After an
// upgrade of the built-in rules, the same signed policy has another version.
func (o *Organisation) SetPolicy(ctx context.Context, p Policy) error {
	if p.Version == "" || p.Content == "" || p.Signer == "" || p.SignedAt.IsZero() || len(p.File) == 0 || !p.Expires.After(p.SignedAt) {
		return errors.New("the policy is not signed")
	}
	return o.change(ctx, func() (*event, error) {
		switch used, last := o.admin.policy, o.admin.newest; {
		case used.Version == p.Version && used.Content == p.Content:
			return nil, nil
		case last.Content != p.Content && !p.SignedAt.After(last.SignedAt):
			return nil, ErrPolicyOld
		}
		return &event{Type: "policy", Policy: p.Version, Signed: &p}, nil
	}, nothing)
}

// AddRefusal records a refusal. The same refused grant is recorded once, and
// each key or gateway has a limit for one hour.
func (o *Organisation) AddRefusal(ctx context.Context, r Refusal) error {
	// Anybody can cause a refused sign-in. Over the limit it costs no work of the
	// database, which the releases need.
	if r.Issuer != "" && o.limited(r) {
		return nil
	}
	return o.change(ctx, func() (*event, error) {
		if o.admin.seen[r.same()] {
			return nil, nil
		}
		return o.admin.limit(r, event{Type: "refused", Refusal: &r}), nil
	}, nothing)
}

func (o *Organisation) limited(r Refusal) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.admin.window(r, stamp()).n > maxRefusals
}

// ---- reading

// AuditEvent is one line for a person. The texts can come from a pipeline or a
// gateway: make them harmless before showing them.
type AuditEvent struct {
	Seq    uint64    `json:"seq"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
}

// Chain is the checked audit record of an organisation. Compare it with a copy
// kept elsewhere to find a record that was rewritten completely.
type Chain struct {
	Events uint64
	Head   string
}

// Audit checks all records of an organisation, and returns the events of one
// release, or all events when release is empty. It returns nothing when a check
// fails. It takes no lock, so the server can keep running.
func Audit(ctx context.Context, address, organisation, release string) (Chain, []AuditEvent, error) {
	var list []AuditEvent
	releases := map[string]origin{}
	chain, err := walk(ctx, address, organisation, func(o *Organisation, e journal.Entry, ev event) {
		if ev.Type == "requested" {
			releases[ev.Release.ID] = origin{ev.Release.Gateway, ev.Release.Level}
		}
		if release == "" || ev.release() == release {
			list = append(list, o.lines(e, ev, releases)...)
		}
	})
	if err != nil {
		return Chain{}, nil, err
	}
	if release != "" && len(list) == 0 {
		return Chain{}, nil, ErrNotFound
	}
	return chain, list, nil
}

// walk checks all records of an organisation, and shows each event. After an error,
// nothing that it showed may be used.
func walk(ctx context.Context, address, organisation string, show func(*Organisation, journal.Entry, event)) (Chain, error) {
	cfg, err := parse(address)
	if err != nil {
		return Chain{}, err
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return Chain{}, fmt.Errorf("cannot connect to the database: %w", err)
	}
	defer closeConn(c)
	if err := usable(ctx, c); err != nil {
		return Chain{}, err
	}
	// All tables must be from the same moment, because the server can be writing.
	tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Chain{}, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, setTenant, organisation); err != nil {
		return Chain{}, err
	}
	o := &Organisation{id: organisation}
	if err := o.check(ctx, tx, func(e journal.Entry, ev event) { show(o, e, ev) }); err != nil {
		return Chain{}, err
	}
	return Chain{o.seq, o.head}, nil
}

// UsedPolicy is a policy that decided from a time on.
type UsedPolicy struct {
	From time.Time
	Policy
}

// Policies checks all records of an organisation, and returns every policy that was
// used, the newest last. File is empty for one that an older version recorded.
func Policies(ctx context.Context, address, organisation string) (list []UsedPolicy, err error) {
	_, err = walk(ctx, address, organisation, func(_ *Organisation, e journal.Entry, ev event) {
		if ev.Type != "policy" {
			return
		}
		p := UsedPolicy{From: e.Time.UTC()}
		if ev.Signed != nil {
			p.Policy = *ev.Signed
		}
		p.Version = ev.Policy
		list = append(list, p)
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// release returns the release that an event is about.
func (ev event) release() string {
	switch {
	case ev.Release != nil:
		return ev.Release.ID
	case ev.Result != nil:
		return ev.Result.RequestID
	case ev.Refusal != nil:
		return ev.Refusal.Release
	}
	return ev.ID
}

// origin is what the later lines about a release show of it.
type origin struct {
	gateway string
	level   int
}

func (o origin) proved() string { return fmt.Sprintf("assurance level L%d", o.level) }

func (o *Organisation) lines(e journal.Entry, ev event, releases map[string]origin) []AuditEvent {
	line := func(actor, action, target string, detail ...string) AuditEvent {
		return AuditEvent{e.Seq, e.Time.UTC(), actor, action, target, strings.Join(detail, ", ")}
	}
	person := func(name string) string {
		if name == "" {
			return "unknown"
		}
		return name + " (not verified)"
	}
	pipeline := func(id string) string {
		if name, identity := strings.CutPrefix(id, policyfile.PipelinePrefix); identity {
			return "pipeline " + name
		}
		if k, there := o.admin.keys[id]; there {
			return "pipeline key " + id + " (" + k.Name + ")"
		}
		return "pipeline key " + id
	}
	visitor := func(subject string) string {
		if subject == "" {
			return "unknown person"
		}
		return "person " + subject
	}
	one := func(l AuditEvent) []AuditEvent {
		number := ev.Number
		if ev.Refusal != nil {
			number = ev.Refusal.Number
		}
		if number != "" {
			l.Detail += ", error number " + number
		}
		return []AuditEvent{l}
	}
	switch ev.Type {
	case "requested":
		r, q := ev.Release, ev.Release.Request
		detail := []string{"project " + q.Project, "environment " + q.Environment, "artifact " + q.Artifact}
		if q.Commit != "" {
			detail = append(detail, "commit "+q.Commit)
		}
		if q.RunID != "" {
			detail = append(detail, "run "+q.RunID)
		}
		if i := r.Identity; i != nil {
			detail = append(detail, "proved by "+i.CISystem+" "+i.Issuer+": project "+i.Project, "branch "+i.Branch, "pipeline file "+i.PipelineFile)
			if i.KnowsStarter() {
				detail = append(detail, "started by "+i.StarterClaim+":"+i.Starter)
			}
			if i.TokenID != "" {
				detail = append(detail, "token "+i.TokenID)
			}
		}
		decision := "denied"
		if r.Decision.Allow {
			decision = "allowed"
		}
		if r.Decision.Waits() {
			decision = "needs approval"
		}
		if c := r.CrossCheck.String(); c != "" {
			detail = append(detail, c)
		}
		reasons, mode := []string{fmt.Sprintf("assurance level L%d", r.Level)}, r.Decision.Mode
		if mode != "" { // not in records of older versions, or for an unknown environment
			reasons = append(reasons, fmt.Sprintf("needed L%d", r.Decision.MinLevel), "mode "+mode)
		}
		if n := r.Decision.Approvals; r.Decision.Waits() {
			reasons = append(reasons, fmt.Sprintf("%d approval%s within %d minutes", n, strings.Repeat("s", n-1), r.Decision.ApprovalMinutes))
		}
		reasons = append(reasons, r.Decision.Reasons...)
		if r.Decision.WouldDeny {
			if mode == "" {
				mode = "observe" // older versions had no other
			}
			reasons = append(reasons, "allowed only by "+mode+" mode: enforce mode would not")
		}
		return []AuditEvent{line(pipeline(r.KeyID), "requested", "release "+r.ID, detail...), line("policy "+r.Decision.Version, decision, "release "+r.ID, reasons...)}
	case "evidence":
		return []AuditEvent{ev.Evidence.line(e, pipeline(ev.Evidence.KeyID))}
	case "granted":
		detail := []string{"for gateway " + releases[ev.ID].gateway, releases[ev.ID].proved(), "valid until " + ev.Expires.UTC().Format(time.RFC3339)}
		if ev.Confirmed != nil {
			detail = append(detail, "confirmed last at "+ev.Confirmed.UTC().Format(time.RFC3339))
		}
		return one(line("server", "grant issued", "grant "+ev.GrantID, detail...))
	case "approved", "rejected":
		a, detail := ev.Approval, []string{}
		if a.Account != "" {
			detail = append(detail, "account "+a.Account)
		}
		if a.Comment != "" {
			detail = append(detail, "comment: "+strconv.Quote(a.Comment))
		}
		if ev.Enough {
			detail = append(detail, "enough approvals")
		}
		return one(line(visitor(a.Person), ev.Type, "release "+ev.ID, append(detail, releases[ev.ID].proved(), "identity provider "+a.Issuer)...))
	case "expired":
		return one(line("server", "not deployed", "release "+ev.ID, ev.Reason, releases[ev.ID].proved()))
	case "result":
		reason := ev.Result.Reason
		if reason != "" {
			reason += ", "
		}
		return one(line("gateway "+ev.Gateway, "deployment "+strings.ToLower(ev.Result.State), "release "+ev.Result.RequestID, reason+releases[ev.Result.RequestID].proved()))
	case "refused":
		r := ev.Refusal
		if r.Issuer != "" && r.Code != "" {
			detail := []string{r.Code}
			if r.Level != 0 {
				detail = append(detail, origin{level: r.Level}.proved())
			}
			return one(line(visitor(r.Person), "refused", r.Detail, detail...))
		}
		if r.Issuer != "" {
			return one(line(visitor(r.Person), "sign-in refused", "organisation "+o.id, r.Detail, "identity provider "+r.Issuer))
		}
		actor, target, detail := "gateway "+r.Gateway, "grant "+r.GrantID, r.Detail
		if r.Level != 0 {
			detail += ", " + origin{level: r.Level}.proved()
		}
		if r.GrantID == "" {
			target = "a grant without a valid signature"
		}
		if r.Code != "" && r.KeyID == "" {
			if r.GrantID == "" {
				target = "an unknown grant"
			}
			return one(line(actor, "report refused", target, r.Code+": "+detail))
		}
		if r.KeyID != "" {
			actor, detail = pipeline(r.KeyID), r.Code+": "+detail
			if target = "release " + r.Release; r.Release == "" {
				target = "a new release"
			}
		}
		return one(line(actor, "refused", target, detail))
	case "refusals_limited":
		actor := "gateway " + ev.Refusal.Gateway
		if ev.Refusal.KeyID != "" {
			actor = pipeline(ev.Refusal.KeyID)
		} else if ev.Refusal.Issuer != "" {
			actor = visitor(ev.Refusal.Person)
		} else if ev.Refusal.Code == oldLedger {
			actor = "old ledger of gateway " + ev.Refusal.Gateway
		}
		return one(line(actor, "more refusals, not saved", "until the next hour", fmt.Sprintf("the limit is %d in one hour", maxRefusals)))
	case "member_set", "member_removed":
		m, by := ev.Member, person(ev.Member.By.Computer)
		if ev.Member.By.Subject != "" {
			by = visitor(ev.Member.By.Subject)
		}
		if ev.Type == "member_removed" {
			return one(line(by, "member removed", "person "+m.Subject, "was "+string(m.Role)))
		}
		scope := "all projects"
		if !m.AllProjects {
			scope = "projects " + strings.Join(m.Projects, " ")
		}
		detail := []string{"role " + string(m.Role), scope}
		if len(m.Approves) > 0 {
			detail = append(detail, "approves "+strings.Join(m.Approves, " "))
		}
		for _, issuer := range slices.Sorted(maps.Keys(m.Accounts)) {
			detail = append(detail, "account at "+issuer+" "+m.Accounts[issuer])
		}
		return one(line(by, "member changed", "person "+m.Subject, append(detail, "identity provider "+m.Issuer)...))
	case "connection_deleted":
		return one(line("server", "connection deleted", "connection "+ev.Connection.ID, "name "+ev.Connection.Name, "removed at "+ev.Connection.Removed.Format(time.RFC3339)))
	case "webhook_secret_set", "webhook_secret_removed":
		w, by := ev.Webhook, person(ev.Webhook.By.Computer)
		if w.By.Subject != "" {
			by = visitor(w.By.Subject)
		}
		action := map[string]string{"webhook_secret_set": "secret for messages made", "webhook_secret_removed": "secret for messages removed"}[ev.Type]
		return one(line(by, action, "connection "+w.Connection))
	case "connection_added", "connection_token", "connection_removed":
		c, by := ev.Connection, person(ev.Connection.By.Computer)
		if c.By.Subject != "" {
			by = visitor(c.By.Subject)
		}
		action := map[string]string{"connection_added": "connection added", "connection_token": "connection token replaced", "connection_removed": "connection removed"}[ev.Type]
		detail := []string{"name " + c.Name, "kind " + c.Kind, "CI system " + c.CISystem, "address " + c.Address}
		if ev.Type == "connection_removed" {
			detail = append(detail, "its token was deleted")
		}
		return one(line(by, action, "connection "+c.ID, detail...))
	case "signed_in", "signed_out":
		p, action := ev.Person, strings.Replace(ev.Type, "_", " ", 1)
		return one(line(visitor(p.Subject), action, "organisation "+o.id, "identity provider "+p.Issuer, fmt.Sprintf("session %.12s", p.Session)))
	case "key_created":
		k := ev.Key
		return one(line(person(k.By), "key created", "pipeline key "+k.ID, "name "+k.Name, "project "+k.Project, "expires "+k.Expires.UTC().Format(time.RFC3339)))
	case "key_revoked":
		return one(line(person(ev.Revocation.By), "key revoked", "pipeline key "+ev.Revocation.KeyID))
	case "policy":
		if ev.Signed == nil {
			return one(line("server", "policy in use", "policy "+ev.Policy, "not signed"))
		}
		return one(line("server", "policy in use", "policy "+ev.Policy, "signed with key "+ev.Signed.Signer, "at "+ev.Signed.SignedAt.UTC().Format(time.RFC3339), "valid until "+ev.Signed.Expires.UTC().Format(time.RFC3339)))
	case "gateway":
		return one(line("gateway "+ev.Gateway, "ledger position", fmt.Sprintf("ledger %s, entry %d", ev.Epoch, ev.Seq)))
	case "ledger_rollback":
		return one(line("gateway "+ev.Gateway, "refused", fmt.Sprintf("ledger %s, entry %d", ev.Epoch, ev.Seq), "the ledger went back in time"))
	case "organisation_added":
		return one(line("database owner", "organisation added", "organisation "+ev.Tenant))
	}
	return nil
}

// decode reads the event of an entry.
func decode(e journal.Entry) (ev event, err error) { return ev, json.Unmarshal(e.Data, &ev) }
