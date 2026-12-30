//go:build unix

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"

	"guardian/internal/connector"
	"guardian/internal/roles"
	"guardian/internal/store"
)

const (
	messagesPath = "/api/v1/webhooks/"

	maxMessage          = 1 << 20
	messageTime         = 5 * time.Second        // for the body
	messagesAtOnce      = 64                     // that the whole server reads
	messagesOfOne       = 8                      // at once, of one connection
	messageHurry        = 100 * time.Millisecond // a slower one loses its place when all are taken
	messagesPerMinute   = 300                    // of one connection; in 10 minutes much fewer than the store keeps, so a repeated one is always known
	messagesTogether    = 200                    // handled in one step
	messagesDuringACopy = 20                     // between two projects
	messageTries        = 5
	messageRetry        = 10 * time.Second
	messagesWorkLimit   = 2 * time.Minute
	messageFirstRetry   = time.Minute // then 2, 4 and 8
	messagesUnreached   = 3           // questions without an answer, then the others wait
	messageRefusedText  = "no such connection takes messages, or the signature is not good"
)

// inbox limits what the CI systems can send. It also knows whose connection it is, so that an
// invented ID costs no question to the database.
type inbox struct {
	mu    sync.Mutex
	of    map[string]*organisation // by ID of the connection; the database says whether it is still so
	read  map[*organisation]bool
	retry map[*organisation]time.Time // after a failure
	open  []*reading                  // the oldest first
	sent  map[string]*minute          // by ID of the connection
	keys  map[string]hook             // the secrets, so that a false message costs no question either
	turns map[string]int              // how often a secret changed
}

// reading is a message whose body UCG reads now. Nobody knows yet whether it is a true one.
type reading struct {
	of    string
	since time.Time
	cut   func() // ends the reading
}

type minute struct {
	began time.Time
	count int
	seen  map[string]time.Time // IDs that UCG has
}

// hook is what UCG needs to check a message.
type hook struct {
	kind   connector.Kind
	since  time.Time
	secret connector.Token
	err    error // ErrNotFound: there is none; ErrSealed: it does not open. Both stay until a change
}

func newInbox() *inbox {
	return &inbox{of: map[string]*organisation{}, read: map[*organisation]bool{}, retry: map[*organisation]time.Time{}, sent: map[string]*minute{}, keys: map[string]hook{}, turns: map[string]int{}}
}

// add remembers a connection that can get messages.
func (b *inbox) add(id string, o *organisation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.of[id] = o
}

// changed forgets the secret of a connection, and also one that somebody reads from the database right now.
func (b *inbox) changed(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.turns[id]++
	delete(b.keys, id)
}

var errNotRead = errors.New("the connections of an organisation were not read yet")

// owner returns the organisation of a connection, or nil. It reads each organisation once, and after a failure
// not more than every 10 seconds. Nobody waits for that while another request reads.
func (s *Server) owner(ctx context.Context, id string) (*organisation, error) {
	b := s.inbox
	b.mu.Lock()
	var list []*organisation
	now := time.Now()
	for _, x := range s.organisations {
		if x.Store != nil && !b.read[x] && b.of[id] == nil && !now.Before(b.retry[x]) {
			b.retry[x] = now.Add(messageRetry)
			list = append(list, x)
		}
	}
	b.mu.Unlock()
	var problem error
	for _, x := range list {
		all, err := x.Store.Webhooks(ctx)
		if err != nil {
			problem = err
			continue
		}
		b.mu.Lock()
		b.read[x] = true
		for c := range all {
			b.of[c] = x
		}
		b.mu.Unlock()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if o := b.of[id]; o != nil {
		return o, nil
	}
	for _, x := range s.organisations {
		if x.Store != nil && !b.read[x] {
			return nil, errors.Join(errNotRead, problem)
		}
	}
	return nil, nil
}

// enter gives a place for reading a message, or nil. When all are taken, the oldest reader loses its place if it is
// slow: otherwise somebody without the secret could hold them all.
func (b *inbox) enter(id string, now time.Time, cut func()) *reading {
	b.mu.Lock()
	defer b.mu.Unlock()
	own := func(r *reading) bool { return r.of == id }
	n := 0
	for _, r := range b.open {
		if own(r) {
			n++
		}
	}
	oldest := -1
	if n >= messagesOfOne {
		oldest = slices.IndexFunc(b.open, own)
	} else if len(b.open) >= messagesAtOnce {
		oldest = 0
	}
	if oldest >= 0 {
		if now.Sub(b.open[oldest].since) < messageHurry {
			return nil
		}
		b.open[oldest].cut()
		b.open = slices.Delete(b.open, oldest, oldest+1)
	}
	r := &reading{id, now, cut}
	b.open = append(b.open, r)
	return r
}

func (b *inbox) leave(r *reading) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.open = slices.DeleteFunc(b.open, func(x *reading) bool { return x == r })
}

// of returns what a connection sent.
func (b *inbox) from(id string) *minute {
	x := b.sent[id]
	if x == nil {
		x = &minute{seen: map[string]time.Time{}}
		b.sent[id] = x
	}
	return x
}

// known reports whether UCG has a message already. Somebody who caught one message could otherwise use up the limit
// with it, until it is too old.
func (b *inbox) known(id, message string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, there := b.from(id).seen[message]
	return there
}

func (b *inbox) remember(id, message string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.from(id).seen[message] = now
}

// count reports whether a connection may send one more message in this minute. Only signed ones count,
// so nobody else can use up the limit.
func (b *inbox) count(id string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.from(id)
	if d := now.Sub(x.began); d < 0 || d >= time.Minute {
		x.began, x.count = now, 0
		maps.DeleteFunc(x.seen, func(_ string, at time.Time) bool { return now.Sub(at) > 3*connector.MessageAge })
	}
	x.count++
	return x.count <= messagesPerMinute
}

// hookPlace is where the secret for messages belongs. An address of a CI system is never like
// this, so the token of a connection does not open here, and this secret not there.
func (o *organisation) hookPlace(c store.Connection) connector.Place {
	p := o.place(c)
	p.Address = "messages to UCG"
	return p
}

// hook finds the secret of a connection that is in use. The error is ErrNotFound when there is none. It can be an old one:
// AddMessage checks that it is still in use.
func (s *Server) hook(ctx context.Context, o *organisation, kind connector.Kind, id string) (h hook, err error) {
	b := s.inbox
	b.mu.Lock()
	h, there := b.keys[id]
	turn := b.turns[id]
	b.mu.Unlock()
	if !there {
		h, err = o.hook(ctx, id)
		if h.err = err; errors.Is(err, connector.ErrSealed) {
			s.cfg.Log.Error("the secret for messages does not open; an owner must make a new one", "organisation", o.name, "connection", id)
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return h, err // the database can work again later
		}
		b.mu.Lock()
		if b.turns[id] == turn {
			b.keys[id] = h
		}
		b.mu.Unlock()
	}
	if h.err != nil {
		return hook{}, h.err
	}
	if h.kind != kind {
		return hook{}, store.ErrNotFound
	}
	return h, nil
}

func (o *organisation) hook(ctx context.Context, id string) (h hook, err error) {
	hooks, err := o.Store.Webhooks(ctx)
	if err != nil {
		return h, err
	}
	list, err := o.Store.Connections(ctx)
	if err != nil {
		return h, err
	}
	w, there := hooks[id]
	i := slices.IndexFunc(list, func(c store.Connection) bool { return c.ID == id })
	if !there || i < 0 { // the store deletes the secret of a connection with it
		return h, store.ErrNotFound
	}
	if o.Tokens == nil {
		return h, connector.ErrSealed
	}
	h.kind, h.since = connector.Kind(list[i].Kind), w.Since
	h.secret, err = o.Tokens.Open(o.hookPlace(list[i]), w.Secret)
	return h, err
}

// receive takes one message of a CI system. It has no person and no key: only the signature counts.
// It saves the message, and asks the CI system later. So a wrong message can never change a run.
func (s *Server) receive(kind connector.Kind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		refused := func() { fail(w, 401, "MESSAGE_REFUSED", messageRefusedText) }
		if !connectionID.MatchString(id) {
			refused()
			return
		}
		envelope, err := connector.Open(kind, r.Header, s.now())
		if err != nil {
			if errors.Is(err, connector.ErrOld) {
				fail(w, 401, "MESSAGE_REFUSED", err.Error())
				return
			}
			refused()
			return
		}
		if r.ContentLength > maxMessage { // the same answer for everybody
			fail(w, 413, "TOO_LARGE", "the message is too large")
			return
		}
		o, err := s.owner(r.Context(), id)
		if err != nil {
			s.cfg.Log.Warn("cannot read whose connection a message is for", "error", err)
			fail(w, 503, "UNAVAILABLE", "UCG cannot take messages now")
			return
		}
		if o == nil {
			refused()
			return
		}
		key, err := s.hook(r.Context(), o, kind, id)
		if errors.Is(err, store.ErrNotFound) {
			refused()
			return
		}
		if errors.Is(err, connector.ErrSealed) {
			fail(w, 503, "UNAVAILABLE", "UCG cannot check messages for this connection now")
			return
		}
		if err != nil {
			s.notNow(w, r, o, err)
			return
		}
		net := http.NewResponseController(w)
		net.SetReadDeadline(time.Now().Add(messageTime)) // a test without a network has none
		place := s.inbox.enter(id, time.Now(), func() { net.SetReadDeadline(time.Now()) })
		if place == nil {
			fail(w, 429, "TOO_MANY_MESSAGES", "too many messages at once")
			return
		}
		body, err := io.ReadAll(r.Body)
		s.inbox.leave(place)
		if err != nil {
			fail(w, 413, "TOO_LARGE", "the message is too large or too slow")
			return
		}
		ev, err := envelope.Event(key.secret, body)
		if err != nil && !errors.Is(err, connector.ErrMessage) {
			refused()
			return
		}
		if s.inbox.known(id, ev.ID) {
			reply(w, 202, map[string]string{"message": "known"})
			return
		}
		now := exact(s.now())
		if !s.inbox.count(id, now) {
			fail(w, 429, "TOO_MANY_MESSAGES", "more than 300 messages in a minute")
			return
		}
		m := store.Message{ID: ev.ID, Received: now, Sent: ev.Time, Kind: ev.Kind, Repository: ev.Repository, Run: ev.Run, Status: store.MessageWaiting}
		if ev.Time.IsZero() { // GitHub signs no time
			m.Sent = now
		}
		switch {
		case err != nil:
			m.Status, m.Detail = store.MessageNotUnderstood, "it was signed, but UCG does not understand it"
		case ev.Run == "":
			m.Status, m.Detail = store.MessageIgnored, "UCG does not use messages of this kind"
		}
		fresh, err := o.Store.AddMessage(r.Context(), id, key.since, m)
		if errors.Is(err, store.ErrNotFound) { // removed or replaced a moment ago
			refused()
			return
		}
		if err != nil {
			s.notNow(w, r, o, err)
			return
		}
		s.inbox.remember(id, ev.ID, now)
		answer := "accepted"
		if !fresh {
			answer = "known"
		} else if m.Status == store.MessageWaiting {
			s.syncs.call()
		}
		reply(w, 202, map[string]string{"message": answer})
	}
}

var connectionID = regexp.MustCompile(`\Acon_[0-9a-f]{32}\z`)

// newWebhook makes the secret for messages, and shows it this one time.
func (s *Server) newWebhook(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ManageConnections)
	if !ok {
		return
	}
	one, ok := s.connection(w, r, c)
	if !ok {
		return
	}
	if c.o.Tokens == nil {
		fail(w, 409, "NO_TOKEN_KEY", "the server has no key for tokens; the administrator of the server makes one with: ucg-server connection key")
		return
	}
	if !connector.Has(connector.Kind(one.Kind)) {
		fail(w, 409, "CONNECTION_CONFLICT", "UCG takes no messages of this CI system yet")
		return
	}
	secret := connector.NewMessageSecret()
	hook := store.Webhook{Connection: one.ID, Since: exact(s.now()), Secret: c.o.Tokens.Seal(c.o.hookPlace(one), secret)}
	s.inbox.add(one.ID, c.o)
	err := c.o.Store.SetWebhook(r.Context(), c.by(), hook)
	s.inbox.changed(one.ID)
	if !s.connected(w, r, c, err) {
		return
	}
	reply(w, 201, map[string]string{
		"address": s.cfg.Address + messagesPath + one.Kind + "/" + one.ID,
		"secret":  secret.Reveal(),
		"note":    "UCG shows this secret only now. " + connector.WhereSecret(connector.Kind(one.Kind)) + ". A secret from before does not work any more",
	})
}

func (s *Server) removeWebhook(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ManageConnections)
	if !ok {
		return
	}
	one, ok := s.connection(w, r, c)
	if !ok {
		return
	}
	err := c.o.Store.RemoveWebhook(r.Context(), c.by(), one.ID)
	s.inbox.changed(one.ID)
	if s.connected(w, r, c, err) {
		s.showOne(w, r, c, 200, one.ID, "UCG accepts no messages for this connection now. Delete the webhook in the CI system too")
	}
}

func (s *Server) listMessages(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ReadConnections)
	if !ok {
		return
	}
	limit, before, ok := query(r)
	if !ok || before != "" && !connector.IsMessageID(before) {
		fail(w, 400, "INVALID_REQUEST", "limit must be 1 to 100, and before the ID of a message")
		return
	}
	one, ok := s.known(w, r, c)
	if !ok {
		return
	}
	list, err := c.o.Store.Messages(r.Context(), one.ID, before, limit)
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	reply(w, 200, map[string]any{"messages": append([]store.Message{}, list...)})
}

// onlyMessages asks a CI system about the runs in its messages, between two copies. It reports false when it could not even begin.
func (s *Server) onlyMessages(ctx context.Context, o *organisation, c store.Connection) (began bool) {
	defer func() {
		if p := recover(); p != nil { // the messages wait, and their tries are counted
			s.cfg.Log.Error("the work on messages stopped because of a mistake in UCG", "organisation", o.name, "connection", c.ID, "type", fmt.Sprintf("%T", p))
		}
	}()
	c, ok := s.again(ctx, o, c)
	if !ok {
		return false
	}
	ci, ok := s.connect(o, c)
	return ok && s.readMessages(ctx, o, c, ci, true)
}

// readMessages handles the messages that wait. Several about one run need one question. With check, it first makes
// sure that the token can only read. It reports false when it could not count the tries, or when
// the CI system wants a rest.
func (s *Server) readMessages(ctx context.Context, o *organisation, c store.Connection, ci connector.Connector, check bool) bool {
	problem := func(err error) {
		if ctx.Err() == nil && !errors.Is(err, store.ErrNotFound) {
			s.cfg.Log.Error("cannot work on the messages of a CI system", "organisation", o.name, "connection", c.ID, "error", err)
		}
	}
	most := messagesDuringACopy // so that they do not use up its time
	if check {
		most = messagesTogether
	}
	list, err := o.Store.WaitingMessages(ctx, c.ID, s.now(), most)
	if err != nil {
		problem(err)
		return false
	}
	if len(list) == 0 {
		return true
	}
	// First count the try: a message that stops UCG does not come back for ever.
	for i := range list {
		if list[i].Tries >= messageTries { // it never came to an end
			list[i].Status, list[i].Detail = store.MessageFailed, "UCG stopped each time before the end"
			continue
		}
		list[i].Next = exact(s.now().Add(messageFirstRetry << list[i].Tries))
		list[i].Tries++
	}
	if err := o.Store.SetMessages(ctx, c.ID, c.TokenSince, list); err != nil {
		problem(err)
		return false
	}
	wanted, err := s.wanted(ctx, o, c)
	if err != nil {
		problem(err)
		return true
	}
	type run struct{ repository, id string }
	var order []run
	of := map[run][]store.Message{}
	for _, m := range list {
		if m.Status != store.MessageWaiting {
			continue
		}
		k := run{m.Repository, m.Run}
		if of[k] == nil {
			order = append(order, k)
		}
		of[k] = append(of[k], m)
	}
	var stop error // no more questions now
	if check {
		stop = ci.Check(ctx)
	}
	unreached := 0
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] }) // so that bad ones do not always stop the same others
	for _, k := range order {
		if ctx.Err() != nil {
			return true
		}
		status, detail := store.MessageDone, ""
		if !wanted[k.repository] {
			status, detail = store.MessageIgnored, "the policy names no such project, or UCG has not copied it yet"
		} else {
			err := stop
			if err == nil {
				detail, err = s.copyRun(ctx, o, c, ci, k.repository, k.id)
			}
			if errors.Is(err, errOldRun) || errors.Is(err, store.ErrTooLarge) {
				status, detail = store.MessageIgnored, err.Error()
			} else if err != nil {
				status = store.MessageWaiting
				_, detail = verdict(err)
				if errors.Is(err, connector.ErrUnreachable) { // perhaps only for this run
					if unreached++; unreached >= messagesUnreached {
						stop = err
					}
				} else if !errors.Is(err, connector.ErrNotFound) && !errors.Is(err, connector.ErrForbidden) && !errors.Is(err, connector.ErrAnswer) {
					stop = err
				}
			}
		}
		for i := range of[k] {
			m := &of[k][i]
			if m.Status, m.Detail = status, detail; status == store.MessageWaiting && m.Tries >= messageTries {
				m.Status = store.MessageFailed
			}
		}
		if err := o.Store.SetMessages(ctx, c.ID, c.TokenSince, of[k]); err != nil {
			problem(err)
			return true
		}
	}
	return !errors.Is(stop, connector.ErrBusy)
}

// wanted returns the copied repositories that the policy names.
func (s *Server) wanted(ctx context.Context, o *organisation, c store.Connection) (map[string]bool, error) {
	copies, err := o.Store.Copies(ctx, c.ID, "", copyRepository, "", 0)
	if err != nil {
		return nil, err
	}
	var all []connector.Repository
	for _, x := range copies {
		var r connector.Repository
		if json.Unmarshal(x.Data, &r) == nil {
			all = append(all, r)
		}
	}
	branches, _ := watched(&o.Rules.Policy, c.CISystem, all)
	ids := map[string]bool{}
	for id := range branches {
		ids[id] = true
	}
	return ids, nil
}

var errOldRun = errors.New("the run did not change in the last 30 days")

// copyRun copies one run with its jobs. It keeps the limits of a copy. note says what is missing.
func (s *Server) copyRun(ctx context.Context, o *organisation, c store.Connection, ci connector.Connector, repository, id string) (note string, err error) {
	run, err := ci.Run(ctx, repository, id)
	if err != nil {
		return "", err
	}
	if run.Updated.Before(s.now().Add(-syncWindow)) {
		return "", errOldRun
	}
	jobs, complete, err := readJobs(ctx, ci, repository, id)
	if err != nil {
		return "", err
	}
	if !complete {
		note = "the run has more than 200 jobs; the others are missing"
	}
	return note, o.Store.SetRun(ctx, c.ID, c.TokenSince, repository, id, []store.Copy{asCopy(copyRun, id, run), asCopy(copyJobs, id, jobs)})
}

// readJobs never returns nil jobs without an error.
func readJobs(ctx context.Context, ci connector.Connector, repository, run string) ([]connector.Job, bool, error) {
	jobs, complete, err := readAll(maxJobs, func(j connector.Job) string { return j.ID }, func(page string) (connector.Page[connector.Job], error) { return ci.Jobs(ctx, repository, run, page) })
	return append([]connector.Job{}, jobs...), complete, err
}
