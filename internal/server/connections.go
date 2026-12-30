//go:build unix

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"guardian/internal/connector"
	"guardian/internal/ids"
	"guardian/internal/roles"
	"guardian/internal/store"
	"guardian/internal/unique"
)

// Integration is what the API shows of a connection. It never has the token.
type Integration struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Kind       connector.Kind `json:"kind"`
	CISystem   string         `json:"ci_system"`
	Address    string         `json:"address"`
	Status     string         `json:"status"` // see sync.go
	Detail     string         `json:"detail,omitempty"`
	Checked    time.Time      `json:"checked,omitzero"` // when UCG last asked the CI system
	Copied     time.Time      `json:"copied,omitzero"`  // when the last copy ended
	Created    time.Time      `json:"created"`
	TokenSince time.Time      `json:"token_since"`
	Messages   time.Time      `json:"messages_since,omitzero"` // of the secret for messages
	Removed    time.Time      `json:"removed,omitzero"`
	DeletedOn  time.Time      `json:"deleted_after,omitzero"` // then nothing is left but the audit record
	Note       string         `json:"note,omitempty"`
}

// wrongBody is the only answer to a body that is not understood. The errors of the
// JSON library can repeat a part of it, and so a token.
const wrongBody = "send a JSON object with exactly the fields of the API contract"

var connectionPath = regexp.MustCompile(`\A/api/v1/integrations/con_[0-9a-f]{32}(/token|/sync|/webhook|/messages|/repositories(/[0-9]{1,19}(/runs)?)?)?\z`)

// place is the address of a request for the log and the audit record. Somebody can put a
// token there by mistake.
func place(r *http.Request) string {
	const all = "/api/v1/integrations/"
	if id, ok := strings.CutPrefix(r.URL.Path, messagesPath); ok {
		if kind, id, _ := strings.Cut(id, "/"); !connector.Has(connector.Kind(kind)) || !connectionID.MatchString(id) {
			return messagesPath + "..."
		}
	}
	if strings.HasPrefix(r.URL.Path, all) && !connectionPath.MatchString(r.URL.Path) {
		return all + "..."
	}
	return r.URL.Path
}

func readSecret(body []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if unique.Check(body, 2) != nil || dec.Decode(into) != nil {
		return errors.New(wrongBody)
	}
	if _, more := dec.Token(); more != io.EOF {
		return errors.New(wrongBody)
	}
	return nil
}

func (o *organisation) place(c store.Connection) connector.Place {
	return connector.Place{Organisation: o.name, Connection: c.ID, Kind: connector.Kind(c.Kind), Address: c.Address}
}

// address returns where a token goes now, by the signed policy.
func (o *organisation) address(system string) (connector.Kind, string, error) {
	s, there := o.Rules.CISystems[system]
	if !there {
		return "", "", errors.New("ci_system must be the name of a CI system in the signed policy")
	}
	return connector.Address(s)
}

func (s *Server) showConnection(o *organisation, c store.Connection, k known) Integration {
	check := k.checks[c.ID]
	v := Integration{ID: c.ID, Name: c.Name, Kind: connector.Kind(c.Kind), CISystem: c.CISystem, Address: c.Address, Status: notChecked, Created: c.Created, TokenSince: c.TokenSince, Removed: c.Removed}
	if !c.Removed.IsZero() {
		v.Status = removed
		if o.Rules != nil {
			v.DeletedOn = c.Removed.Add(o.Rules.KeepConnections())
		}
		return v
	}
	if hook, there := k.hooks[c.ID]; there && o.Tokens != nil {
		if _, err := o.Tokens.Open(o.hookPlace(c), hook.Secret); err == nil {
			v.Messages = hook.Since
		}
	}
	// What UCG saw with the token before says nothing about this one.
	if !check.Checked.IsZero() && !check.Checked.Before(c.TokenSince) {
		v.Status, v.Detail, v.Checked, v.Copied = check.Status, check.Detail, check.Checked, check.Copied
	}
	if _, ok := s.connect(o, c); !ok {
		v.Status, v.Detail = needsToken, ""
	} else if o.Rules.Expired(s.now()) {
		v.Status, v.Detail = policyEnded, ""
	}
	return v
}

// known is what UCG knows about the connections besides their rows.
type known struct {
	checks map[string]store.Check
	hooks  map[string]store.Webhook
}

func (o *organisation) known(ctx context.Context) (k known, err error) {
	if k.checks, err = o.Store.Checks(ctx); err == nil {
		k.hooks, err = o.Store.Webhooks(ctx)
	}
	return k, err
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ReadConnections)
	if !ok {
		return
	}
	list, err := c.o.Store.Connections(r.Context())
	var k known
	if err == nil {
		k, err = c.o.known(r.Context())
	}
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	views := make([]Integration, len(list))
	for i, one := range list {
		views[i] = s.showConnection(c.o, one, k)
	}
	reply(w, 200, map[string]any{"integrations": views})
}

// forToken reads the body and the caller of a request that brings a token.
func (s *Server) forToken(w http.ResponseWriter, r *http.Request, into any) (caller, bool) {
	body, tooLarge := io.ReadAll(r.Body)
	c, ok := s.may(w, r, roles.ManageConnections)
	if !ok {
		return c, false
	}
	if tooLarge != nil {
		fail(w, 413, "TOO_LARGE", "the request is too large")
		return c, false
	}
	if err := readSecret(body, into); err != nil {
		fail(w, 400, "INVALID_REQUEST", err.Error())
		return c, false
	}
	if !s.usable(w, r, c.o) {
		return c, false
	}
	if c.o.Rules.Expired(s.now()) {
		fail(w, 409, "POLICY_EXPIRED", "the signed policy decides where a token goes, and it has expired")
		return c, false
	}
	if c.o.Tokens == nil {
		fail(w, 409, "NO_TOKEN_KEY", "the server has no key for tokens; the administrator of the server makes one with: ucg-server connection key")
		return c, false
	}
	return c, true
}

// credential is what an owner enters: a token of GitLab, or a GitHub App.
type credential struct {
	Token *string `json:"token"`
	App   *struct {
		ID           string `json:"app_id"`
		Installation string `json:"installation_id"`
		Key          string `json:"private_key"`
	} `json:"app"`
}

func (q credential) of(kind connector.Kind) (connector.Token, error) {
	if kind != connector.GitHub {
		if q.App != nil || q.Token == nil {
			return connector.Token{}, errors.New("this CI system needs a token; app is only for GitHub")
		}
		return connector.NewToken(*q.Token)
	}
	if q.App == nil || q.Token != nil {
		return connector.Token{}, errors.New("GitHub needs app with app_id, installation_id and private_key, and no token")
	}
	return connector.NewApp(q.App.ID, q.App.Installation, q.App.Key)
}

func (s *Server) addConnection(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Name     string `json:"name"`
		CISystem string `json:"ci_system"`
		credential
	}
	c, ok := s.forToken(w, r, &q)
	if !ok {
		return
	}
	kind, address, err := c.o.address(q.CISystem)
	if err == nil && !ids.ValidName(q.Name) {
		err = errors.New("name must have only lower-case letters, digits and hyphens")
	}
	var token connector.Token
	if err == nil {
		token, err = q.of(kind)
	}
	if err != nil {
		fail(w, 400, "INVALID_REQUEST", err.Error())
		return
	}
	n := store.Connection{ID: ids.New("con_"), Name: q.Name, Kind: string(kind), CISystem: q.CISystem, Address: address, Created: exact(s.now())}
	n.Token = c.o.Tokens.Seal(c.o.place(n), token)
	check, ok := s.tryToken(w, r, c, n)
	if !ok {
		return
	}
	if s.connected(w, r, c, c.o.Store.AddConnection(r.Context(), c.by(), n)) {
		s.tried(r, c, n.Created, check)
		s.showOne(w, r, c, 201, n.ID, "")
	}
}

func exact(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) } // as in the database

// tryToken asks the CI system about a new token before it is saved. One that is refused, or that can
// write, is never saved. Only when the CI system does not answer or has a problem, the token is saved without
// this check. Before it is used for anything else, the check must work.
func (s *Server) tryToken(w http.ResponseWriter, r *http.Request, c caller, n store.Connection) (store.Check, bool) {
	ci, ok := s.connect(c.o, n)
	if !ok {
		fail(w, 503, "UNAVAILABLE", "UCG cannot use this connection now; nothing was saved")
		return store.Check{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), checkLimit)
	defer cancel()
	check := store.Check{Connection: n.ID}
	err := ci.Check(ctx)
	check.Status, check.Detail = verdict(err)
	switch {
	case r.Context().Err() != nil:
		fail(w, 503, "UNAVAILABLE", "the sender left; nothing was saved")
		return check, false
	case err == nil:
		check.Detail = "the token is good; the first copy with it has not ended yet"
	case !errors.Is(err, connector.ErrUnreachable) && !errors.Is(err, connector.ErrBusy) && !errors.Is(err, context.DeadlineExceeded):
		fail(w, 400, "TOKEN_REFUSED", check.Detail)
		return check, false
	}
	return check, true
}

// tried saves what tryToken saw, and asks for a copy.
func (s *Server) tried(r *http.Request, c caller, token time.Time, check store.Check) {
	if check.Status != "" {
		check.Checked = token
		if err := c.o.Store.SetCheck(r.Context(), token, check); err != nil {
			s.log(r.Context(), c.o, "cannot save the state of a connection", err)
		}
	}
	s.syncs.call()
}

// syncNow asks for a copy soon.
func (s *Server) syncNow(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ManageConnections)
	if !ok {
		return
	}
	one, ok := s.connection(w, r, c)
	if !ok {
		return
	}
	s.syncs.want(one.ID)
	s.showOne(w, r, c, 202, one.ID, "UCG begins soon, but not more often than once in a minute")
}

var idForm = regexp.MustCompile(`\A[1-9][0-9]{0,18}\z`)

// copies answers with one kind of what UCG copied.
func (s *Server) readCopies(w http.ResponseWriter, r *http.Request) (c caller, one store.Connection, limit int, before string, ok bool) {
	if c, ok = s.may(w, r, roles.ReadConnections); !ok {
		return
	}
	limit, before, ok = query(r)
	if repository := r.PathValue("repository"); !ok || before != "" && !idForm.MatchString(before) || repository != "" && !idForm.MatchString(repository) {
		fail(w, 400, "INVALID_REQUEST", "limit must be 1 to 100, and before and the repository are IDs of the CI system")
		return c, one, 0, "", false
	}
	one, ok = s.known(w, r, c)
	return
}

func raw(list []store.Copy) []json.RawMessage {
	out := make([]json.RawMessage, len(list))
	for i, c := range list {
		out[i] = c.Data
	}
	return out
}

func (s *Server) listRepositories(w http.ResponseWriter, r *http.Request) {
	c, one, limit, before, ok := s.readCopies(w, r)
	if !ok {
		return
	}
	list, err := c.o.Store.Copies(r.Context(), one.ID, "", copyRepository, before, limit)
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	reply(w, 200, map[string]any{"repositories": raw(list)})
}

// readRepository shows what UCG knows about a repository that the policy names.
func (s *Server) readRepository(w http.ResponseWriter, r *http.Request) {
	c, one, _, _, ok := s.readCopies(w, r)
	if !ok {
		return
	}
	v := map[string]any{}
	for kind, name := range map[string]string{copyWorkflow: "workflows", copyProtection: "branches", copyRunner: "runners"} {
		list, err := c.o.Store.Copies(r.Context(), one.ID, r.PathValue("repository"), kind, "", 0)
		if err != nil {
			s.notNow(w, r, c.o, err)
			return
		}
		v[name] = raw(list)
	}
	reply(w, 200, v)
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	c, one, limit, before, ok := s.readCopies(w, r)
	if !ok {
		return
	}
	runs, err := c.o.Store.Copies(r.Context(), one.ID, r.PathValue("repository"), copyRun, before, limit)
	var jobs []store.Copy
	if err == nil {
		jobs, err = c.o.Store.Copies(r.Context(), one.ID, r.PathValue("repository"), copyJobs, before, limit)
	}
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	of := map[string]json.RawMessage{}
	for _, j := range jobs {
		of[j.ID] = j.Data
	}
	type view struct {
		Run  json.RawMessage `json:"run"`
		Jobs json.RawMessage `json:"jobs"`
	}
	views := make([]view, 0, len(runs))
	for _, run := range runs {
		if of[run.ID] != nil { // else a copy ended between the two questions
			views = append(views, view{run.Data, of[run.ID]})
		}
	}
	reply(w, 200, map[string]any{"runs": views})
}

func (s *Server) replaceToken(w http.ResponseWriter, r *http.Request) {
	var q credential
	c, ok := s.forToken(w, r, &q)
	if !ok {
		return
	}
	now, ok := s.connection(w, r, c)
	if !ok {
		return
	}
	kind, address, err := c.o.address(now.CISystem)
	if err == nil && string(kind) != now.Kind {
		err = errors.New("the policy says another type for this CI system now; disconnect, and add a new connection")
	}
	var token connector.Token
	if err == nil {
		token, err = q.of(kind)
	}
	if err != nil {
		fail(w, 400, "INVALID_REQUEST", err.Error())
		return
	}
	now.Address = address
	now.Token = c.o.Tokens.Seal(c.o.place(now), token)
	check, ok := s.tryToken(w, r, c, now)
	if !ok {
		return
	}
	since := exact(s.now())
	err = c.o.Store.ReplaceToken(r.Context(), c.by(), now.ID, now.Address, now.Token, since)
	s.syncs.forget(now.ID) // stops what still uses the old token, also when UCG does not know whether the new one was saved
	if s.connected(w, r, c, err) {
		s.tried(r, c, since, check)
		s.showOne(w, r, c, 200, now.ID, "UCG deleted the old token here. Delete it in the CI system too")
	}
}

// removeConnection also works without a policy or a key: it only takes something away.
func (s *Server) removeConnection(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ManageConnections)
	if !ok {
		return
	}
	now, ok := s.connection(w, r, c)
	if !ok {
		return
	}
	err := c.o.Store.RemoveConnection(r.Context(), c.by(), now.ID, s.now())
	s.syncs.forget(now.ID) // also when UCG does not know whether it was saved
	s.inbox.changed(now.ID)
	if s.connected(w, r, c, err) {
		s.showOne(w, r, c, 200, now.ID, "UCG deleted its token here. Delete it in the CI system too: a copy, such as an old backup of the database and of the key, could still open it")
	}
}

// connection finds the connection of a request, if it was not removed.
func (s *Server) connection(w http.ResponseWriter, r *http.Request, c caller) (store.Connection, bool) {
	one, ok := s.known(w, r, c)
	if ok && !one.Removed.IsZero() {
		fail(w, 404, "NOT_FOUND", "no such connection")
	}
	return one, ok && one.Removed.IsZero()
}

// known also finds one that was removed, until nothing is left of it.
func (s *Server) known(w http.ResponseWriter, r *http.Request, c caller) (store.Connection, bool) {
	list, err := c.o.Store.Connections(r.Context())
	if err != nil {
		s.notNow(w, r, c.o, err)
		return store.Connection{}, false
	}
	for _, one := range list {
		if one.ID == r.PathValue("id") {
			return one, true
		}
	}
	fail(w, 404, "NOT_FOUND", "no such connection")
	return store.Connection{}, false
}

func (s *Server) showOne(w http.ResponseWriter, r *http.Request, c caller, status int, id, note string) {
	list, err := c.o.Store.Connections(r.Context())
	var k known
	if err == nil {
		k, err = c.o.known(r.Context())
	}
	if err != nil {
		s.log(r.Context(), c.o, "cannot read a connection that was changed", err)
		fail(w, 503, "OUTCOME_UNKNOWN", "UCG saved this, but cannot show it now; read the connections later")
		return
	}
	for _, one := range list {
		if one.ID == id {
			v := s.showConnection(c.o, one, k)
			v.Note = note
			reply(w, status, v)
			return
		}
	}
	fail(w, 404, "NOT_FOUND", "somebody deleted this connection meanwhile")
}

// connected answers when a connection could not be changed.
func (s *Server) connected(w http.ResponseWriter, r *http.Request, c caller, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotAllowed): // the role was lost a moment ago
		s.refuse(w, r, c, 403, "NOT_ALLOWED", "your role does not allow this")
	case errors.Is(err, store.ErrName), errors.Is(err, store.ErrTooMany), errors.Is(err, store.ErrTooManyKept):
		fail(w, 409, "CONNECTION_CONFLICT", err.Error())
	case errors.Is(err, store.ErrNotFound):
		fail(w, 404, "NOT_FOUND", "no such connection, or it has no secret for messages")
	case errors.Is(err, store.ErrUnsure):
		s.log(r.Context(), c.o, "cannot change a connection", err)
		fail(w, 503, "OUTCOME_UNKNOWN", "UCG may have saved this; read the connections to find out")
	default:
		s.notNow(w, r, c.o, err)
	}
	return false
}

// capabilities is the list of what UCG can do with each CI system. It is the same for everybody.
func (s *Server) capabilities(w http.ResponseWriter, r *http.Request) {
	_, _, err := s.person(r)
	switch {
	case errors.Is(err, errNobody):
		fail(w, 401, "UNAUTHENTICATED", "sign in first")
	case err != nil:
		fail(w, 503, "UNAVAILABLE", "UCG cannot check who is signed in now")
	default:
		reply(w, 200, map[string]any{"systems": connector.Systems()})
	}
}

// DeleteOldConnections deletes what is left of connections that were removed long ago. Without a
// policy nobody knows how long to keep them, so they stay.
func (s *Server) DeleteOldConnections(ctx context.Context) {
	for _, o := range s.organisations {
		if o.Store == nil || o.Rules == nil {
			continue
		}
		n, err := o.Store.DeleteConnections(ctx, s.now().Add(-o.Rules.KeepConnections()))
		if err != nil {
			s.cfg.Log.Error("cannot delete old connections", "organisation", o.name, "error", err)
		}
		if n > 0 {
			s.cfg.Log.Info("deleted what was left of removed connections", "organisation", o.name, "number", n)
		}
	}
}
