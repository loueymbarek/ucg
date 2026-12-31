//go:build unix

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"guardian/internal/roles"
	"guardian/internal/signin"
	"guardian/internal/store"
	"guardian/internal/unique"
)

const maxPage = 100

// caller is a signed-in person with a role that allows the action.
type caller struct {
	store.Member
	o *organisation
}

func (c caller) by() store.By { return store.By{Issuer: c.Issuer, Subject: c.Subject} }

// refuse records what a person was not allowed to do.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, c caller, status int, code, msg string) {
	s.refused(r.Context(), c.o, store.Refusal{Issuer: c.Issuer, Person: c.Subject, Code: code, Detail: short(r.Method + " " + place(r))})
	fail(w, status, code, msg)
}

// may returns the person of a request if the role allows the action. Every
// request of a person comes through here, and the role is read again each time.
// Read the body before.
func (s *Server) may(w http.ResponseWriter, r *http.Request, a roles.Action) (caller, bool) {
	who, o, g, err := s.role(r)
	c := caller{store.Member{Issuer: who.Issuer, Subject: who.Subject, Grant: g}, o}
	switch {
	case errors.Is(err, errNobody):
		fail(w, 401, "UNAUTHENTICATED", "sign in first")
	case errors.Is(err, errWebsite):
		fail(w, 403, "OTHER_WEBSITE", "another website sent this request")
	case err != nil:
		fail(w, 503, "UNAVAILABLE", "UCG cannot check your rights now; nothing was done")
	case !c.May(a):
		s.refuse(w, r, c, 403, "NOT_ALLOWED", "your role does not allow this")
	default:
		return c, true
	}
	return caller{}, false
}

// readRelease shows a release to a person. One of another project is like one
// that does not exist.
func (s *Server) readRelease(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ReadReleases)
	if !ok {
		return
	}
	rel, err := c.o.Store.Release(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound) || err == nil && !c.In(roles.ReadReleases, rel.Request.Project):
		s.refuse(w, r, c, 404, "NOT_FOUND", "no such release request")
	case err != nil:
		s.notNow(w, r, c.o, err)
	case s.settle(w, r, c.o, rel):
		list, more, err := s.proofs(r, c.o, rel)
		if err != nil {
			s.notNow(w, r, c.o, err)
			return
		}
		reply(w, 200, struct {
			Release
			Evidence []evidenceView `json:"evidence"`
			More     bool           `json:"more_evidence,omitempty"`
		}{s.view(rel), list, more})
	}
}

// query reads limit and before. Anything unclear is refused.
func query(r *http.Request) (limit int, before string, ok bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["limit"]) > 1 || len(q["before"]) > 1 {
		return 0, "", false
	}
	if limit = 50; q.Has("limit") {
		if limit, err = strconv.Atoi(q.Get("limit")); err != nil || limit < 1 || limit > maxPage {
			return 0, "", false
		}
	}
	return limit, q.Get("before"), true
}

func (s *Server) listReleases(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ReadReleases)
	if !ok {
		return
	}
	limit, before, ok := query(r)
	if !ok {
		fail(w, 400, "INVALID_REQUEST", "limit must be 1 to 100, and before the ID of a release")
		return
	}
	list, err := c.o.Store.Releases(r.Context(), c.Grant, before, limit)
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	if !s.settle(w, r, c.o, list...) {
		return
	}
	views := make([]Release, len(list))
	for i, rel := range list {
		views[i] = s.view(rel)
	}
	reply(w, 200, map[string]any{"releases": views})
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ReadAudit)
	if !ok {
		return
	}
	limit, text, ok := query(r)
	var before uint64
	if ok && text != "" {
		var err error
		before, err = strconv.ParseUint(text, 10, 63)
		ok = err == nil && before > 0
	}
	if !ok {
		fail(w, 400, "INVALID_REQUEST", "limit must be 1 to 100, and before the number of an event")
		return
	}
	list, next, err := c.o.Store.Events(r.Context(), before, limit)
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	reply(w, 200, map[string]any{"events": append([]store.AuditEvent{}, list...), "next_before": next})
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ManageMembers)
	if !ok {
		return
	}
	list, err := c.o.Store.Members(r.Context(), c.Issuer)
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	reply(w, 200, map[string]any{"members": append([]store.Member{}, list...)})
}

func (s *Server) setMember(w http.ResponseWriter, r *http.Request) {
	body, tooLarge := io.ReadAll(r.Body)
	c, ok := s.may(w, r, roles.ManageMembers)
	if !ok {
		return
	}
	if tooLarge != nil {
		fail(w, 413, "TOO_LARGE", "the request is too large")
		return
	}
	// The provider is the one of the owner: nobody can add a person of another one.
	m := store.Member{Issuer: c.Issuer, Subject: r.PathValue("subject")}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	err := unique.Check(body, 3)
	if err == nil {
		err = dec.Decode(&m.Grant)
	}
	if err == nil {
		if _, more := dec.Token(); more != io.EOF {
			err = errors.New("there is data after the role")
		}
	}
	if err == nil {
		err = m.Check()
	}
	if err == nil && !signin.ValidSubject(m.Subject) {
		err = errors.New("this cannot be the ID of a person")
	}
	if err != nil {
		fail(w, 400, "INVALID_REQUEST", err.Error())
		return
	}
	if s.changed(w, r, c, c.o.Store.SetMember(r.Context(), c.by(), m)) {
		reply(w, 200, m)
	}
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) {
	c, ok := s.may(w, r, roles.ManageMembers)
	if !ok {
		return
	}
	subject := r.PathValue("subject")
	if !signin.ValidSubject(subject) {
		fail(w, 404, "NOT_FOUND", "no such member")
		return
	}
	if s.changed(w, r, c, c.o.Store.RemoveMember(r.Context(), c.by(), c.Issuer, subject)) {
		reply(w, 200, map[string]string{"status": "removed"})
	}
}

// changed answers when a member could not be changed.
func (s *Server) changed(w http.ResponseWriter, r *http.Request, c caller, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotAllowed): // the role was lost a moment ago
		s.refuse(w, r, c, 403, "NOT_ALLOWED", "your role does not allow this")
	case errors.Is(err, store.ErrOwnApprovals):
		s.refuse(w, r, c, 403, "OWN_APPROVALS", err.Error())
	case errors.Is(err, store.ErrLastOwner):
		fail(w, 409, "LAST_OWNER", err.Error())
	case errors.Is(err, store.ErrNotFound):
		fail(w, 404, "NOT_FOUND", "no such member")
	case errors.Is(err, store.ErrUnsure):
		s.log(r.Context(), c.o, "cannot change a member", err)
		fail(w, 503, "OUTCOME_UNKNOWN", "UCG may have saved this; read the members to find out")
	default:
		s.notNow(w, r, c.o, err)
	}
	return false
}

func (s *Server) notNow(w http.ResponseWriter, r *http.Request, o *organisation, err error) {
	s.log(r.Context(), o, "cannot answer a person", err)
	fail(w, 503, "UNAVAILABLE", "UCG cannot do this now")
}
