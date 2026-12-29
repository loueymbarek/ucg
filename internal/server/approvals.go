//go:build unix

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"guardian/internal/policyfile"
	"guardian/internal/roles"
	"guardian/internal/store"
	"guardian/internal/unique"
)

const policyChanged = "the policy changed after the request, so ask again; nothing was deployed"

// outdated reports whether a release was asked for under another policy, and people must
// approve it under one of the two.
func (o *organisation) outdated(rel *Release) bool {
	return (rel.Decision.Waits() || o.Rules.Environments[rel.Request.Environment].Approvals > 0) && rel.Decision.Version != o.Rules.Version()
}

type opinion struct {
	Decision string `json:"decision"` // approve or reject
	Comment  string `json:"comment"`
}

func readOpinion(body []byte) (a opinion, err error) {
	if err := unique.Check(body, 2); err != nil {
		return a, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, err
	}
	if _, more := dec.Token(); more != io.EOF {
		return a, errors.New("there is data after the answer")
	}
	if a.Decision != "approve" && a.Decision != "reject" {
		return a, errors.New("decision must be approve or reject")
	}
	if a.Comment != "" && !policyfile.Plain(a.Comment, 500) {
		return a, errors.New("the comment must be one line with at most 500 characters")
	}
	return a, nil
}

// answer lets a person approve or reject a release that waits. Rights and accounts are
// checked in the store, at the moment when the answer is saved.
func (s *Server) answer(w http.ResponseWriter, r *http.Request) {
	body, tooLarge := io.ReadAll(r.Body)
	c, ok := s.may(w, r, roles.ApproveReleases)
	if !ok {
		return
	}
	if tooLarge != nil {
		fail(w, 413, "TOO_LARGE", "the request is too large")
		return
	}
	a, err := readOpinion(body)
	if err != nil {
		fail(w, 400, "INVALID_REQUEST", err.Error())
		return
	}
	if !s.usable(w, r, c.o) || !s.lock(c.o, w, r) {
		return
	}
	defer c.o.unlock()
	rel, err := c.o.Store.Release(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || err == nil && !c.In(roles.ReadReleases, rel.Request.Project) {
		s.refuse(w, r, c, 404, "NOT_FOUND", "no such release request")
		return
	}
	now := s.now()
	if err == nil {
		err = expireLate(r.Context(), c.o, rel, now)
	}
	if err == nil && rel.Status == store.StatusWaiting && c.o.outdated(rel) {
		err = expire(r.Context(), c.o, rel, policyChanged)
	}
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	approve := a.Decision == "approve"
	if rel.Status != store.StatusWaiting {
		mine := slices.ContainsFunc(rel.Approvals, func(b store.Approval) bool { return b.Issuer == c.Issuer && b.Person == c.Subject })
		if approve && mine && rel.Status != store.StatusExpired && rel.Status != store.StatusRejected {
			reply(w, 200, s.view(rel)) // the same answer again
			return
		}
		fail(w, 409, "NOT_WAITING", "this release does not wait for an approval: it is "+rel.Status)
		return
	}
	err = c.o.Store.Answer(r.Context(), rel, store.Approval{Time: now, Issuer: c.Issuer, Person: c.Subject, Comment: a.Comment}, approve)
	no := func(code string) {
		s.refused(r.Context(), c.o, store.Refusal{Issuer: c.Issuer, Person: c.Subject, Release: rel.ID, Level: rel.Level, Code: code, Detail: short(r.Method + " " + r.URL.Path)})
		fail(w, 403, code, err.Error())
	}
	switch {
	case errors.Is(err, store.ErrNotApprover):
		no("NOT_ALLOWED")
		return
	case errors.Is(err, store.ErrNoAccount):
		no("NO_ACCOUNT")
		return
	case errors.Is(err, store.ErrOwnRelease):
		no("OWN_RELEASE")
		return
	case errors.Is(err, store.ErrUnsure):
		s.log(r.Context(), c.o, "cannot save an answer to a release", err)
		fail(w, 503, "OUTCOME_UNKNOWN", "UCG may have saved this; read the release to find out")
		return
	}
	if err == nil {
		rel, err = c.o.Store.Release(r.Context(), rel.ID)
	}
	if err != nil {
		s.notNow(w, r, c.o, err)
		return
	}
	s.cfg.Log.Info("answer to a release", "organisation", c.o.name, "id", rel.ID, "person", c.Subject, "answer", a.Decision, "status", rel.Status, "level", rel.Level)
	reply(w, 200, s.view(rel))
}
