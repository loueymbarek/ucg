//go:build unix

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"guardian/internal/evidence"
	"guardian/internal/ids"
	"guardian/internal/store"
)

const (
	evidencePath = "/api/v1/evidence"
	maxProof     = evidence.MaxFile + 4<<10 // the envelope and the request around it
)

// evidenceView is evidence about the file of a release.
type evidenceView struct {
	store.Evidence
	Problems []string `json:"problems"` // why it does not fully count; empty is good
}

// addEvidence saves signed evidence. Who sends it proves nothing: only the signatures count.
// Releases do not wait for it.
func (s *Server) addEvidence(w http.ResponseWriter, r *http.Request) {
	who, o, ok := s.pipeline(w, r)
	if !ok {
		return
	}
	body, tooLarge := io.ReadAll(r.Body)
	if !s.admit(w, r, o, who) {
		return
	}
	refuse := func(status int, code, msg, detail string) {
		s.refused(r.Context(), o, store.Refusal{KeyID: who.id, Level: who.level, Code: code, Detail: short(detail)})
		fail(w, status, code, msg)
	}
	if tooLarge != nil {
		refuse(413, "TOO_LARGE", "the evidence is too large", "the evidence is too large, or was cut off")
		return
	}
	var q struct {
		Project  string          `json:"project"`
		Evidence json.RawMessage `json:"evidence"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil || !ids.ValidName(q.Project) {
		refuse(400, "INVALID_REQUEST", "the request must be JSON with project and evidence", "the request must be JSON with project and evidence")
		return
	}
	if !who.may(q.Project) {
		refuse(403, "WRONG_PROJECT", "this key or pipeline belongs to another project", "evidence for project "+q.Project)
		return
	}
	now := s.now()
	if o.Rules.Expired(now) {
		refuse(403, "POLICY_EXPIRED", "the policy has expired, so no evidence key is valid", "evidence for project "+q.Project)
		return
	}
	e, err := evidence.Read(q.Evidence, &o.Rules.Policy, q.Project, now)
	switch {
	case errors.Is(err, evidence.ErrUntrusted):
		refuse(403, "EVIDENCE_NOT_TRUSTED", err.Error(), fmt.Sprintf("%v; project %s", err, q.Project))
		return
	case err != nil:
		refuse(400, "INVALID_EVIDENCE", err.Error(), fmt.Sprintf("%v; project %s", err, q.Project))
		return
	}
	kept, fresh, err := o.Store.AddEvidence(r.Context(), &store.Evidence{ID: ids.New("ev_"), Project: q.Project, KeyID: who.id, Received: now, Evidence: e})
	switch {
	case errors.Is(err, store.ErrTooMuchEvidence):
		refuse(429, "TOO_MUCH_EVIDENCE", err.Error()+"; try again later", "evidence for project "+q.Project)
	case err != nil:
		s.unavailable(w, r, o, err)
	case fresh:
		s.cfg.Log.Info("evidence", "organisation", o.name, "id", kept.ID, "project", kept.Project, "type", kept.Type, "check", kept.Check, "status", kept.Status, "self_attested", kept.SelfAttested)
		reply(w, 201, kept)
	default:
		reply(w, 200, kept)
	}
}

// proofs lists the evidence about the file of a release, with what is wrong with each.
func (s *Server) proofs(r *http.Request, o *organisation, rel *Release) (list []evidenceView, more bool, err error) {
	_, digest, _ := strings.Cut(rel.Request.Artifact, "@")
	found, more, err := o.Store.EvidenceOf(r.Context(), rel.Request.Project, digest)
	list = []evidenceView{}
	for _, e := range found {
		problems := []string{evidence.KeyGone} // without a valid policy no key is
		if o.Rules != nil && !o.Rules.Expired(s.now()) {
			problems = append([]string{}, e.Problems(&o.Rules.Policy, rel.Request.Project, rel.Request.Commit, rel.Request.RunID)...)
		}
		list = append(list, evidenceView{e, problems})
	}
	return list, more, err
}
