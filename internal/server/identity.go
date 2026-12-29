//go:build unix

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"guardian/internal/citoken"
	"guardian/internal/grant"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
	"guardian/internal/store"
)

// asker is a verified pipeline: the holder of a registered key, or a pipeline
// whose identity token was checked.
type asker struct {
	id       string // of the key, or policyfile.PipelinePrefix and the name in the policy
	projects []string
	level    int
	key      *PipelineKey    // nil for an identity
	identity *store.Identity // nil for a key
}

func (a asker) may(project string) bool { return slices.Contains(a.projects, project) }

// trusted is a CI system in the policy of one organisation.
type trusted struct {
	o      *organisation
	name   string
	system *citoken.System
}

// systems prepares the CI systems of a policy, by issuer and audience. A token finds
// its organisation with these two: the audience ends with the organisation's name.
func (s *Server) systems(rules *policy.Rules) (map[string]trusted, error) {
	list := map[string]trusted{}
	for name, set := range rules.CISystems {
		system, err := citoken.New(set, s.cfg.Now)
		if err != nil {
			return nil, fmt.Errorf("the policy: CI system %s: %w", name, err)
		}
		list[set.Issuer+" "+set.Audience] = trusted{name: name, system: system}
	}
	return list, nil
}

// identify checks an identity token.
func (s *Server) identify(w http.ResponseWriter, r *http.Request, raw string) (asker, *organisation, bool) {
	issuer, audience, _ := citoken.Peek(raw) // empty when it is no token, and no policy has that
	t, known := s.trusted[issuer+" "+audience]
	if !known {
		fail(w, 401, "UNAUTHENTICATED", "a valid pipeline key or identity token is required")
		return asker{}, nil, false
	}
	token, err := t.system.Verify(r.Context(), raw)
	if errors.Is(err, citoken.ErrUnavailable) {
		s.log(r.Context(), t.o, "cannot check identity tokens", err, "ci_system", t.name)
		fail(w, 503, "UNAVAILABLE", "UCG cannot check identity tokens of this CI system now; nothing was authorized")
		return asker{}, nil, false
	}
	if err != nil {
		s.cfg.Log.Warn("identity token refused", "organisation", t.o.name, "ci_system", t.name, "error", err, "correlation_id", number(r.Context()))
		fail(w, 401, "UNAUTHENTICATED", err.Error())
		return asker{}, nil, false
	}
	if !s.usable(w, r, t.o) {
		return asker{}, nil, false
	}
	name, reason := t.o.Rules.Find(t.name, token.From)
	from := fmt.Sprintf("project %s, branch %s, pipeline file %s", token.From.Project, token.From.Branch, token.From.PipelineFile)
	if name == "" {
		// On a public CI system everybody can get a token. So this is not in the audit
		// record: strangers could fill it.
		s.cfg.Log.Warn("unknown pipeline", "organisation", t.o.name, "ci_system", t.name, "from", short(from), "correlation_id", number(r.Context()))
		fail(w, 403, "PIPELINE_NOT_ALLOWED", short(reason+": "+from))
		return asker{}, nil, false
	}
	if reason == "" {
		reason = token.Problem
	}
	if reason != "" {
		s.refused(r.Context(), t.o, store.Refusal{KeyID: policyfile.PipelinePrefix + name, Level: 2, Code: "PIPELINE_NOT_ALLOWED", Detail: short(reason + ": " + from)})
		fail(w, 403, "PIPELINE_NOT_ALLOWED", short(reason+": "+from))
		return asker{}, nil, false
	}
	starter := t.o.Rules.CISystems[t.name].Claims.Starter
	return asker{id: policyfile.PipelinePrefix + name, projects: t.o.Rules.Pipelines[name].Projects, level: 2,
		identity: &store.Identity{Pipeline: name, CISystem: t.name, Issuer: issuer, Project: token.From.Project, Branch: token.From.Branch,
			PipelineFile: token.From.PipelineFile, Run: token.Run, Commit: token.Commit, TokenID: token.ID, StarterClaim: starter, Starter: token.Starter}}, t.o, true
}

// complete puts commit and run of the token into the request. It reports what
// the request says differently.
func (a asker) complete(q *ReleaseRequest) (problem string) {
	if a.identity == nil {
		return ""
	}
	for _, c := range []struct {
		name  string
		asked *string
		proof string
	}{{"run_id", &q.RunID, a.identity.Run}, {"commit", &q.Commit, a.identity.Commit}} {
		if c.proof == "" { // this CI system does not say it, so it stays a claim of the pipeline
			continue
		}
		if *c.asked != "" && *c.asked != c.proof {
			return fmt.Sprintf("%s is %s, but the identity token says %s", c.name, *c.asked, c.proof)
		}
		*c.asked = c.proof
	}
	return ""
}

// same reports whether the policy still has the pipeline that made a release.
func (o *organisation) same(rel *Release) bool {
	i := rel.Identity
	if i == nil || o.Rules.CISystems[i.CISystem].Issuer != i.Issuer {
		return false
	}
	name, reason := o.Rules.Find(i.CISystem, policyfile.Source{Project: i.Project, Branch: i.Branch, PipelineFile: i.PipelineFile})
	return reason == "" && name == i.Pipeline && slices.Contains(o.Rules.Pipelines[name].Projects, rel.Request.Project)
}

// ---- read tickets

// An identity token often ends before the deployment does, and most CI systems do
// not give a second one. So the answer to a request has a ticket, which can only
// read the state of that one release (ADR-0031).

const (
	ticketPrefix = "ucgr_"
	ticketLife   = 10*time.Minute + grant.MaxLifetime + resultWait // and the time for approvals
)

func (o *organisation) proof(content string) string {
	// The key is made from the signing key, with a text that nothing else uses.
	key := hmac.New(sha256.New, ed25519.PrivateKey(o.SigningKey).Seed())
	key.Write([]byte("ucg read ticket v1"))
	h := hmac.New(sha256.New, key.Sum(nil))
	h.Write([]byte(content))
	return hex.EncodeToString(h.Sum(nil))
}

func (o *organisation) ticket(rel *Release) string {
	end := rel.Created.Add(ticketLife + time.Duration(rel.Decision.ApprovalMinutes)*time.Minute)
	content := fmt.Sprintf("%s.%s.%d", o.name, rel.ID, end.Unix())
	return ticketPrefix + content + "." + o.proof(content)
}

// checkTicket returns the organisation when the ticket is for this release.
func (s *Server) checkTicket(token, id string) *organisation {
	at := strings.LastIndex(token, ".")
	if at < len(ticketPrefix) {
		return nil
	}
	content, proof := token[len(ticketPrefix):at], token[at+1:]
	parts := strings.Split(content, ".")
	if len(parts) != 3 || parts[1] != id {
		return nil
	}
	o := s.organisations[parts[0]]
	if o == nil || !hmac.Equal([]byte(o.proof(content)), []byte(proof)) {
		return nil
	}
	end, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || !s.cfg.Now().Before(time.Unix(end, 0)) {
		return nil
	}
	return o
}

// stoppedRelease says why a release must not get a grant any more, or returns nothing.
func (s *Server) stoppedRelease(ctx context.Context, o *organisation, keys []PipelineKey, rel *Release) (reason string, err error) {
	if o.outdated(rel) {
		return policyChanged, nil
	}
	if strings.HasPrefix(rel.KeyID, policyfile.PipelinePrefix) {
		if !o.same(rel) {
			return "the policy does not have this pipeline any more; nothing was deployed", nil
		}
		return "", nil
	}
	stopped, err := s.stopped(ctx, o, keys, rel.KeyID)
	if stopped {
		reason = "the pipeline key was revoked, or its entry in the key file was changed or removed, before the gateway collected the grant; nothing was deployed"
	}
	return reason, err
}
