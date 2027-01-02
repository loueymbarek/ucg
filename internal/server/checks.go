//go:build unix

package server

import (
	"context"
	"maps"
	"slices"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/evidence"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
	"guardian/internal/store"
)

// judge finds out in which state each check is that the environment needs, and which evidence
// decided it. UCG reads it again each time: it can be too old by now, or a new result can be there.
func judge(ctx context.Context, o *organisation, q ReleaseRequest, now time.Time) (list []policy.Check, err error) {
	e := o.Rules.Environments[q.Environment]
	ref, err := artifact.Parse(q.Artifact)
	if err != nil {
		return nil, err
	}
	about := evidence.About{Project: q.Project, Environment: q.Environment, Digest: ref.Digest, Commit: q.Commit, Run: q.RunID}
	for _, name := range slices.Sorted(maps.Keys(e.Checks)) {
		keys := []string{}
		for _, k := range o.Rules.EvidenceKeys {
			if k.MaySign(q.Project, name) && (k.Signer == policyfile.SignerIndependent || e.Checks[name].SelfAttested) {
				keys = append(keys, k.ID)
			}
		}
		check := name
		switch e.Checks[name].Kind { // a signature names no check
		case policyfile.CosignFile:
			check = evidence.SignedFile
		case policyfile.CosignImage:
			check = evidence.SignedImage
		}
		found, err := o.Store.EvidenceFor(ctx, q.Project, ref.Digest, check, keys)
		if err != nil {
			return nil, err
		}
		facts := make([]evidence.Evidence, len(found))
		for i, f := range found {
			facts[i] = f.Evidence
		}
		c := policy.Check{Name: name}
		var i int
		if c.State, c.Reason, i = evidence.Judge(&o.Rules.Policy, about, name, facts, now); i >= 0 {
			c.Evidence = found[i].ID
		}
		list = append(list, c)
	}
	return list, nil
}

// lost says which check stops a release that was allowed. Nothing does when the mode does not block.
func lost(o *organisation, rel *store.Release, list []policy.Check) string {
	if o.Rules.Environments[rel.Request.Environment].Enforces(rel.Request.Project) {
		for _, c := range list {
			if !evidence.Good(c.State) {
				return "the check " + c.Name + " is now " + c.String()
			}
		}
	}
	return ""
}
