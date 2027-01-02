package policyfile

import (
	"crypto/ecdsa"
	"fmt"
	"maps"
	"slices"
	"time"

	"guardian/internal/ids"
)

const (
	maxChecks    = 20 // in one environment
	normalMaxAge = 24 // hours
	longestAge   = 30 * 24
)

// Kinds of checks that need a Cosign signature of the file itself (FR-084). They are two, and a key is for one of them:
// somebody could let a key for files sign a file that looks, to the signature, like the signature of an image.
const (
	CosignFile  = "cosign_file"
	CosignImage = "cosign_image"
)

// RequiredCheck is a security check that a release needs in an environment (FR-060).
type RequiredCheck struct {
	Kind     string   `json:"kind,omitempty"`          // empty: the signed result of a tool
	Tool     string   `json:"tool,omitempty"`          // that must have made the result
	Versions []string `json:"versions,omitempty"`      // of the tool; without a list, every version
	MaxAge   int      `json:"max_age_hours,omitempty"` // since the check finished; Load fills it in
	NotFor   []string `json:"not_for,omitempty"`       // projects that do not need it

	// Weaker than normal:
	SelfAttested bool `json:"self_attested,omitempty"` // the build job may sign it, so an attacker in the job can, too
	OtherRun     bool `json:"other_run,omitempty"`     // a result of another run for the same file and commit is enough
}

// Age is how old a result can be.
func (c RequiredCheck) Age() time.Duration { return time.Duration(c.MaxAge) * time.Hour }

// Cosign reports whether the check needs a Cosign signature.
func (c RequiredCheck) Cosign() bool { return c.Kind == CosignFile || c.Kind == CosignImage }

// MaySign reports whether the policy believes this key for a check of a project.
func (k EvidenceKey) MaySign(project, check string) bool {
	return slices.Contains(k.Projects, project) && slices.Contains(k.Checks, check)
}

// Signs reports whether a Cosign signature of this kind and key means something for a project.
func (r *Policy) Signs(k EvidenceKey, project, kind string) bool {
	for _, e := range r.Environments {
		for name, c := range e.Checks {
			if c.Kind == kind && k.MaySign(project, name) {
				return true
			}
		}
	}
	return false
}

// SignsResults reports whether the policy believes this key for the result of a check. A key for Cosign
// signatures cannot make one: see checkKinds.
func (r *Policy) SignsResults(k EvidenceKey, project, check string) bool {
	return k.MaySign(project, check) && !r.SignsAnything(k, project)
}

// SignsAnything reports whether a key is for Cosign signatures of a project.
func (r *Policy) SignsAnything(k EvidenceKey, project string) bool {
	return r.Signs(k, project, CosignFile) || r.Signs(k, project, CosignImage)
}

// checkKinds refuses a name that means two things, and a key for two kinds of checks: who can make a tool sign any
// file could write a file that looks like the signature of an image or the result of a check.
func (r *Policy) checkKinds() error {
	kinds := map[string]string{}
	for _, e := range r.Environments {
		for name, c := range e.Checks {
			if kind, there := kinds[name]; there && kind != c.Kind {
				return fmt.Errorf("the check %q has another kind in another environment", name)
			}
			kinds[name] = c.Kind
		}
	}
	for name, k := range r.EvidenceKeys {
		for _, check := range k.Checks { // one that no environment needs counts as a result
			if first := k.Checks[0]; kinds[first] != kinds[check] {
				return fmt.Errorf("evidence key %s: %s and %s are different kinds of checks, so they need different keys", name, first, check)
			}
		}
	}
	return nil
}

// checkChecks also refuses a check that nobody can pass: it is a typing mistake.
func (r *Policy) checkChecks() error {
	for name, e := range r.Environments {
		if len(e.Checks) > maxChecks {
			return fmt.Errorf("environment %s: there are more than %d checks", name, maxChecks)
		}
		for _, check := range slices.Sorted(maps.Keys(e.Checks)) {
			c := e.Checks[check]
			mistake := func(text string) error { return fmt.Errorf("environment %s, check %q: %s", name, check, text) }
			switch {
			case !ids.ValidName(check):
				return mistake("the name must have lower-case letters, digits and hyphens")
			case c.Kind != "" && !c.Cosign():
				return mistake("kind must be " + CosignFile + " or " + CosignImage + ", or must not be there")
			case c.Cosign() && (c.Tool != "" || len(c.Versions) > 0 || c.MaxAge != 0 || c.OtherRun):
				return mistake("a Cosign signature says only who signed the file, so tool, versions, max_age_hours and other_run cannot be there")
			case c.Cosign():
			case !Plain(c.Tool, 100):
				return mistake("it needs the name of the tool")
			case c.MaxAge < 0 || c.MaxAge > longestAge:
				return mistake(fmt.Sprintf("max_age_hours must be 1 to %d", longestAge))
			}
			for i, v := range c.Versions {
				if !Plain(v, 100) || slices.Contains(c.Versions[:i], v) {
					return mistake("a version is empty, not valid or repeated")
				}
			}
			for i, p := range c.NotFor {
				if !slices.Contains(e.Projects, p) || slices.Contains(c.NotFor[:i], p) {
					return mistake(fmt.Sprintf("not_for: %q is there twice, or is not one of the projects", p))
				}
			}
			for _, p := range e.Projects {
				if slices.Contains(c.NotFor, p) {
					continue
				}
				signer := false
				for _, k := range r.EvidenceKeys {
					if _, ok := k.Key.(*ecdsa.PublicKey); c.Kind == CosignFile && !ok {
						continue // it would need the whole file
					}
					signer = signer || k.MaySign(p, check) && (k.Signer == SignerIndependent || c.SelfAttested)
				}
				if !signer && c.Kind == CosignFile {
					return mistake(fmt.Sprintf("no evidence key of the kind ECDSA P-256 can sign it for project %s", p))
				}
				if !signer {
					return mistake(fmt.Sprintf("no evidence key can sign it for project %s", p))
				}
			}
			if c.MaxAge == 0 && c.Kind == "" {
				c.MaxAge = normalMaxAge
				e.Checks[check] = c
			}
		}
	}
	return r.checkKinds()
}
