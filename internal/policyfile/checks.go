package policyfile

import (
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

// RequiredCheck is a security check that a release needs in an environment (FR-060).
type RequiredCheck struct {
	Tool     string   `json:"tool"`                    // that must have made the result
	Versions []string `json:"versions,omitempty"`      // of the tool; without a list, every version
	MaxAge   int      `json:"max_age_hours,omitempty"` // since the check finished; Load fills it in
	NotFor   []string `json:"not_for,omitempty"`       // projects that do not need it

	// Weaker than normal:
	SelfAttested bool `json:"self_attested,omitempty"` // the build job may sign it, so an attacker in the job can, too
	OtherRun     bool `json:"other_run,omitempty"`     // a result of another run for the same file and commit is enough
}

// Age is how old a result can be.
func (c RequiredCheck) Age() time.Duration { return time.Duration(c.MaxAge) * time.Hour }

// MaySign reports whether the policy believes this key for a check of a project.
func (k EvidenceKey) MaySign(project, check string) bool {
	return slices.Contains(k.Projects, project) && slices.Contains(k.Checks, check)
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
					signer = signer || k.MaySign(p, check) && (k.Signer == SignerIndependent || c.SelfAttested)
				}
				if !signer {
					return mistake(fmt.Sprintf("no evidence key can sign it for project %s", p))
				}
			}
			if c.MaxAge == 0 {
				c.MaxAge = normalMaxAge
				e.Checks[check] = c
			}
		}
	}
	return nil
}
