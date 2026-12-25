// Package policy decides whether a release request may proceed.
//
// The rules are written in Rego (release.rego) and evaluated by OPA inside the
// server (ADR-0006, ADR-0023). policy.json gives them their data.
package policy

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"guardian/internal/ids"
)

// Input holds facts established by the server, never claims made by the pipeline.
type Input struct {
	Project     string
	Environment string
	Level       int
}

// Decision is the result, with reasons in plain language.
type Decision struct {
	Allow       bool     `json:"allow"`
	Reasons     []string `json:"reasons,omitempty"`
	ReasonCodes []string `json:"reason_codes,omitempty"` // one for each reason; they do not change
	Obligations []string `json:"obligations,omitempty"`  // what must also be done; none exist yet
	WouldDeny   bool     `json:"would_deny,omitempty"`   // observe mode only
	Version     string   `json:"policy_version"`
}

// Engine evaluates a request. With an error, the decision is a denial.
type Engine interface {
	Decide(context.Context, Input) (Decision, error)
}

// Environment is one deployment target and its rules.
type Environment struct {
	Gateway  string   `json:"gateway"`
	Projects []string `json:"projects"`
	MinLevel int      `json:"min_level"`
	Mode     string   `json:"mode"` // enforce or observe
}

// Rules is the policy of one organisation.
type Rules struct {
	Environments map[string]Environment `json:"environments"`

	// Set by Verify.
	Content  string    `json:"-"` // hash of the key and of what was signed
	Signer   string    `json:"-"` // ID of the key
	SignedAt time.Time `json:"-"`
	Expires  time.Time `json:"-"`

	version string
	query   *rego.PreparedEvalQuery
	limit   time.Duration
}

// Load parses and checks a policy document. Unknown fields are errors, so a
// typing mistake can never silently weaken a rule.
func Load(doc []byte) (*Rules, error) {
	var r Rules
	if err := strict(doc, &r); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if len(r.Environments) == 0 {
		return nil, fmt.Errorf("policy: no environments")
	}
	for name, e := range r.Environments {
		switch {
		case !ids.ValidName(name):
			return nil, fmt.Errorf("policy: invalid environment name %q", name)
		case !ids.ValidName(e.Gateway):
			return nil, fmt.Errorf("policy: environment %s needs a valid gateway", name)
		case e.MinLevel < 1 || e.MinLevel > 4:
			return nil, fmt.Errorf("policy: environment %s: min_level must be 1 to 4", name)
		case e.Mode != "enforce" && e.Mode != "observe":
			return nil, fmt.Errorf("policy: environment %s: mode must be enforce or observe", name)
		}
		for _, p := range e.Projects {
			if !ids.ValidName(p) {
				return nil, fmt.Errorf("policy: environment %s: invalid project name %q", name, p)
			}
		}
	}
	r.version = version(releaseRego, doc)
	return &r, r.prepare(releaseRego)
}

// Version names the exact rules and document that were loaded.
func (r *Rules) Version() string { return r.version }

// recommended is the lowest level for production (SEC-024).
const recommended = 3

// Warnings says for each environment how it is weaker than UCG recommends:
// level L3, required evidence and at least one human approval.
func (r *Rules) Warnings() (list []string) {
	for _, name := range slices.Sorted(maps.Keys(r.Environments)) {
		e := r.Environments[name]
		var weak []string
		if e.MinLevel < recommended {
			weak = append(weak, fmt.Sprintf("it accepts level L%d, and L%d is recommended", e.MinLevel, recommended))
		}
		if e.Mode == "observe" {
			weak = append(weak, "observe mode accepts every level")
		}
		// A policy cannot require these two yet.
		weak = append(weak, "no security evidence is required", "no human approval is required")
		list = append(list, name+": "+strings.Join(weak, "; "))
	}
	return list
}
