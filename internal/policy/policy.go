// Package policy decides whether a release request may proceed.
//
// Engine is the seam where OPA/Rego plugs in (ADR-0006). Rules is a small
// built-in engine used until then.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"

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
	Allow     bool     `json:"allow"`
	Reasons   []string `json:"reasons,omitempty"`
	WouldDeny bool     `json:"would_deny,omitempty"` // observe mode only
	Version   string   `json:"policy_version"`
}

// Engine evaluates a request.
type Engine interface {
	Decide(Input) Decision
}

// Environment is one deployment target and its rules.
type Environment struct {
	Gateway  string   `json:"gateway"`
	Projects []string `json:"projects"`
	MinLevel int      `json:"min_level"`
	Mode     string   `json:"mode"` // enforce or observe
}

// Rules is the built-in engine.
type Rules struct {
	Environments map[string]Environment `json:"environments"`
	version      string
}

// Load parses and checks a policy document. Unknown fields are errors, so a
// typing mistake can never silently weaken a rule.
func Load(doc []byte) (*Rules, error) {
	var r Rules
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("policy: data after the document")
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
	sum := sha256.Sum256(doc)
	r.version = "sha256:" + hex.EncodeToString(sum[:])
	return &r, nil
}

// Version names the exact document that was loaded.
func (r *Rules) Version() string { return r.version }

// Decide applies the rules. Unknown environments and projects are refused in
// every mode; observe mode only relaxes the assurance level.
func (r *Rules) Decide(in Input) Decision {
	d := Decision{Version: r.version}
	env, ok := r.Environments[in.Environment]
	if !ok {
		d.Reasons = []string{"environment is not defined in the policy"}
		return d
	}
	if !slices.Contains(env.Projects, in.Project) {
		d.Reasons = []string{"project is not allowed in this environment"}
		return d
	}
	if in.Level < env.MinLevel {
		d.Reasons = []string{fmt.Sprintf("this environment needs assurance level L%d, the request has L%d", env.MinLevel, in.Level)}
		d.Allow, d.WouldDeny = env.Mode == "observe", env.Mode == "observe"
		return d
	}
	d.Allow = true
	return d
}
