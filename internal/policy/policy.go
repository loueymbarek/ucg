// Package policy decides whether a release request may proceed.
//
// The rules are written in Rego (release.rego) and evaluated by OPA inside the
// server (ADR-0006, ADR-0023). policy.json gives them their data.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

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
	version      string
	query        *rego.PreparedEvalQuery
	limit        time.Duration
}

// repeated refuses an object that has the same name twice. Go would silently use
// the last one, and a person who reads the file may believe the first. Letter
// case is ignored, as Go does.
func repeated(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	open, _ := t.(json.Delim)
	names := map[string]bool{}
	for (open == '{' || open == '[') && dec.More() {
		if open == '{' {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := t.(string)
			if names[fold(name)] {
				return fmt.Errorf("%q is there twice", name)
			}
			names[fold(name)] = true
		}
		if err := repeated(dec); err != nil {
			return err
		}
	}
	if open == '{' || open == '[' {
		_, err = dec.Token() // the end
	}
	return err
}

// fold gives names that Go treats as the same field the same text.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
			least = min(least, n)
		}
		return least
	}, s)
}

// Load parses and checks a policy document. Unknown fields are errors, so a
// typing mistake can never silently weaken a rule.
func Load(doc []byte) (*Rules, error) {
	if err := repeated(json.NewDecoder(bytes.NewReader(doc))); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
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
	r.version = version(releaseRego, doc)
	return &r, r.prepare(releaseRego)
}

// Version names the exact rules and document that were loaded.
func (r *Rules) Version() string { return r.version }
