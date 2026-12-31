// Package policy decides whether a release request may proceed.
//
// The rules are written in Rego (internal/policyfile/release.rego) and evaluated by OPA inside the
// server (ADR-0006, ADR-0023). policy.json gives them their data.
package policy

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"guardian/internal/policyfile"
)

// Input holds facts established by the server, never claims made by the pipeline.
type Input struct {
	Project     string
	Environment string
	Level       int
	// StarterKnown says that the pipeline's identity names the person who started the run.
	StarterKnown bool
	Checks       []Check // each one that the environment needs
}

// Check is the state of a required check (evidence.Judge).
type Check struct {
	Name     string `json:"check"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`      // why it is not VERIFIED
	Evidence string `json:"evidence_id,omitempty"` // what decided it
}

func (c Check) String() string {
	if c.Reason == "" {
		return c.State
	}
	return c.State + " (" + c.Reason + ")"
}

// HumanApproval is the obligation to wait for people.
const HumanApproval = "HUMAN_APPROVAL"

// Decision is the result, with reasons in plain language.
type Decision struct {
	Allow       bool     `json:"allow"`
	Reasons     []string `json:"reasons,omitempty"`
	ReasonCodes []string `json:"reason_codes,omitempty"` // one for each reason; they do not change
	Obligations []string `json:"obligations,omitempty"`  // what must also be done: HumanApproval or nothing
	WouldDeny   bool     `json:"would_deny,omitempty"`   // allowed only because of the mode
	Mode        string   `json:"mode,omitempty"`         // of the environment, when the policy has it
	MinLevel    int      `json:"min_level,omitempty"`    // that the environment needs
	Version     string   `json:"policy_version"`

	Checks []Check `json:"checks,omitempty"` // when it was decided

	Approvals       int `json:"approvals,omitempty"`        // how many people must approve
	ApprovalMinutes int `json:"approval_minutes,omitempty"` // how long the release waits for them
}

// Waits reports whether a release needs approvals before it is deployed.
func (d Decision) Waits() bool { return slices.Contains(d.Obligations, HumanApproval) }

// Engine evaluates a request. With an error, the decision is a denial.
type Engine interface {
	Decide(context.Context, Input) (Decision, error)
}

// Environment is one deployment target and its rules.
type Environment = policyfile.Environment

// Rules is the policy of one organisation, ready for decisions.
type Rules struct {
	policyfile.Policy
	query *rego.PreparedEvalQuery
	limit time.Duration
}

func prepared(p *policyfile.Policy, err error) (*Rules, error) {
	if err != nil {
		return nil, err
	}
	r := &Rules{Policy: *p}
	if err := r.prepare(policyfile.Rego); err != nil {
		return nil, err
	}
	return r, nil
}

// Load reads a policy document without a signature.
func Load(doc []byte) (*Rules, error) { return prepared(policyfile.Load(doc)) }

// Verify reads a signed policy: see policyfile.Verify.
func Verify(file []byte, organisation string, pub ed25519.PublicKey, now time.Time) (*Rules, error) {
	return prepared(policyfile.Verify(file, organisation, pub, now))
}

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
		noWait, noChecks := "", ""
		if len(e.Checks) > 0 {
			noChecks = " and does not need the checks"
		}
		if e.Approvals > 0 {
			noWait = " and does not wait for approvals"
		}
		switch e.Mode {
		case "observe", "warn":
			weak = append(weak, e.Mode+" mode accepts every level"+noChecks+noWait)
		case "canary":
			weak = append(weak, "canary mode accepts every level"+noChecks+noWait+", except for "+strings.Join(e.Canary, ", "))
		}
		if len(e.Checks) == 0 {
			weak = append(weak, "no security evidence is required")
		}
		for _, check := range slices.Sorted(maps.Keys(e.Checks)) {
			c := e.Checks[check]
			if c.SelfAttested {
				weak = append(weak, fmt.Sprintf("the build job itself may sign the check %s, so an attacker in the job can invent it", check))
			}
			if c.OtherRun {
				weak = append(weak, fmt.Sprintf("the check %s may come from another run", check))
			}
			if len(c.NotFor) > 0 {
				weak = append(weak, fmt.Sprintf("the check %s is not needed for %s", check, strings.Join(c.NotFor, ", ")))
			}
		}
		if e.Approvals == 0 {
			weak = append(weak, "no human approval is required")
		}
		list = append(list, name+": "+strings.Join(weak, "; "))
	}
	return list
}

// Denied is the decision of an expired policy.
func (r *Rules) Denied(environment string) Decision {
	e := r.Environments[environment]
	return Decision{Version: r.Version(), Mode: e.Mode, MinLevel: e.MinLevel, ReasonCodes: []string{"POLICY_EXPIRED"}, Reasons: []string{"the policy has expired; the administrator of UCG must sign it again"}}
}
