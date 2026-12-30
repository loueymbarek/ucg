package policyfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"guardian/internal/ids"
)

// PipelinePrefix begins the ID of a pipeline that proved who it is. The ID of a
// registered key never has a colon.
const PipelinePrefix = "ci:"

// CISystem is a CI system whose identity tokens are believed (FR-134). A new
// one needs only these settings.
type CISystem struct {
	Type     string            `json:"type,omitempty"` // gitlab or github; only a connection and level L3 need it (ADR-0035)
	Issuer   string            `json:"issuer"`
	Audience string            `json:"audience"`          // https://.../<organisation>
	Keys     json.RawMessage   `json:"keys,omitempty"`    // public keys (JWKS); without them UCG asks the issuer
	CA       string            `json:"ca,omitempty"`      // certificate of a private CA, as PEM text
	Claims   Claims            `json:"claims"`            // where the token says what
	Require  map[string]string `json:"require,omitempty"` // claims that must have exactly this value
}

const githubIssuer = "https://token.actions.githubusercontent.com"

// fits reports whether the issuer can be one of the type. A company at GitHub can
// have its name after the address.
func (s CISystem) fits() bool {
	github := strings.HasPrefix(s.Issuer+"/", githubIssuer+"/")
	return s.Type == "" || s.Type == "gitlab" && !github || s.Type == "github" && github
}

// Reaches is the highest level that a pipeline of this CI system can show. For L3, UCG asks the
// system itself, and this must have been tested with a real one (ADR-0038).
func (s CISystem) Reaches() int {
	if s.Type == "gitlab" {
		return 3
	}
	return 2
}

// Claims names the claims of a token. Two of them may be the same claim.
type Claims struct {
	Project      string `json:"project"`
	Branch       string `json:"branch"`
	PipelineFile string `json:"pipeline_file"`
	Run          string `json:"run"`
	Commit       string `json:"commit,omitempty"`  // optional: some systems do not say it
	Starter      string `json:"starter,omitempty"` // the person who started the run; optional, too
}

// Source is where a pipeline comes from, in the words of its CI system.
type Source struct {
	Project      string `json:"project"`
	Branch       string `json:"branch"`
	PipelineFile string `json:"pipeline_file"`
}

// Pipeline is one pipeline that may ask for releases of these projects.
type Pipeline struct {
	CISystem string   `json:"ci_system"`
	Projects []string `json:"projects"`
	From     Source   `json:"from"` // exact values, no patterns
}

// HTTPS reports whether s is an https:// address without a user, a query or a fragment.
func HTTPS(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, "?#")
}

// Plain reports whether a text is short enough and has only visible characters.
func Plain(s string, most int) bool {
	return s != "" && len(s) <= most && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar })
}

func (r *Policy) checkPipelines() error {
	systems := map[string]string{}
	for name, s := range r.CISystems {
		c := s.Claims
		switch id := s.Issuer + " " + s.Audience; {
		case !ids.ValidName(name):
			return fmt.Errorf("invalid name of a CI system %q", name)
		case !HTTPS(s.Issuer) || !HTTPS(s.Audience):
			return fmt.Errorf("CI system %s: issuer and audience must be https:// addresses", name)
		case !s.fits():
			return fmt.Errorf("CI system %s: type must be gitlab or github, and github only with the issuer of GitHub", name)
		case systems[id] != "":
			return fmt.Errorf("CI systems %s and %s have the same issuer and audience", name, systems[id])
		case !Plain(c.Project, 200) || !Plain(c.Branch, 200) || !Plain(c.PipelineFile, 200) || !Plain(c.Run, 200) || c.Commit != "" && !Plain(c.Commit, 200) || c.Starter != "" && !Plain(c.Starter, 200):
			return fmt.Errorf("CI system %s: claims must name project, branch, pipeline_file and run", name)
		case string(s.Keys) == "null":
			return fmt.Errorf("CI system %s: keys are empty", name)
		default:
			systems[id] = name
		}
		for claim, value := range s.Require {
			if !Plain(claim, 200) || !Plain(value, 500) {
				return fmt.Errorf("CI system %s: require has an empty name or value", name)
			}
		}
	}
	sources := map[string]string{}
	for name, p := range r.Pipelines {
		id := strings.Join([]string{p.CISystem, p.From.Project, p.From.Branch, p.From.PipelineFile}, "\n")
		_, there := r.CISystems[p.CISystem]
		switch {
		case !ids.ValidName(name):
			return fmt.Errorf("invalid name of a pipeline %q", name)
		case !there:
			return fmt.Errorf("pipeline %s: unknown CI system %q", name, p.CISystem)
		case len(p.Projects) == 0:
			return fmt.Errorf("pipeline %s has no projects", name)
		case !Plain(p.From.Project, 500) || !Plain(p.From.Branch, 500) || !Plain(p.From.PipelineFile, 500):
			return fmt.Errorf("pipeline %s: from must have project, branch and pipeline_file", name)
		case strings.Contains(id, "*"):
			return fmt.Errorf("pipeline %s: patterns with * do not work, write the exact value", name)
		case sources[id] != "":
			return fmt.Errorf("pipelines %s and %s have the same source; use one with both projects", name, sources[id])
		}
		sources[id] = name
		for i, project := range p.Projects {
			if !ids.ValidName(project) || slices.Contains(p.Projects[:i], project) {
				return fmt.Errorf("pipeline %s: invalid or repeated project %q", name, project)
			}
		}
	}
	return nil
}

// audiences makes sure that a token for this policy names the organisation. So a
// token belongs to one organisation, whatever the policies of the others say.
func (r *Policy) audiences(organisation string) error {
	for name, s := range r.CISystems {
		if !strings.HasSuffix(s.Audience, "/"+organisation) {
			return fmt.Errorf("policy: CI system %s: the audience must end with /%s, the name of the organisation", name, organisation)
		}
	}
	return nil
}

// Find returns the pipeline that a token of this CI system comes from. With a
// reason, the pipeline is refused. The name is then one of the same project of the
// CI system, or empty when the policy does not know that project.
func (r *Policy) Find(system string, from Source) (name, reason string) {
	reason = "the policy does not know this pipeline"
	branch := false
	for _, n := range slices.Sorted(maps.Keys(r.Pipelines)) { // the same refusal every time
		p := r.Pipelines[n]
		if p.CISystem != system || p.From.Project != from.Project {
			continue
		}
		switch same := p.From.Branch == from.Branch; {
		case p.From == from:
			return n, ""
		case same && !branch:
			name, reason, branch = n, "the policy does not allow this pipeline file of the pipeline's project", true
		case name == "":
			name, reason = n, "the policy does not allow this branch of the pipeline's project"
		}
	}
	return name, reason
}

// Proves says why a pipeline cannot have shown this level for this project, or
// returns nil. A level above L1 needs a pipeline that is in the policy.
func (r *Policy) Proves(project, id string, level int) error {
	name, identity := strings.CutPrefix(id, PipelinePrefix)
	switch {
	case !identity && level > 1:
		return errors.New("a registered key gives level L1 only")
	case identity && !slices.Contains(r.Pipelines[name].Projects, project):
		return errors.New("the policy does not have this pipeline for this project")
	case identity && level > r.CISystems[r.Pipelines[name].CISystem].Reaches():
		return errors.New("the CI system of this pipeline cannot show this level")
	}
	return nil
}
