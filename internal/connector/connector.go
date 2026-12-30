// Package connector is what UCG knows about the CI systems that it can ask (FR-020). The
// rest of UCG uses only the types here, and no word that belongs to one CI system.
package connector

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"guardian/internal/policyfile"
)

// Kind is a CI system that UCG has a connector for.
type Kind string

const (
	GitLab Kind = "gitlab"
	GitHub Kind = "github"
)

const githubAPI = "https://api.github.com"

// Address returns the connector and the address for the token of a connection. Only the signed
// policy decides that, so nobody who can add a connection can send a token to another place.
func Address(s policyfile.CISystem) (Kind, string, error) {
	switch k := Kind(s.Type); k {
	case GitLab:
		return k, s.Issuer, nil
	case GitHub:
		return k, githubAPI, nil
	}
	return "", "", errors.New(`the signed policy does not say the "type" of this CI system: gitlab or github`)
}

// Repository is a place with code. IDs are those of the CI system: they never change.
type Repository struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch,omitempty"`
	Private       bool   `json:"private"`
}

// Workflow is a file that says what a run does.
type Workflow struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Path       string `json:"path"`
}

// State is where a run or a job is.
type State string

const (
	Waiting   State = "waiting"
	Running   State = "running"
	Succeeded State = "succeeded"
	Failed    State = "failed"
	Cancelled State = "cancelled"
	Skipped   State = "skipped"
	Unknown   State = "unknown" // a word that the connector does not know
)

// Run is one execution of a workflow.
type Run struct {
	ID         string    `json:"id"`
	Repository string    `json:"repository"`
	Workflow   string    `json:"workflow"`
	Branch     string    `json:"branch"`
	Commit     string    `json:"commit"`
	Starter    string    `json:"starter,omitempty"` // ID of the person or program; not in a list of runs
	Trigger    string    `json:"trigger,omitempty"` // in the words of the CI system
	State      State     `json:"state"`
	Native     string    `json:"native_state"` // in the words of the CI system
	Created    time.Time `json:"created,omitzero"`
	Updated    time.Time `json:"updated,omitzero"`
	Finished   time.Time `json:"finished,omitzero"` // not in a list of runs
	// The code belongs to a copy of the repository, which a stranger can own. Its branch can have any name.
	Fork bool `json:"fork,omitempty"`
	Tag  bool `json:"tag,omitempty"` // Branch is the name of a tag; not in a list of runs
}

// Job is a part of a run.
type Job struct {
	ID       string    `json:"id"`
	Run      string    `json:"run"`
	Name     string    `json:"name"`
	Runner   string    `json:"runner,omitempty"`
	State    State     `json:"state"`
	Native   string    `json:"native_state"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
}

// Runner is a computer that runs jobs.
type Runner struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Shared bool   `json:"shared"` // not only for one repository
	Online bool   `json:"online"`
}

// Protection says who can change a branch.
type Protection struct {
	Branch        string `json:"branch"`
	Protected     bool   `json:"protected"`
	RulesKnown    bool   `json:"rules_known"`    // false: the CI system does not show the next two to this token
	ForcePush     bool   `json:"force_push"`     // also when the CI system does not say who can
	DirectPushers bool   `json:"direct_pushers"` // somebody can push without a review
	ReviewsKnown  bool   `json:"reviews_known"`  // false: the CI system does not tell the next one
	Reviews       int    `json:"reviews"`        // approvals that a change needs
}

// Event is a message of the CI system. It is only a hint: UCG asks about the run.
type Event struct {
	ID, Kind, Repository, Run string
	Time                      time.Time
}

// Page is one part of a list. Next is empty at the end.
type Page[T any] struct {
	List []T
	Next string
}

// The errors of a connector. They never have the token, or a text of the CI system.
var (
	ErrToken       = errors.New("the CI system refuses the token: it is wrong, has expired or was revoked")
	ErrWrites      = errors.New("the token can do more than read; make one that can only read")
	ErrForbidden   = errors.New("the token may not read this")
	ErrNotFound    = errors.New("the CI system does not have this, or does not show it")
	ErrBusy        = errors.New("the CI system says that there are too many requests")
	ErrUnreachable = errors.New("the CI system cannot be reached, or has a problem")
	ErrCertificate = errors.New("the certificate of the CI system is not trusted")
	ErrAnswer      = errors.New("the answer of the CI system was not understood")
)

// Connector asks one CI system. It only reads.
type Connector interface {
	// Check asks what the token can do. It must be able to read, and nothing else.
	Check(ctx context.Context) error
	Repositories(ctx context.Context, page string) (Page[Repository], error)
	Workflows(ctx context.Context, repository, page string) (Page[Workflow], error)
	// Runs lists those that changed since a time, the newest first.
	Runs(ctx context.Context, repository string, since time.Time, page string) (Page[Run], error)
	Run(ctx context.Context, repository, id string) (Run, error)
	Jobs(ctx context.Context, repository, run, page string) (Page[Job], error)
	Runners(ctx context.Context, repository, page string) (Page[Runner], error)
	Protection(ctx context.Context, repository, branch string) (Protection, error)
}

// MaxPages is the most pages of one list that anybody should read.
const MaxPages = 100

// Has reports whether there is a connector for a kind.
func Has(k Kind) bool { return k == GitLab || k == GitHub }

// New returns the connector for a kind, or nil when there is none or the token has not its form. It does not connect.
// Before each request it calls may, and an error of may is the result.
func New(k Kind, address string, t Token, roots *x509.CertPool, may func() error) Connector {
	switch k {
	case GitLab:
		return NewGitLab(address, t, roots, may)
	case GitHub:
		return NewGitHub(address, t, roots, may)
	}
	return nil
}

// System is one line of the list of what UCG can do with a CI system (FR-025).
type System struct {
	Name      string            `json:"name"`
	Levels    []string          `json:"levels"`              // assurance levels that a pipeline can reach
	Connector bool              `json:"connector"`           // UCG can ask this system
	Version   string            `json:"tested_version"`      // the last one that was tested
	Tested    string            `json:"tested_on,omitempty"` // date; empty: never tested with a real one
	Can       map[string]string `json:"operations"`          // yes, no, or planned
	Missing   []string          `json:"limits"`              // what this system does not tell, or UCG does not check
}

// Operations are the names in System.Can, for what a Connector does; the events are in message.go.
var Operations = []string{"repositories", "workflows", "runs", "jobs", "runners", "branch_protection", "events"}

func every(answer string) map[string]string {
	m := map[string]string{}
	for _, o := range Operations {
		m[o] = answer
	}
	return m
}

// Systems is the list. Change a line only after its test with the real system ran.
func Systems() []System {
	const cannot = "UCG believes the identity token about the run, the commit and the branch, and does not ask the CI system yet"
	gitlab := every("yes")
	return slices.Clone([]System{
		{Name: "GitLab CI", Levels: []string{"L1", "L2", "L3"}, Connector: true, Version: "19.7.0", Tested: "2026-12-30", Can: gitlab, Missing: []string{
			"UCG copies what GitLab says every 15 minutes, and after each signed message; decisions do not use the copies: for level L3, UCG asks GitLab itself",
			"a GitLab that cannot sign its messages cannot send any",
			"GitLab CE does not say how many people must review a change; level L3 then has a warning",
			"only maintainers see the runners",
			"runs, jobs and branch rules only of projects in the signed policy, and of the last 30 days"}},
		{Name: "GitHub Actions", Levels: []string{"L1", "L2"}, Version: "github.com", Tested: "2026-12-29", Can: every("planned"), Missing: []string{cannot, "UCG can copy from GitHub, but this was not tested with the real one yet",
			"GitHub does not show who can go around a ruleset, or force-push", "the runners of an organisation are missing", "GitHub Enterprise Server was not tested"}},
		{Name: "Jenkins", Levels: []string{"L1", "L2"}, Version: "2.580.3 with the plugin OpenID Connect Provider", Tested: "2026-12-29", Can: every("planned"), Missing: []string{cannot, "its tokens do not say who started the run, or the commit"}},
		{Name: "Any other system or script", Levels: []string{"L1"}, Version: "a shell script", Tested: "2026-12-29", Can: every("no"), Missing: []string{"UCG knows only that somebody has the key", "a system that gives identity tokens can reach L2 with settings in the policy; it was not tested"}},
	})
}
