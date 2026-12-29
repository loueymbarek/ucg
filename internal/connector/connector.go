// Package connector is what UCG knows about the CI systems that it can ask (FR-020). The
// rest of UCG uses only the types here, and no word that belongs to one CI system.
package connector

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"guardian/internal/policyfile"
)

// Kind is a CI system that UCG has a connector for.
type Kind string

const (
	GitLab Kind = "gitlab"
	GitHub Kind = "github"
)

const (
	githubIssuer = "https://token.actions.githubusercontent.com"
	githubAPI    = "https://api.github.com"
)

// Address returns where the token of a connection goes. Only the signed policy
// decides that, so nobody who can add a connection can send a token to another place.
func Address(k Kind, s policyfile.CISystem) (string, error) {
	// A company at GitHub can have its name after the address.
	github := strings.HasPrefix(s.Issuer+"/", githubIssuer+"/")
	switch {
	case k == GitLab && !github:
		return s.Issuer, nil
	case k == GitHub && github:
		return githubAPI, nil
	}
	return "", errors.New("kind must be gitlab or github, and github only for the address of GitHub")
}

// Repository is a place with code. IDs are those of the CI system: they never change.
type Repository struct {
	ID, Name      string
	DefaultBranch string
	Private       bool
}

// Workflow is a file that says what a run does.
type Workflow struct {
	ID, Repository, Path string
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
	ID, Repository, Workflow string
	Branch, Commit           string
	Starter                  string // ID of the person or program
	State                    State
	Created, Finished        time.Time
}

// Job is a part of a run.
type Job struct {
	ID, Run, Name, Runner string
	State                 State
	Started, Finished     time.Time
}

// Runner is a computer that runs jobs.
type Runner struct {
	ID, Name string
	Shared   bool // not only for one repository or group
	Online   bool
}

// Protection says who can change a branch.
type Protection struct {
	Protected     bool
	ForcePush     bool
	Reviews       int  // approvals that a change needs
	ReviewsKnown  bool // false when the CI system does not tell
	DirectPushers bool // somebody can push without a review
}

// Event is something that the CI system reported.
type Event struct {
	ID, Kind, Repository, Run string
	Time                      time.Time
}

// Page is one part of a list. Next is empty at the end.
type Page[T any] struct {
	List []T
	Next string
}

// ErrNotFound means that the CI system has no such thing, or does not show it to this token.
var ErrNotFound = errors.New("the CI system does not have this, or does not show it")

// Connector asks one CI system. It only reads.
type Connector interface {
	Repositories(ctx context.Context, page string) (Page[Repository], error)
	Workflows(ctx context.Context, repository, page string) (Page[Workflow], error)
	Runs(ctx context.Context, repository, page string) (Page[Run], error)
	Run(ctx context.Context, repository, id string) (Run, error)
	Jobs(ctx context.Context, repository, run, page string) (Page[Job], error)
	Runners(ctx context.Context, repository, page string) (Page[Runner], error)
	Protection(ctx context.Context, repository, branch string) (Protection, error)
	// Event checks that the CI system sent a message, and reads it.
	Event(header http.Header, body []byte) (Event, error)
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

// Operations are the names in System.Can, one for each method of Connector.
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
	return slices.Clone([]System{
		{Name: "GitLab CI", Levels: []string{"L1", "L2"}, Version: "19.7.0", Tested: "2026-12-29", Can: every("planned"), Missing: []string{cannot}},
		{Name: "GitHub Actions", Levels: []string{"L1", "L2"}, Version: "github.com", Tested: "2026-12-29", Can: every("planned"), Missing: []string{cannot, "GitHub Enterprise Server was not tested"}},
		{Name: "Jenkins", Levels: []string{"L1", "L2"}, Version: "2.580.3 with the plugin OpenID Connect Provider", Tested: "2026-12-29", Can: every("planned"), Missing: []string{cannot, "its tokens do not say who started the run, or the commit"}},
		{Name: "Any other system or script", Levels: []string{"L1"}, Version: "a shell script", Tested: "2026-12-29", Can: every("no"), Missing: []string{"UCG knows only that somebody has the key", "a system that gives identity tokens can reach L2 with settings in the policy; it was not tested"}},
	})
}
