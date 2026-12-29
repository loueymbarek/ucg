// Package roles says what each role may do. Nothing else in UCG decides that.
package roles

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"guardian/internal/ids"
)

// Role is one of the seven roles.
type Role string

const (
	TenantOwner      Role = "tenant-owner"
	SecurityAdmin    Role = "security-admin"
	SecurityAnalyst  Role = "security-analyst"
	PlatformEngineer Role = "platform-engineer"
	Developer        Role = "developer"
	Auditor          Role = "auditor"
	BillingViewer    Role = "billing-viewer"
)

// All lists the roles.
var All = []Role{TenantOwner, SecurityAdmin, SecurityAnalyst, PlatformEngineer, Developer, Auditor, BillingViewer}

// Action is something that needs a right.
type Action int

const (
	ManageMembers     Action = iota + 1 // concerns the whole organisation
	ReadAudit                           // concerns the whole organisation
	ReadReleases                        // concerns a project
	ApproveReleases                     // concerns a project, and the environments in Grant.Approves
	ManageConnections                   // to CI systems; concerns the whole organisation
	ReadConnections                     // concerns the whole organisation
)

// may is the whole table. What is not here is refused.
var may = map[Role][]Action{
	TenantOwner:      {ManageMembers, ReadAudit, ReadReleases, ApproveReleases, ManageConnections, ReadConnections},
	SecurityAdmin:    {ReadAudit, ReadReleases, ApproveReleases, ReadConnections},
	SecurityAnalyst:  {ReadReleases},
	PlatformEngineer: {ReadReleases, ApproveReleases},
	Developer:        {ReadReleases},
	Auditor:          {ReadAudit, ReadReleases},
	BillingViewer:    {},
}

const maxProjects = 100 // and environments

// account is the claim of an identity token and its value, such as user_id:42. It
// has no spaces: a typing mistake must not look like another person.
var account = regexp.MustCompile(`\A[!-~]+:[!-~]+\z`)

// Grant is a role with the projects it is for. An empty one gives nothing.
type Grant struct {
	Role        Role     `json:"role"`
	Projects    []string `json:"projects,omitempty"`
	AllProjects bool     `json:"all_projects,omitempty"`

	// Approves lists the environments whose releases this person may approve. Accounts says who
	// the person is in each CI system, by its issuer: nobody approves their own release.
	Approves []string          `json:"approves,omitempty"`
	Accounts map[string]string `json:"accounts,omitempty"`
}

// Check refuses a grant that is not clear.
func (g Grant) Check() error {
	if !slices.Contains(All, g.Role) {
		return errors.New("the role is missing or unknown")
	}
	if g.AllProjects == (len(g.Projects) > 0) {
		return errors.New("give a list of projects, or all_projects, and not both")
	}
	if !g.AllProjects && (g.Role == TenantOwner || g.Role == SecurityAdmin) {
		return fmt.Errorf("%s is always for all projects", g.Role)
	}
	if len(g.Projects) > maxProjects {
		return fmt.Errorf("more than %d projects", maxProjects)
	}
	for i, p := range g.Projects {
		if !ids.ValidName(p) || slices.Contains(g.Projects[:i], p) {
			return errors.New("a project is not valid or is there twice")
		}
	}
	if len(g.Approves) > 0 && !slices.Contains(may[g.Role], ApproveReleases) {
		return fmt.Errorf("%s cannot approve releases", g.Role)
	}
	if len(g.Approves) > maxProjects || len(g.Accounts) > maxProjects {
		return fmt.Errorf("more than %d environments or accounts", maxProjects)
	}
	for i, e := range g.Approves {
		if !ids.ValidName(e) || slices.Contains(g.Approves[:i], e) {
			return errors.New("an environment in approves is not valid or is there twice")
		}
	}
	for issuer, name := range g.Accounts {
		if !strings.HasPrefix(issuer, "https://") || len(issuer)+len(name) > 500 || !account.MatchString(name) {
			return errors.New("accounts must look like {\"https://gitlab.example.com\": \"user_id:42\"}, with the issuer of the CI system")
		}
	}
	return nil
}

// May reports whether the action is possible at all. An action for the whole
// organisation needs all projects. For the others, also ask In.
func (g Grant) May(a Action) bool {
	return slices.Contains(may[g.Role], a) && (g.AllProjects || (a == ReadReleases || a == ApproveReleases) && len(g.Projects) > 0)
}

// In reports whether the action is allowed for a project.
func (g Grant) In(a Action, project string) bool {
	return g.May(a) && (g.AllProjects || slices.Contains(g.Projects, project))
}
