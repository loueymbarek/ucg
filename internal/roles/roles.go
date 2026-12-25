// Package roles says what each role may do. Nothing else in UCG decides that.
package roles

import (
	"errors"
	"fmt"
	"slices"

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
	ManageMembers Action = iota + 1 // concerns the whole organisation
	ReadAudit                       // concerns the whole organisation
	ReadReleases                    // concerns a project
)

// may is the whole table. What is not here is refused.
var may = map[Role][]Action{
	TenantOwner:      {ManageMembers, ReadAudit, ReadReleases},
	SecurityAdmin:    {ReadAudit, ReadReleases},
	SecurityAnalyst:  {ReadReleases},
	PlatformEngineer: {ReadReleases},
	Developer:        {ReadReleases},
	Auditor:          {ReadAudit, ReadReleases},
	BillingViewer:    {},
}

const maxProjects = 100

// Grant is a role with the projects it is for. An empty one gives nothing.
type Grant struct {
	Role        Role     `json:"role"`
	Projects    []string `json:"projects,omitempty"`
	AllProjects bool     `json:"all_projects,omitempty"`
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
	return nil
}

// May reports whether the action is possible at all. An action for the whole
// organisation needs all projects. For ReadReleases, also ask In.
func (g Grant) May(a Action) bool {
	return slices.Contains(may[g.Role], a) && (g.AllProjects || a == ReadReleases && len(g.Projects) > 0)
}

// In reports whether the action is allowed for a project.
func (g Grant) In(a Action, project string) bool {
	return g.May(a) && (g.AllProjects || slices.Contains(g.Projects, project))
}
