package roles

import (
	"strings"
	"testing"
)

// The table of docs/roles.md. A new role or action must be added here.
func TestTable(t *testing.T) {
	const own, other = "payments", "website"
	for role, want := range map[Role]string{
		TenantOwner: "members releases audit", SecurityAdmin: "releases audit",
		SecurityAnalyst: "releases", PlatformEngineer: "releases", Developer: "releases",
		Auditor: "releases audit", BillingViewer: "", "": "", "root": "",
	} {
		for name, action := range map[string]Action{"members": ManageMembers, "releases": ReadReleases, "audit": ReadAudit} {
			all := Grant{Role: role, AllProjects: true}
			ok := strings.Contains(want, name)
			if all.May(action) != ok || action == ReadReleases && all.In(action, other) != ok {
				t.Error(role, name, "with all projects")
			}
			some := Grant{Role: role, Projects: []string{own}}
			if action == ReadReleases && (some.In(action, own) != ok || some.In(action, other)) {
				t.Error(role, name, "with one project")
			}
			// What belongs to the whole organisation needs all projects.
			if action != ReadReleases && some.May(action) {
				t.Error(role, name, "for the whole organisation, with one project")
			}
			if none := (Grant{Role: role}); none.May(action) || none.In(action, own) || none.In(action, "") {
				t.Error(role, name, "without projects")
			}
		}
	}
}

func TestCheck(t *testing.T) {
	for _, g := range []Grant{
		{Role: TenantOwner, AllProjects: true}, {Role: SecurityAdmin, AllProjects: true}, {Role: Auditor, AllProjects: true},
		{Role: Developer, Projects: []string{"a", "b"}}, {Role: BillingViewer, Projects: []string{"a"}},
	} {
		if err := g.Check(); err != nil {
			t.Error(g, err)
		}
	}
	many := make([]string, 101)
	for i := range many {
		many[i] = strings.Repeat("a", i%60+1) + strings.Repeat("b", i/60+1)
	}
	for _, g := range []Grant{
		{}, {AllProjects: true}, {Role: "root", AllProjects: true}, {Role: "Developer", AllProjects: true}, {Role: Developer}, {Role: Developer, Projects: []string{}},
		{Role: Developer, Projects: []string{"a"}, AllProjects: true}, {Role: Developer, Projects: []string{"*"}}, {Role: Developer, Projects: []string{""}},
		{Role: Developer, Projects: []string{"a", "a"}}, {Role: Developer, Projects: many},
		{Role: TenantOwner, Projects: []string{"a"}}, {Role: SecurityAdmin, Projects: []string{"a"}},
	} {
		if err := g.Check(); err == nil {
			t.Error("accepted:", g)
		}
	}
}
