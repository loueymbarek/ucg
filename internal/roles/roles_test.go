package roles

import (
	"fmt"
	"strings"
	"testing"
)

// The table of docs/roles.md. A new role or action must be added here.
func TestTable(t *testing.T) {
	const own, other = "payments", "website"
	for role, want := range map[Role]string{
		TenantOwner: "members releases audit approve manage-connections see-connections", SecurityAdmin: "releases audit approve see-connections",
		SecurityAnalyst: "releases", PlatformEngineer: "releases approve", Developer: "releases",
		Auditor: "releases audit", BillingViewer: "", "": "", "root": "",
	} {
		for name, action := range map[string]Action{"members": ManageMembers, "releases": ReadReleases, "audit": ReadAudit, "approve": ApproveReleases, "manage-connections": ManageConnections, "see-connections": ReadConnections} {
			project := action == ReadReleases || action == ApproveReleases
			all := Grant{Role: role, AllProjects: true}
			ok := strings.Contains(want, name)
			if all.May(action) != ok || project && all.In(action, other) != ok {
				t.Error(role, name, "with all projects")
			}
			some := Grant{Role: role, Projects: []string{own}}
			if project && (some.In(action, own) != ok || some.In(action, other)) {
				t.Error(role, name, "with one project")
			}
			// What belongs to the whole organisation needs all projects.
			if !project && some.May(action) {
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
		{Role: PlatformEngineer, Projects: []string{"a"}, Approves: []string{"production", "test"}, Accounts: map[string]string{"https://gitlab.example": "user_id:1"}}, {Role: Developer, AllProjects: true, Accounts: map[string]string{"https://gitlab.example/a": "https://x.example/user:a:b"}},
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
		{Role: Developer, AllProjects: true, Approves: []string{"a"}}, {Role: Auditor, AllProjects: true, Approves: []string{"a"}},
		{Role: TenantOwner, AllProjects: true, Approves: []string{"*"}}, {Role: TenantOwner, AllProjects: true, Approves: []string{"a", "a"}}, {Role: TenantOwner, AllProjects: true, Approves: many},
		known("gitlab", "user_id:1"), known("http://gitlab.example", "user_id:1"), known("https://gitlab.example", ""), known("https://gitlab.example", "1"), known("https://gitlab.example", ":1"),
		known("https://gitlab.example", "user_id:"), known("https://gitlab.example", "user_id:1 "), known("https://gitlab.example", "user_id:\n1"), known("https://gitlab.example", "user_id:é"), known("https://gitlab.example", "user_id:"+strings.Repeat("1", 500)),
	} {
		if err := g.Check(); err == nil {
			t.Error("accepted:", g)
		}
	}
}

func known(issuer, name string) Grant {
	return Grant{Role: TenantOwner, AllProjects: true, Accounts: map[string]string{issuer: name}}
}

func TestNumberOfAccountsIsLimited(t *testing.T) {
	g := Grant{Role: TenantOwner, AllProjects: true, Accounts: map[string]string{}}
	for n := range maxProjects {
		g.Accounts[fmt.Sprintf("https://ci%d.example", n)] = "id:1"
	}
	if err := g.Check(); err != nil {
		t.Error(err)
	}
	if g.Accounts["https://more.example"] = "id:1"; g.Check() == nil {
		t.Error("too many accounts")
	}
}
