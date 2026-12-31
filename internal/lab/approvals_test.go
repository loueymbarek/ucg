//go:build unix

package lab

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/citoken/citokentest"
	"guardian/internal/roles"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

// approvalPolicy needs one approval for "production" and two for "sensitive". The
// token says who started the run in "user_id".
func approvalPolicy(i *citokentest.Issuer, mode string) string {
	ca, _ := json.Marshal(i.CA())
	env := func(approvals int, more string) string {
		return fmt.Sprintf(`{"gateway":"gw-a","projects":["payments","website"],"min_level":1,"approvals":%d%s,%s}`, approvals, more, mode)
	}
	return fmt.Sprintf(`{"environments":{"production":%s,"sensitive":%s,"trial":%s},
 "ci_systems":{"gitlab":{"issuer":%q,"audience":%q,"ca":%s,"claims":{"project":"project_id","branch":"ref_path","pipeline_file":"config","run":"pipeline_id","commit":"sha","starter":"user_id"}}},
 "pipelines":{"payments-main":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"42","branch":"refs/heads/main","pipeline_file":"shop//.gitlab-ci.yml@refs/heads/main"}}}}`,
		env(1, ""), env(2, `,"approval_minutes":120`), env(0, ""), i.Web.URL, labAudience, ca)
}

const enforce = `"mode":"enforce"`

// desk is a lab with approvals. The people are approvers, and their number is their
// account in the CI system.
type desk struct {
	*staff
	i   *citokentest.Issuer
	art string
	now time.Time
	mu  sync.Mutex
}

func (d *desk) clock() time.Time      { d.mu.Lock(); defer d.mu.Unlock(); return d.now }
func (d *desk) later(x time.Duration) { d.mu.Lock(); defer d.mu.Unlock(); d.now = d.now.Add(x) }

func newDesk(t *testing.T, mode string) *desk {
	t.Helper()
	l, a, b, log := people(t)
	d := &desk{staff: &staff{l, a, b, map[string]*browser{}, log}, i: citokentest.New(), now: time.Now()}
	t.Cleanup(d.i.Web.Close)
	a.Now = d.clock
	l.StopServer()
	l.Policies = map[string]string{"lab-org": approvalPolicy(d.i, mode), "client-b": Policy}
	l.Now = d.clock
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	for n, name := range []string{"owner", "admin", "engineer"} {
		d.approver(t, name, []roles.Role{roles.TenantOwner, roles.SecurityAdmin, roles.PlatformEngineer}[n], fmt.Sprint("user_id:", n+1))
		d.who[name] = d.enter(t, "lab-org", name)
	}
	var err error
	if d.art, err = l.Build("version 1"); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *desk) approver(t *testing.T, name string, role roles.Role, account string) {
	t.Helper()
	d.give(t, "lab-org", d.a, name, roles.Grant{Role: role, AllProjects: true, Approves: []string{"production", "sensitive"}, Accounts: map[string]string{d.i.Web.URL: account}})
}

// asks requests a release with a token. starter is who began the run.
func (d *desk) asks(t *testing.T, env, starter string) answered {
	t.Helper()
	claims := d.i.Claims(labAudience, d.clock())
	claims["user_id"] = starter
	r, code := d.post(t, d.i.Token(claims), request(env, d.art))
	if code != 201 {
		t.Fatal(code, r)
	}
	return r
}

func (d *desk) says(name, id, decision string) (int, string) {
	return d.who[name].send("POST", api+"/"+id+"/approvals", `{"decision":"`+decision+`"}`)
}

// is checks the answer for a person, and what the release is after that.
func (d *desk) is(t *testing.T, name, id, decision string, code int, text, status string) {
	t.Helper()
	got, body := d.says(name, id, decision)
	if got != code || !strings.Contains(body, text) {
		t.Errorf("%s, %s: %d %s", name, decision, got, body)
	}
	if now := d.state(t, id); now.Status != status {
		t.Errorf("%s, %s: the release is %s, want %s", name, decision, now.Status, status)
	}
}

func (d *desk) state(t *testing.T, id string) *store.Release {
	t.Helper()
	r, err := d.Stores["lab-org"].Release(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// deploys lets the gateway work once, and says how many deployments there are.
func (d *desk) deploys(t *testing.T, want int) {
	t.Helper()
	if err := d.Gateway.Once(t.Context(), d.Client); err != nil {
		t.Fatal(err)
	}
	if _, n := d.Deployed(); n != want {
		t.Errorf("%d deployments, want %d", n, want)
	}
}

// FR-145, AT-022: a release waits for a person, and nobody approves their own.
func TestApproval(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "production", "3")
	if r.Status != "waiting_approval" || !r.Decision.Allow || r.Decision.Approvals != 1 || r.Decision.ApprovalMinutes != 60 || !slices.Equal(r.Decision.Obligations, []string{"HUMAN_APPROVAL"}) || r.Identity.Starter != "3" {
		t.Fatalf("%+v", r)
	}
	d.deploys(t, 0)
	d.is(t, "engineer", r.ID, "approve", 403, "OWN_RELEASE", "waiting_approval")
	d.is(t, "admin", r.ID, "approve", 200, `"status":"pending"`, "pending")
	d.is(t, "admin", r.ID, "approve", 200, `"status":"pending"`, "pending") // sent again
	d.deploys(t, 1)
	d.is(t, "admin", r.ID, "approve", 200, `"status":"succeeded"`, "succeeded")
	d.is(t, "owner", r.ID, "approve", 409, "NOT_WAITING", "succeeded")
	d.is(t, "owner", r.ID, "reject", 409, "NOT_WAITING", "succeeded")

	// The pipeline does not learn who the people are.
	var seen map[string]any
	if code, err := d.Call("GET", api+"/"+r.ID, r.ReadToken, nil, &seen); err != nil || code != 200 || seen["approvals"] != nil {
		t.Error(code, err, seen)
	}
	if code, body := d.who["owner"].get(api + "/" + r.ID); code != 200 || !strings.Contains(body, `"subject":"admin"`) {
		t.Error(code, body)
	}
	lines := ""
	for _, e := range audit(t, d.Lab, "lab-org", r.ID) {
		lines += e.Actor + " | " + e.Action + " | " + e.Detail + "\n"
	}
	for _, want := range []string{"started by user_id:3", " | needs approval | assurance level L2, needed L1, mode enforce, 1 approval within 60 minutes", "person engineer | refused | OWN_RELEASE", "person admin | approved | ", "account user_id:2"} {
		if !strings.Contains(lines, want) {
			t.Errorf("not in the audit record: %s\n%s", want, lines)
		}
	}
	if strings.Count(lines, "| approved |") != 1 {
		t.Error(lines)
	}
	restartServer(t, d.Lab) // the records still fit together
	if d.Stores["lab-org"] == nil {
		t.Error("the records do not verify")
	}
}

// Two approvals need two different people, also when both answer at the same moment.
func TestTwoApprovals(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "sensitive", "9")
	if r.Decision.Approvals != 2 || r.Decision.ApprovalMinutes != 120 {
		t.Fatalf("%+v", r.Decision)
	}
	var all sync.WaitGroup
	for range 5 {
		all.Go(func() { d.says("admin", r.ID, "approve") })
	}
	all.Wait()
	if now := d.state(t, r.ID); now.Status != "waiting_approval" || len(now.Approvals) != 1 {
		t.Fatalf("%+v", now)
	}
	d.deploys(t, 0)
	for _, name := range []string{"owner", "engineer"} {
		all.Go(func() { d.says(name, r.ID, "approve") })
	}
	all.Wait()
	if now := d.state(t, r.ID); now.Status != "pending" || len(now.Approvals) != 2 {
		t.Fatalf("%+v", now)
	}
}

// With a key, UCG does not know who started the run. So it needs two people, and one of
// them is not the requester.
func TestApprovalOfAnUnknownRequester(t *testing.T) {
	d := newDesk(t, enforce)
	r, code := d.post(t, d.Key, request("production", d.art))
	if code != 201 || r.Status != "waiting_approval" || r.Decision.Approvals != 2 {
		t.Fatal(code, r.Status, r.Decision)
	}
	d.is(t, "admin", r.ID, "approve", 200, "waiting_approval", "waiting_approval")
	d.is(t, "admin", r.ID, "approve", 200, "waiting_approval", "waiting_approval")
	d.deploys(t, 0)
	d.is(t, "engineer", r.ID, "approve", 200, "pending", "pending")
	d.deploys(t, 1)
}

// AT-022: who may approve. The role alone is not enough.
func TestWhoMayApprove(t *testing.T) {
	d := newDesk(t, enforce)
	account := map[string]string{d.i.Web.URL: "user_id:50"}
	for name, c := range map[string]struct {
		g    roles.Grant
		code int
		text string
	}{
		"other-environment": {roles.Grant{Role: roles.PlatformEngineer, AllProjects: true, Approves: []string{"sensitive"}, Accounts: account}, 403, "NOT_ALLOWED"},
		"no-environment":    {roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Accounts: account}, 403, "NOT_ALLOWED"},
		"other-project":     {roles.Grant{Role: roles.PlatformEngineer, Projects: []string{"website"}, Approves: []string{"production"}, Accounts: account}, 404, "NOT_FOUND"},
		"no-account":        {roles.Grant{Role: roles.PlatformEngineer, AllProjects: true, Approves: []string{"production"}}, 403, "NO_ACCOUNT"},
		"other-system":      {roles.Grant{Role: roles.PlatformEngineer, AllProjects: true, Approves: []string{"production"}, Accounts: map[string]string{"https://other.example": "user_id:50"}}, 403, "NO_ACCOUNT"},
		"other-claim":       {roles.Grant{Role: roles.PlatformEngineer, AllProjects: true, Approves: []string{"production"}, Accounts: map[string]string{d.i.Web.URL: "user_login:x"}}, 403, "NO_ACCOUNT"},
		"developer":         {roles.Grant{Role: roles.Developer, AllProjects: true}, 403, "NOT_ALLOWED"},
		"analyst":           {roles.Grant{Role: roles.SecurityAnalyst, AllProjects: true}, 403, "NOT_ALLOWED"},
		"auditor":           {roles.Grant{Role: roles.Auditor, AllProjects: true}, 403, "NOT_ALLOWED"},
		"billing":           {roles.Grant{Role: roles.BillingViewer, AllProjects: true}, 403, "NOT_ALLOWED"},
		"good":              {roles.Grant{Role: roles.PlatformEngineer, Projects: []string{"payments"}, Approves: []string{"production"}, Accounts: account}, 200, "pending"},
	} {
		t.Run(name, func(t *testing.T) {
			r := d.asks(t, "production", "7")
			d.give(t, "lab-org", d.a, name, c.g)
			d.who[name] = d.enter(t, "lab-org", name)
			status := "waiting_approval"
			if c.code == 200 {
				status = "pending"
			}
			d.is(t, name, r.ID, "approve", c.code, c.text, status)
			d.says("admin", r.ID, "reject")
		})
	}
	r := d.asks(t, "production", "7")
	path := api + "/" + r.ID + "/approvals"
	for name, key := range map[string]string{"a pipeline key": d.Key, "the read token": r.ReadToken, "nobody": ""} {
		if code, err := d.Call("POST", path, key, map[string]string{"decision": "approve"}, nil); err != nil || code != 401 {
			t.Error(name, code, err)
		}
	}
	for body, code := range map[string]int{"": 400, "{}": 400, `{"decision":"yes"}`: 400, `{"decision":"approve","x":1}`: 400, `{"decision":"reject","decision":"approve"}`: 400,
		`{"decision":"approve"}{}`: 400, `{"decision":"approve","comment":"a\nb"}`: 400, `{"decision":"approve","comment":"` + strings.Repeat("x", 501) + `"}`: 400, strings.Repeat("x", 70000): 413} {
		if got, text := d.who["admin"].send("POST", path, body); got != code {
			t.Errorf("%.40s: %d %s", body, got, text)
		}
	}
	if code, _ := d.who["admin"].send("POST", api+"/rel_none/approvals", `{"decision":"approve"}`); code != 404 {
		t.Error("no such release:", code)
	}
	q, err := http.NewRequest("POST", d.Web.URL+path, strings.NewReader(`{"decision":"approve"}`))
	q.Header.Set("Origin", "https://evil.example")
	if code, _, _ := d.who["admin"].do(q, err); code != 403 {
		t.Error("another website:", code)
	}
	if now := d.state(t, r.ID); now.Status != "waiting_approval" {
		t.Error(now.Status)
	}
	// The logins of some systems do not care about upper and lower case.
	d.approver(t, "admin", roles.SecurityAdmin, "user_id:Bob")
	d.is(t, "admin", d.asks(t, "production", "bob").ID, "approve", 403, "OWN_RELEASE", "waiting_approval")
}

// One rejection ends it. The person who started it can also stop it.
func TestReject(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "sensitive", "1")
	d.is(t, "admin", r.ID, "approve", 200, "waiting_approval", "waiting_approval")
	if code, body := d.who["owner"].send("POST", api+"/"+r.ID+"/approvals", `{"decision":"reject","comment":"wrong version"}`); code != 200 || !strings.Contains(body, `"status":"rejected"`) {
		t.Fatal(code, body)
	}
	d.is(t, "engineer", r.ID, "approve", 409, "NOT_WAITING", "rejected")
	d.deploys(t, 0)
	var got answered
	if code, err := d.Call("GET", api+"/"+r.ID, r.ReadToken, nil, &got); err != nil || code != 200 || !strings.Contains(got.Reason, "wrong version") || strings.Contains(got.Reason, "owner") {
		t.Error(code, err, got.Reason)
	}
	if l := find(audit(t, d.Lab, "lab-org", r.ID), "rejected"); len(l) != 1 || l[0].Actor != "person owner" || !strings.Contains(l[0].Detail, "wrong version") {
		t.Error(l)
	}
	restartServer(t, d.Lab)
	if d.Stores["lab-org"] == nil {
		t.Error("the records do not verify")
	}
}

// A person who loses the right before the deployment has not approved.
func TestLostRight(t *testing.T) {
	d := newDesk(t, enforce)
	for name, change := range map[string]func(){
		"removed": func() {
			if err := d.Stores["lab-org"].RemoveMember(t.Context(), store.By{Computer: "test"}, d.a.URL, "admin"); err != nil {
				t.Fatal(err)
			}
		},
		"another role":               func() { d.give(t, "lab-org", d.a, "admin", roles.Grant{Role: roles.Developer, AllProjects: true}) },
		"the account of the starter": func() { d.approver(t, "admin", roles.SecurityAdmin, "user_id:7") },
		"no account":                 func() { d.approver(t, "admin", roles.SecurityAdmin, "user_login:7") },
		"another project": func() {
			d.give(t, "lab-org", d.a, "admin", roles.Grant{Role: roles.PlatformEngineer, Projects: []string{"website"}, Approves: []string{"production", "sensitive"}, Accounts: map[string]string{d.i.Web.URL: "user_id:2"}})
		},
		"another environment": func() {
			d.give(t, "lab-org", d.a, "admin", roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"trial"}, Accounts: map[string]string{d.i.Web.URL: "user_id:2"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			d.approver(t, "admin", roles.SecurityAdmin, "user_id:2")
			d.who["admin"] = d.enter(t, "lab-org", "admin")
			one, two := d.asks(t, "production", "7"), d.asks(t, "sensitive", "7")
			d.is(t, "admin", one.ID, "approve", 200, "pending", "pending")
			d.is(t, "admin", two.ID, "approve", 200, "waiting_approval", "waiting_approval")
			change()
			d.is(t, "engineer", two.ID, "approve", 200, "waiting_approval", "waiting_approval") // still only one
			d.deploys(t, 0)
			if now := d.state(t, one.ID); now.Status != "expired" || !strings.Contains(now.Reason, "approv") {
				t.Error(now.Status, now.Reason)
			}
			d.is(t, "owner", two.ID, "approve", 200, "pending", "pending")
			d.says("owner", two.ID, "reject")
			if err := d.Stores["lab-org"].Expire(t.Context(), two.ID, "end of the test"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An approval has a time limit, and the gateway then has its normal time.
func TestApprovalTime(t *testing.T) {
	d := newDesk(t, enforce)
	collect := func(id, status string) {
		t.Helper()
		_ = d.Gateway.Once(t.Context(), d.Client) // its clock is the real one, so it refuses the grants
		if now := d.state(t, id); now.Status != status || (now.Grant != nil) != (status == "failed") {
			t.Errorf("%s, want %s: %s", now.Status, status, now.Reason)
		}
	}
	later := func(x time.Duration) { d.later(x); d.who["admin"] = d.enter(t, "lab-org", "admin") }
	late, good := d.asks(t, "production", "7"), d.asks(t, "production", "7")
	later(59 * time.Minute)
	d.is(t, "admin", good.ID, "approve", 200, "pending", "pending")
	later(9 * time.Minute)
	d.is(t, "admin", late.ID, "approve", 409, "NOT_WAITING", "expired")
	if now := d.state(t, late.ID); !strings.Contains(now.Reason, "approved") {
		t.Error(now.Reason)
	}
	collect(good.ID, "failed")

	r := d.asks(t, "production", "7")
	d.is(t, "admin", r.ID, "approve", 200, "pending", "pending")
	later(10 * time.Minute)
	collect(r.ID, "expired")
	// The read token lives long enough for the approval and the deployment.
	r = d.asks(t, "sensitive", "7")
	d.later(4 * time.Hour)
	var got answered
	if code, err := d.Call("GET", api+"/"+r.ID, r.ReadToken, nil, &got); err != nil || code != 200 || got.Status != "expired" {
		t.Error(code, err, got.Status)
	}
	d.later(30 * time.Minute)
	if code, _ := d.Call("GET", api+"/"+r.ID, r.ReadToken, nil, nil); code != 401 {
		t.Error("the read token has no end:", code)
	}
}

// Only what the person saw is approved: with another policy, it must be asked for again.
func TestApprovalAndNewPolicy(t *testing.T) {
	d := newDesk(t, enforce)
	waits, ready := d.asks(t, "production", "7"), d.asks(t, "production", "7")
	d.is(t, "admin", ready.ID, "approve", 200, "pending", "pending")
	d.StopServer()
	d.Policies["lab-org"] += "\n"
	if err := d.StartServer(); err != nil {
		t.Fatal(err)
	}
	d.is(t, "admin", waits.ID, "approve", 409, "NOT_WAITING", "expired")
	d.deploys(t, 0)
	if now := d.state(t, ready.ID); now.Status != "expired" || !strings.Contains(now.Reason, "policy") {
		t.Error(now.Status, now.Reason)
	}
}

// FR-038: observe and warn do not wait, but say what was missing. Canary waits for its projects.
func TestApprovalModes(t *testing.T) {
	for mode, waits := range map[string]bool{`"mode":"observe"`: false, `"mode":"warn"`: false, `"mode":"canary","canary":["website"]`: false, `"mode":"canary","canary":["payments"]`: true} {
		t.Run(mode, func(t *testing.T) {
			d := newDesk(t, mode)
			r := d.asks(t, "production", "7")
			if waits {
				if r.Status != "waiting_approval" || r.Decision.WouldDeny || len(r.Decision.Reasons) != 0 {
					t.Errorf("%+v", r)
				}
				return
			}
			if r.Status != "pending" || !r.Decision.WouldDeny || !slices.Equal(r.Decision.ReasonCodes, []string{"APPROVAL_MISSING"}) || r.Decision.Obligations != nil || r.Decision.Approvals != 1 {
				t.Errorf("%+v", r)
			}
			d.deploys(t, 1)
			if l := audit(t, d.Lab, "lab-org", r.ID); !strings.Contains(fmt.Sprint(l), "needs 1 human approval") {
				t.Error(l)
			}
			d.is(t, "admin", r.ID, "approve", 409, "NOT_WAITING", "succeeded")
		})
	}
}

// Waiting releases count for the limit of a pipeline, until they end.
func TestTooManyWait(t *testing.T) {
	d := newDesk(t, enforce)
	var first server.Release
	for n := range 20 {
		if r := d.asks(t, "production", "7"); n == 0 {
			first = r.Release
		}
	}
	token := func() string { return d.i.Token(d.i.Claims(labAudience, d.clock())) }
	if r, code := d.post(t, token(), request("production", d.art)); code != 429 {
		t.Fatal(code, r)
	}
	d.is(t, "admin", first.ID, "reject", 200, "rejected", "rejected")
	d.asks(t, "production", "7")
	d.later(time.Hour) // nobody looked at them
	d.asks(t, "production", "7")
	if n := len(find(audit(t, d.Lab, "lab-org", ""), "not deployed")); n != 20 {
		t.Error(n, "releases ended")
	}
}

// Somebody with the database user of the server cannot approve: each approval must be in the
// audit record, for this release.
func TestApprovalInTheDatabase(t *testing.T) {
	for name, forged := range map[string]string{
		"only the status": "null",
		"no such event":   `'[{"event":9999,"time":"TIME","issuer":"ISSUER","subject":"admin","account":"user_id:2"}]'`,
		"another event":   `'[{"event":2,"time":"TIME","issuer":"ISSUER","subject":"admin","account":"user_id:2"}]'`,
		"another release": `'[{"event":EVENT,"time":"TIME","issuer":"ISSUER","subject":"admin","account":"user_id:2"}]'`,
	} {
		t.Run(name, func(t *testing.T) {
			d := newDesk(t, enforce)
			other := d.asks(t, "production", "7")
			d.is(t, "admin", other.ID, "approve", 200, "pending", "pending")
			a := d.state(t, other.ID).Approvals[0]
			d.deploys(t, 1)
			r := d.asks(t, "production", "7")
			forged = strings.NewReplacer("ISSUER", d.a.URL, "EVENT", fmt.Sprint(a.Event), "TIME", a.Time.Format(time.RFC3339Nano)).Replace(forged)
			if err := storetest.Exec(d.Database.Admin, "update ucg.releases set status = 'pending', approvals = "+forged+" where id = '"+r.ID+"'"); err != nil {
				t.Fatal(err)
			}
			_ = d.Gateway.Once(t.Context(), d.Client)
			if _, n := d.Deployed(); n != 1 {
				t.Error("deployed without an approval")
			}
		})
	}
}

// Owners give the right, but not to themselves.
func TestGiveApproval(t *testing.T) {
	d := newDesk(t, enforce)
	owner := d.who["owner"]
	full := `{"role":"platform-engineer","projects":["payments"],"approves":["production"],"accounts":{"https://gitlab.example":"user_id:5"}}`
	if code, body := owner.send("PUT", "/api/v1/members/new", full); code != 200 || !strings.Contains(body, `"approves":["production"]`) || !strings.Contains(body, `"user_id:5"`) {
		t.Error(code, body)
	}
	if code, body := owner.get("/api/v1/members"); code != 200 || !strings.Contains(body, `"user_id:5"`) {
		t.Error(code, body)
	}
	if l := find(audit(t, d.Lab, "lab-org", ""), "member changed"); !strings.Contains(l[len(l)-1].Detail, "approves production") || !strings.Contains(l[len(l)-1].Detail, "https://gitlab.example user_id:5") {
		t.Error(l[len(l)-1])
	}
	own := func(approves, account string) string {
		return fmt.Sprintf(`{"role":"tenant-owner","all_projects":true,"approves":[%s],"accounts":{%q:%q}}`, approves, d.i.Web.URL, account)
	}
	same := `"production","sensitive"`
	for body, code := range map[string]int{own(same, "user_id:1"): 200, own(same, "user_id:99"): 403, own(same+`,"trial"`, "user_id:1"): 403, `{"role":"tenant-owner","all_projects":true}`: 403,
		`{"role":"developer","all_projects":true,"approves":["production"]}`: 400, strings.Replace(own(same, "x"), `"x"`, `"user_id: 1"`, 1): 400} {
		if got, text := owner.send("PUT", "/api/v1/members/owner", body); got != code || code == 403 && !strings.Contains(text, "OWN_APPROVALS") {
			t.Error(body, got, text)
		}
	}
	if _, m := owner.me(); m.Accounts[d.i.Web.URL] != "user_id:1" || len(m.Approves) != 2 {
		t.Errorf("%+v", m)
	}
	restartServer(t, d.Lab)
	if _, m := owner.me(); m.Accounts[d.i.Web.URL] != "user_id:1" {
		t.Errorf("after a restart: %+v", m)
	}
}

// Nobody looks at a release that waited too long, and the audit record still says how it ended.
func TestEndOfWaitingIsRecorded(t *testing.T) {
	d := newDesk(t, enforce)
	one, two := d.asks(t, "production", "7"), d.asks(t, "production", "7")
	d.is(t, "admin", two.ID, "approve", 200, "pending", "pending")
	d.deploys(t, 1)
	if now := d.state(t, one.ID); now.Status != "waiting_approval" {
		t.Error(now.Status)
	}
	d.later(time.Hour)
	d.grants(t)
	if now := d.state(t, one.ID); now.Status != "expired" {
		t.Error(now.Status)
	}
	d.later(-time.Hour)
	d.who["admin"] = d.enter(t, "lab-org", "admin")
	d.is(t, "admin", one.ID, "reject", 409, "NOT_WAITING", "expired")
}

// A release that waits ends when the policy changes, also when nobody answers. Otherwise it would live again
// when the old policy comes back.
func TestWaitingEndsWithItsPolicy(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "sensitive", "7")
	d.is(t, "admin", r.ID, "approve", 200, "waiting", "waiting_approval")
	old := d.Policies["lab-org"]
	for _, p := range []string{old + "\n", old} {
		d.StopServer()
		d.Policies["lab-org"] = p
		if err := d.StartServer(); err != nil {
			t.Fatal(err)
		}
		d.deploys(t, 0) // the gateway only asks
	}
	d.is(t, "engineer", r.ID, "approve", 409, "NOT_WAITING", "expired")
	if now := d.state(t, r.ID); !strings.Contains(now.Reason, "policy changed") {
		t.Error(now.Reason)
	}
}

// A release waits, and then the policy file is damaged. The server still starts, for the other organisations.
func TestDamagedPolicyWhileAReleaseWaits(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "production", "7")
	good := d.Signed["lab-org"]
	d.StopServer()
	d.Signed["lab-org"] = []byte("{")
	if err := d.StartServer(); err != nil {
		t.Fatal(err)
	}
	if code, text := d.says("admin", r.ID, "approve"); code != 503 {
		t.Error(code, text)
	}
	d.StopServer()
	d.Signed["lab-org"] = good
	if err := d.StartServer(); err != nil {
		t.Fatal(err)
	}
	d.is(t, "admin", r.ID, "approve", 200, "pending", "pending") // the same policy, so it still waits
}
