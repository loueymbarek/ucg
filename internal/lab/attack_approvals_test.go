//go:build unix

package lab

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/roles"
	"guardian/internal/store"
)

// grants asks for the grants as gateway gw-a does, and drops them: an answer that got lost.
func (d *desk) grants(t *testing.T) int {
	t.Helper()
	c, err := d.GatewayClient("lab-org", "gw-a")
	if err != nil {
		t.Fatal(err)
	}
	q, err := http.NewRequest("GET", c.Base+"/api/v1/gateways/gw-a/grants", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The position that the real gateway showed last, so that it can use the same grant.
	p, err := d.Stores["lab-org"].Position(t.Context(), "gw-a")
	if err != nil {
		t.Fatal(err)
	}
	q.Header.Set("UCG-Ledger-Epoch", p.Epoch)
	q.Header.Set("UCG-Ledger-Seq", fmt.Sprint(p.Seq))
	q.Header.Set("UCG-Ledger-Head", p.Head)
	res, err := c.HTTP.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	var out struct{ Grants []json.RawMessage }
	if res.StatusCode != 200 || json.Unmarshal(b, &out) != nil {
		t.Fatal(res.StatusCode, string(b))
	}
	return len(out.Grants)
}

// The gateway did not get the answer with the grant, so the deployment has not started. Then the
// approver loses the right. docs/approvals.md: "their approval does not count any more".
func TestAttackApprovalGrantSentAgainAfterLostRight(t *testing.T) {
	d := newDesk(t, enforce)
	d.deploys(t, 0) // the gateway connects
	r := d.asks(t, "production", "7")
	d.is(t, "admin", r.ID, "approve", 200, "pending", "pending")
	if n := d.grants(t); n != 1 {
		t.Fatal(n, "grants")
	}
	if err := d.Stores["lab-org"].RemoveMember(t.Context(), store.By{Computer: "test"}, d.a.URL, "admin"); err != nil {
		t.Fatal(err)
	}
	if n := d.grants(t); n != 0 {
		t.Errorf("the grant was sent again after its only approver was removed: %d", n)
	}
	d.deploys(t, 0) // the real gateway, after the removal
}

// A claim of the starter with an odd type must never make a release that its starter can approve.
func TestAttackApprovalOddStarterClaims(t *testing.T) {
	d := newDesk(t, enforce)
	for _, c := range []struct {
		name  string
		claim any
	}{{"number", 3}, {"list", []any{"3"}}, {"object", map[string]any{"id": "3"}}, {"null", nil}, {"empty", ""}, {"float", json.RawMessage("3.0")},
		{"exponent", json.RawMessage("3e0")}, {"newline", "3\n"}, {"zero byte", "3\x00"}, {"bidi", "3\u202e"}, {"missing", "-"}} {
		claims := d.i.Claims(labAudience, d.clock())
		claims["user_id"] = c.claim
		if c.name == "missing" {
			delete(claims, "user_id")
		}
		r, code := d.post(t, d.i.Token(claims), request("production", d.art))
		if code != 201 {
			continue
		}
		if got, body := d.says("engineer", r.ID, "approve"); got != 403 || c.name != "number" {
			t.Error(c.name, "was accepted; its starter 3 gets", got, body)
		}
	}
}

// Only the people of the organisation of a release can see or answer it.
func TestAttackApprovalOfAnotherOrganisation(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "production", "7")
	d.give(t, "client-b", d.b, "admin", roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"production"}, Accounts: map[string]string{d.i.Web.URL: "user_id:2"}})
	d.who["b"] = d.enter(t, "client-b", "admin")
	for _, decision := range []string{"approve", "reject"} {
		if code, body := d.says("b", r.ID, decision); code != 404 {
			t.Error(decision, code, body)
		}
	}
	if code, body := d.who["b"].get(api + "/" + r.ID); code != 404 {
		t.Error(code, body)
	}
	if now := d.state(t, r.ID); now.Status != "waiting_approval" || len(now.Approvals) != 0 {
		t.Error(now.Status)
	}
}

// Sending a request again, with its Idempotency-Key, never skips the wait, and never names people.
func TestAttackApprovalRepeatedRequest(t *testing.T) {
	d := newDesk(t, enforce)
	claims := d.i.Claims(labAudience, d.clock())
	claims["user_id"] = "7"
	token := d.i.Token(claims)
	one, code := d.postOnce(t, token, "job-1", request("sensitive", d.art))
	if code != 201 {
		t.Fatal(code)
	}
	d.is(t, "admin", one.ID, "approve", 200, "waiting_approval", "waiting_approval")
	again, code := d.postOnce(t, token, "job-1", request("sensitive", d.art))
	if code != 200 || again.ID != one.ID || again.Status != "waiting_approval" || again.Approvals != nil {
		t.Error(code, again.Status, again.Approvals)
	}
	other := request("production", d.art)
	if _, code := d.postOnce(t, token, "job-1", other); code != 409 {
		t.Error("another request with the same key:", code)
	}
	d.deploys(t, 0)
}

// Approve, reject, lose rights and collect at the same time. Whatever happens first: a release
// that was rejected is never deployed, each deployment had its approval, and the records verify.
func TestAttackApprovalRaces(t *testing.T) {
	d := newDesk(t, enforce)
	var ids []string
	for range 8 {
		ids = append(ids, d.asks(t, "sensitive", "7").ID)
	}
	var all sync.WaitGroup
	for _, name := range []string{"owner", "admin", "engineer"} {
		all.Go(func() {
			for range 3 {
				for _, i := range rand.Perm(len(ids)) {
					decision := "approve"
					if rand.IntN(8) == 0 {
						decision = "reject"
					}
					d.says(name, ids[i], decision)
				}
			}
		})
	}
	all.Go(func() {
		s := d.Stores["lab-org"]
		for range 10 {
			_ = s.RemoveMember(t.Context(), store.By{Computer: "test"}, d.a.URL, "engineer")
			time.Sleep(20 * time.Millisecond)
			_ = s.SetMember(t.Context(), store.By{Computer: "test"}, store.Member{Issuer: d.a.URL, Subject: "engineer",
				Grant: roles.Grant{Role: roles.PlatformEngineer, AllProjects: true, Approves: []string{"sensitive"}, Accounts: map[string]string{d.i.Web.URL: "user_id:3"}}})
		}
	})
	all.Go(func() {
		for range 8 {
			_ = d.Gateway.Once(t.Context(), d.Client)
		}
	})
	all.Wait()
	_ = d.Gateway.Once(t.Context(), d.Client)
	restartServer(t, d.Lab)
	if d.Stores["lab-org"] == nil {
		t.Fatal("the records do not verify")
	}
	deployed := 0
	for _, id := range ids {
		now := d.state(t, id)
		people, rejected := map[string]bool{}, 0
		for _, e := range audit(t, d.Lab, "lab-org", id) {
			switch e.Action {
			case "approved":
				people[e.Actor] = true
			case "rejected":
				rejected++
			case "grant issued":
				deployed++
				if len(people) < 2 || rejected > 0 {
					t.Error("granted with", people, "rejections", rejected)
				}
			}
		}
		if rejected > 1 || rejected == 1 && now.Status != "rejected" {
			t.Error(now.Status, rejected, "rejections")
		}
	}
	if _, n := d.Deployed(); n > deployed {
		t.Error(n, "deployments,", deployed, "grants")
	}
	t.Log(deployed, "of", len(ids), "granted")
}

// A restart in each state changes nothing: nothing gets approved, forgotten or counted twice.
func TestAttackApprovalRestartInEachState(t *testing.T) {
	d := newDesk(t, enforce)
	half := d.asks(t, "sensitive", "7")
	d.is(t, "admin", half.ID, "approve", 200, "waiting_approval", "waiting_approval")
	no := d.asks(t, "production", "7")
	d.is(t, "admin", no.ID, "reject", 200, "rejected", "rejected")
	ready := d.asks(t, "production", "7")
	d.is(t, "admin", ready.ID, "approve", 200, "pending", "pending")
	restartServer(t, d.Lab)
	if d.Stores["lab-org"] == nil {
		t.Fatal("the records do not verify")
	}
	d.is(t, "admin", half.ID, "approve", 200, "waiting_approval", "waiting_approval")
	d.is(t, "engineer", no.ID, "approve", 409, "NOT_WAITING", "rejected")
	d.is(t, "owner", half.ID, "approve", 200, "pending", "pending")
	d.deploys(t, 1) // the lab has a deployment for "production" only
	if now := d.state(t, half.ID); now.Grant == nil {
		t.Error("two approvals across a restart gave no grant:", now.Status, now.Reason)
	}
	restartServer(t, d.Lab)
	if d.Stores["lab-org"] == nil {
		t.Fatal("the records do not verify")
	}
	d.deploys(t, 1)
}

// The comment is free text of a person. No control character gets into a terminal or a job log.
func TestAttackApprovalComments(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "production", "7")
	path := api + "/" + r.ID + "/approvals"
	for _, comment := range []string{`a\u001b[2Jb`, `a\rb`, `a\u0000b`, `a\u2028b`, `a\u2029b`, `a\u202eb`, `a\u0085b`, `a\u009bb`, `\ud800`, "a\xffb"} {
		if code, body := d.who["admin"].send("POST", path, `{"decision":"reject","comment":"`+comment+`"}`); code != 400 {
			t.Errorf("%q: %d %s", comment, code, body)
		}
	}
	for _, body := range []string{`{"Decision":"reject","decision":"approve"}`, `{"decision":["approve"]}`, `{"decision":true}`, `{"decision":"approve","comment":5}`, `[]`, `null`} {
		if code, text := d.who["admin"].send("POST", path, body); code != 400 {
			t.Error(body, code, text)
		}
	}
	// Text that looks like a command of a job log, and like other fields of the timeline.
	code, body := d.who["admin"].send("POST", path, `{"decision":"reject","comment":"##vso[task.setvariable variable=x]y, account user_id:99 <é>"}`)
	if code != 200 {
		t.Fatal(code, body)
	}
	var got answered
	if _, err := d.Call("GET", api+"/"+r.ID, r.ReadToken, nil, &got); err != nil {
		t.Fatal(err)
	}
	if l := find(audit(t, d.Lab, "lab-org", r.ID), "rejected"); len(l) != 1 || !strings.Contains(l[0].Detail, `comment: "##vso[task.setvariable variable=x]y, account user_id:99 <é>"`) {
		t.Error("the comment is not in quotes:", l)
	}
	restartServer(t, d.Lab)
	if d.Stores["lab-org"] == nil {
		t.Fatal("the records do not verify")
	}
}

// Sending the same answers very often does not fill the audit record.
func TestAttackApprovalFloods(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "sensitive", "3")
	d.is(t, "admin", r.ID, "approve", 200, "waiting_approval", "waiting_approval")
	for range 60 {
		d.says("admin", r.ID, "approve")
		d.says("engineer", r.ID, "approve") // own release
	}
	if now := d.state(t, r.ID); len(now.Approvals) != 1 || now.Status != "waiting_approval" {
		t.Error(now.Status, len(now.Approvals))
	}
	lines := audit(t, d.Lab, "lab-org", r.ID)
	t.Log(len(lines), "lines after 120 answers")
	if len(lines) > 70 { // 60 refusals an hour for one person, by design
		t.Error(len(lines), "lines in the audit record")
	}
}

// A release that was allowed without approvals, because the mode did not wait, is not deployed
// under a later policy that does.
func TestAttackApprovalModeBecomesEnforce(t *testing.T) {
	d := newDesk(t, `"mode":"observe"`)
	r := d.asks(t, "production", "7")
	d.StopServer()
	d.Policies["lab-org"] = approvalPolicy(d.i, enforce)
	if err := d.StartServer(); err != nil {
		t.Fatal(err)
	}
	_ = d.Gateway.Once(t.Context(), d.Client)
	if _, n := d.Deployed(); n != 0 {
		t.Error("requested in observe mode, deployed under enforce without an approval:", d.state(t, r.ID).Status)
	}
	if now := d.state(t, r.ID); now.Status != "expired" || now.Grant != nil {
		t.Error("the server signed a grant under the old policy:", now.Status)
	}
}

// Time that goes back does not bring an expired release back.
func TestAttackApprovalClockGoesBack(t *testing.T) {
	d := newDesk(t, enforce)
	r := d.asks(t, "production", "7")
	d.later(time.Hour)
	d.who["admin"] = d.enter(t, "lab-org", "admin")
	d.is(t, "admin", r.ID, "approve", 409, "NOT_WAITING", "expired")
	d.later(-time.Hour)
	d.who["admin"] = d.enter(t, "lab-org", "admin")
	d.is(t, "admin", r.ID, "approve", 409, "NOT_WAITING", "expired")
	d.deploys(t, 0)
}
