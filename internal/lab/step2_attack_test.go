//go:build unix

package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/roles"
	"guardian/internal/store"
)

// A release waits, then the policy moves the environment to another gateway, and later the old policy comes back.
// Both gateways ask all the time. The waiting release must end, and not live again.
func TestAttackStep2PolicyChangedBack(t *testing.T) {
	for name, moved := range map[string]bool{"environment moved to another gateway": true, "nobody asked between two restarts": false, "approved, and moved": true, "approved": false} {
		t.Run(name, func(t *testing.T) {
			approved := strings.HasPrefix(name, "approved")
			d := newDesk(t, enforce)
			r := d.asks(t, "production", "7")
			if approved {
				d.is(t, "admin", r.ID, "approve", 200, "pending", "pending")
			}
			old := d.Policies["lab-org"]
			change := func(p string) {
				d.StopServer()
				d.Policies["lab-org"] = p
				if err := d.StartServer(); err != nil {
					t.Fatal(err)
				}
			}
			if moved {
				change(strings.ReplaceAll(old, `"gw-a"`, `"gw-b"`))
				other, err := d.GatewayClient("lab-org", "gw-b")
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := other.Grants(t.Context(), d.Gateway.Ledger()); err != nil {
					t.Log(err)
				}
				t.Log("the old gateway:", d.Gateway.Once(t.Context(), d.Client))
			} else {
				change(old + "\n ")
			}
			change(old)
			if code, text := d.says("admin", r.ID, "approve"); code != 409 {
				t.Error("approved after the policy was another one:", code, text)
			}
			d.deploys(t, 0)
		})
	}
}

// polls lets the gateway ask for a while, and says whether the release got a grant.
func (s *crossing) polls(t *testing.T, id string) bool { t.Helper(); return s.hasGrant(t, id, 25) }

func (s *crossing) release(t *testing.T, id string) *store.Release {
	t.Helper()
	r, err := s.Stores["lab-org"].Release(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The connection goes away, or a person loses the right or gets another account, while UCG asks GitLab again.
func TestAttackStep2ChangeWhileAskedAgain(t *testing.T) {
	member := func(g roles.Grant) func(*testing.T, *crossing) {
		return func(t *testing.T, s *crossing) { s.give(t, "lab-org", s.a, "boss", g) }
	}
	for name, change := range map[string]func(*testing.T, *crossing){
		"connection removed": func(t *testing.T, s *crossing) {
			s.owner.integration("DELETE", connectionsAPI+"/"+s.id, "", 200)
		},
		"may not approve any more": member(roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Accounts: map[string]string{}}),
		"has the account of the one who started": func(t *testing.T, s *crossing) {
			member(roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"trial"}, Accounts: map[string]string{s.gitlab.URL: "user_id:7"}})(t, s)
		},
		"has no account any more": member(roles.Grant{Role: roles.SecurityAdmin, AllProjects: true, Approves: []string{"trial"}}),
	} {
		t.Run(name, func(t *testing.T) {
			s := newCrossing(t, typed).connect(t)
			id := s.approved(t)
			arrived, release := s.waiting("/pipelines/1001")
			defer release()
			s.works(t, 0)
			arrives(t, arrived)
			change(t, s)
			release()
			if s.polls(t, id) {
				t.Error("a grant")
			}
			s.works(t, 0)
		})
	}
}

// GitLab confirmed the run a moment ago, and the gateway has not asked since. Then the connection goes away, or gets
// another token. The kept answer must not count.
func TestAttackStep2KeptAnswer(t *testing.T) {
	for name, gone := range map[string]bool{"removed": true, "another token": false} {
		t.Run(name, func(t *testing.T) {
			s := newCrossing(t, typed).connect(t)
			r, _ := s.asks(t, "production")
			if r.Level != 3 {
				t.Fatal(r, r.CrossCheck)
			}
			if gone {
				s.owner.integration("DELETE", connectionsAPI+"/"+s.id, "", 200)
			} else {
				s.gitlab.Lock()
				s.gitlab.Branches["main"] = false // the new answer differs from the kept one
				s.gitlab.Unlock()
				if code, text := s.owner.send("PUT", connectionsAPI+"/"+s.id+"/token", `{"token":"`+readToken+`"}`); code != 200 {
					t.Fatal(code, text)
				}
			}
			if s.polls(t, r.ID) {
				t.Error("a grant with the old answer")
			}
			s.works(t, 0)
		})
	}
}

// Two connections to one CI system. The one that confirmed goes away: the other one is asked, and it decides.
func TestAttackStep2TwoConnections(t *testing.T) {
	for name, protected := range map[string]bool{"the other one confirms": true, "the other one says no": false} {
		t.Run(name, func(t *testing.T) {
			s := newCrossing(t, typed).connect(t)
			second := s.owner.integration("POST", connectionsAPI, strings.Replace(addGitLab, `"main"`, `"second"`, 1), 201).ID
			id := s.approved(t)
			first := s.release(t, id).CrossCheck.Connection
			other := second
			if first == second {
				other = s.id
			}
			s.owner.integration("DELETE", connectionsAPI+"/"+first, "", 200)
			s.gitlab.Lock()
			s.gitlab.Branches["main"] = protected
			s.gitlab.Unlock()
			if got := s.polls(t, id); got != protected {
				t.Error("grant:", got, s.release(t, id).Reason, other)
			}
		})
	}
}

// sends asks for a release with an Idempotency-Key.
func (s *crossing) sends(t *testing.T, env, idem, token string) (a answered, code int) {
	t.Helper()
	q := request(env, s.art)
	q.Commit, q.RunID = "", ""
	b, _ := json.Marshal(q)
	r, _ := http.NewRequest("POST", s.Web.URL+"/api/v1/release-requests", bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Idempotency-Key", idem)
	res, err := s.Web.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a, res.StatusCode
}

// A repeated Idempotency-Key never gets another level: not up after GitLab was connected, and no grant after it was
// disconnected.
func TestAttackStep2RepeatAtAnotherLevel(t *testing.T) {
	s := newCrossing(t, typed)
	low, code := s.sends(t, "production", "a", s.token())
	if code != 201 || low.Level != 2 || low.Status != "denied" {
		t.Fatal(code, low)
	}
	s.connect(t)
	if r, code := s.sends(t, "production", "a", s.token()); code != 200 || r.ID != low.ID || r.Level != 2 || r.Status != "denied" {
		t.Error("up:", code, r.ID, r.Level, r.Status)
	}
	high, code := s.sends(t, "production", "b", s.token())
	if code != 201 || high.Level != 3 {
		t.Fatal(code, high)
	}
	s.owner.integration("DELETE", connectionsAPI+"/"+s.id, "", 200)
	if r, code := s.sends(t, "production", "b", s.token()); code != 200 || r.ID != high.ID {
		t.Error("repeat:", code, r)
	}
	if s.polls(t, high.ID) {
		t.Error("a grant without a connection")
	}
}

// Twenty releases that are not finished cost GitLab nothing more. Those that are late do not count.
func TestAttackStep2TwentyWithLateOnes(t *testing.T) {
	s := newCrossing(t, typed).connect(t)
	r, _ := s.asks(t, "trial")
	if r.Level != 3 || r.Status != "waiting_approval" {
		t.Fatal(r)
	}
	for n := range 19 {
		x := r.Release
		x.ID, x.IdempotencyKey, x.BodyHash, x.Created = fmt.Sprintf("rel_%032x", n+1), fmt.Sprint(n), "h", x.Created.Add(time.Millisecond)
		if n%2 == 0 {
			x.Created = x.Created.Add(-30 * time.Minute) // late in half an hour
		}
		if err := s.Stores["lab-org"].AddRelease(context.Background(), &x); err != nil {
			t.Fatal(err)
		}
	}
	asked := s.gitlab.Asked("/pipelines/1001")
	for _, env := range []string{"trial", "production", "sensitive"} {
		if got, code := s.asks(t, env); code != 429 || got.Error.Code != "TOO_MANY_RELEASES" {
			t.Error(env, code, got)
		}
	}
	if n := s.gitlab.Asked("/pipelines/1001") - asked; n != 0 {
		t.Error("GitLab was asked:", n)
	}
	s.ahead.Add(int64(31 * time.Minute))
	if got, code := s.asks(t, "trial"); code != 201 || got.Level != 3 || got.Status != "waiting_approval" {
		t.Error("after ten were late:", code, got)
	}
	list, err := s.Stores["lab-org"].Unfinished(context.Background(), r.KeyID, s.Now())
	if err != nil || len(list) != 11 {
		t.Error("unfinished:", len(list), err)
	}
}

// Two organisations use the same names for everything. What one does to its connection, its releases and its limit
// changes nothing for the other one.
func TestAttackStep2TwoOrganisations(t *testing.T) {
	s := newCrossing(t, typed)
	audience := strings.Replace(labAudience, "lab-org", "client-b", 1)
	s.stop()
	s.Policies["client-b"] = strings.Replace(s.Policies["lab-org"], fmt.Sprintf("%q", labAudience), fmt.Sprintf("%q", audience), 1)
	s.restart(t)
	s.start()
	s.connect(t)
	boss := s.who["client-b"]
	other := boss.integration("POST", connectionsAPI, addGitLab, 201).ID
	token := func() string {
		c := s.i.Claims(audience, s.Now())
		c["iss"], c["project_id"], c["config"], c["sha"] = s.gitlab.URL, "1", "x", crossCommit
		return s.i.Token(c)
	}
	var b answered
	for n := range 200 { // until the new connection was checked
		var code int
		if b, code = s.sends(t, "production", fmt.Sprint("b", n), token()); code != 201 {
			t.Fatal(code, b)
		}
		if b.Level == 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	a, _ := s.sends(t, "production", "b0", s.token())
	if a.Level != 3 || b.Level != 3 || a.ID == b.ID || a.CrossCheck.Connection == b.CrossCheck.Connection {
		t.Fatal(a, b)
	}
	// client-b cannot read or remove what is of lab-org.
	if code, _ := boss.send("DELETE", connectionsAPI+"/"+s.id, ""); code != 404 {
		t.Error("removed the connection of another organisation:", code)
	}
	if code, _ := boss.send("GET", api+"/"+a.ID, ""); code != 404 {
		t.Error("read a release of another organisation:", code)
	}
	boss.integration("DELETE", connectionsAPI+"/"+other, "", 200)
	gwb, err := s.GatewayClient("client-b", "gw-a")
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		list, _, err := gwb.Grants(context.Background(), s.Gateway.Ledger())
		if err != nil || len(list) != 0 {
			t.Fatal("client-b:", len(list), err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !s.polls(t, a.ID) {
		t.Error("lab-org got no grant:", s.release(t, a.ID).Reason)
	}
	ids := []string{}
	for _, org := range []string{"lab-org", "client-b"} {
		list, err := s.Stores[org].Unfinished(context.Background(), a.KeyID, s.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			ids = append(ids, org+" "+r.ID)
		}
	}
	if !slices.Contains(ids, "client-b "+b.ID) || slices.Contains(ids, "client-b "+a.ID) || slices.Contains(ids, "lab-org "+b.ID) {
		t.Error(ids)
	}
}
