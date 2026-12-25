//go:build unix

package lab

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"guardian/internal/roles"
	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

func restricted(t *testing.T, l *Lab, q string) {
	t.Helper()
	if err := storetest.Exec(l.Database.Server, "select set_config('ucg.tenant', 'lab-org', false); "+q); err != nil {
		t.Fatal(err)
	}
}

// The database refuses an odd row of the restricted user. If one is there anyway,
// it stops only its own organisation.
func TestAttackRolesOddRowStopsServer(t *testing.T) {
	for name, projects := range map[string]string{"null element": "array[null]::text[]", "two dimensions": "array[array['a'],array['b']]"} {
		t.Run(name, func(t *testing.T) {
			s := newStaff(t)
			q := "select set_config('ucg.tenant', 'lab-org', false); insert into ucg.members values ('lab-org', 'x', 'y', 'developer', " + projects + ", false)"
			if err := storetest.Exec(s.Database.Server, q); err == nil {
				t.Error("the database accepted the row")
			}
			if err := storetest.Exec(s.Database.Admin, "alter table ucg.members drop constraint members_projects_check"); err != nil {
				t.Fatal(err)
			}
			restricted(t, s.Lab, q)
			s.StopServer()
			if err := s.StartServer(); err != nil {
				t.Fatal("no organisation can be served, not even client-b:", err)
			}
			if code, _ := s.who["client-b"].get("/api/v1/members"); code != 200 {
				t.Error("client-b:", code)
			}
			if code, _ := s.who["all tenant-owner"].get("/api/v1/members"); code == 200 {
				t.Error("lab-org is served with a wrong row")
			}
		})
	}
}

// A removed person whose session row was hidden for the moment of removal.
func TestAttackRolesHiddenSession(t *testing.T) {
	s := newStaff(t)
	d := s.who["developer"]
	if err := storetest.Exec(s.Database.Admin, "create table public.kept as select * from ucg.sessions where subject = 'developer'; grant select on public.kept to "+storetest.ServerUser); err != nil {
		t.Fatal(err)
	}
	restricted(t, s.Lab, "delete from ucg.sessions where subject = 'developer'")
	if code, body := s.who["all tenant-owner"].send("DELETE", "/api/v1/members/developer", ""); code != 200 {
		t.Fatal(code, body)
	}
	restricted(t, s.Lab, "insert into ucg.sessions select * from public.kept")
	if code, m := d.me(); code != 401 {
		t.Error("the session of a removed member still works:", code, m.Role)
	}
}

func TestAttackRolesOddRequests(t *testing.T) {
	s := newStaff(t)
	art, err := s.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	mine, _, err := s.Ask("production", art, nil)
	if err != nil {
		t.Fatal(err)
	}
	web := websiteRelease(t, s.Lab, art)
	dv, owner := s.who["developer"], s.who["all tenant-owner"]
	before := members(t, owner)
	cookie := func(b *browser) string { return sessionCookie + "=" + b.cookie(sessionCookie) }
	ask := func(b *browser, method, path string, head ...string) (int, string, http.Header) {
		code, body, res := status(t, b, method, s.Web.URL+path, head...)
		return code, body, res.Header
	}
	// Methods and paths that must not change or show anything.
	for _, method := range []string{"HEAD", "OPTIONS", "POST", "PATCH", "put", "delete", "TRACE"} {
		for _, path := range []string{"/api/v1/members", "/api/v1/members/developer", "/api/v1/audit", "/api/v1/release-requests/" + web} {
			code, body, _ := ask(dv, method, path, "Cookie", cookie(dv), "X-HTTP-Method-Override", "DELETE")
			if code < 300 || strings.Contains(body, s.a.URL) {
				t.Error("developer", method, path, code, body)
			}
			if method != "delete" && method != "put" {
				ask(owner, method, path, "Cookie", cookie(owner), "X-HTTP-Method-Override", "DELETE")
			}
		}
	}
	for _, path := range []string{"/api/v1/members/", "/api/v1/members/developer/", "/api/v1/members/a/b", "/api/v1/members/%00", "/api/v1/members/%ff",
		"/api/v1/members/", "/API/v1/members/developer", "//api/v1/members/developer", "/api/v1/members/x/../developer", "/api/v1/members/developer%20x%00"} {
		if code, body, _ := ask(owner, "DELETE", path, "Cookie", cookie(owner)); code < 300 {
			t.Error("DELETE", path, code, body)
		}
	}
	if after := members(t, owner); !maps.Equal(before, after) {
		t.Error("members changed:", before, after)
	}
	// Header and cookie together, two cookies.
	for _, auth := range []string{"Bearer junk", "Basic x", "Bearer " + s.Key} {
		want := 401
		if strings.HasSuffix(auth, s.Key) {
			want = 404
		}
		if code, _, _ := ask(owner, "GET", "/api/v1/release-requests/"+web, "Cookie", cookie(owner), "Authorization", auth); code != want {
			t.Error(auth, code, want)
		}
		if code, _, _ := ask(dv, "GET", "/api/v1/members", "Cookie", cookie(dv), "Authorization", auth); code != 403 {
			t.Error("members", auth, code)
		}
	}
	for _, c := range []string{cookie(dv) + "; " + cookie(owner), cookie(owner) + "; " + cookie(owner)} {
		if code, _, _ := ask(dv, "GET", "/api/v1/members", "Cookie", c); code != 401 {
			t.Error("two cookies", code)
		}
	}
	// Another project looks like nothing: body, headers, list, before.
	for _, pair := range [][2]string{{"/api/v1/release-requests/" + web, "/api/v1/release-requests/rel_none"}, {"/api/v1/release-requests?before=" + web, "/api/v1/release-requests?before=rel_none"},
		{"/api/v1/release-requests?limit=1&before=" + web, "/api/v1/release-requests?limit=1&before=%00"}} {
		for _, method := range []string{"GET", "HEAD"} {
			c1, b1, h1 := ask(dv, method, pair[0], "Cookie", cookie(dv))
			c2, b2, h2 := ask(dv, method, pair[1], "Cookie", cookie(dv))
			h1.Del("Date")
			h2.Del("Date")
			if strings.HasPrefix(b1, `{"error`) {
				b1, b2 = strip(b1), strip(b2)
			}
			if c1 != c2 || b1 != b2 || !reflect.DeepEqual(h1, h2) {
				t.Error(method, pair, c1, c2, b1, b2, h1, h2)
			}
		}
	}
	for _, q := range []string{"limit=1&limit=1", "before=a&before=" + mine.ID, "limit=1;x", "limit=99999999999999999999", "limit=-1", "limit=1%00", "limit=", "limit"} {
		if code, body := dv.get("/api/v1/release-requests?" + q); code != 400 {
			t.Error(q, code, body)
		}
	}
	// Odd JSON.
	for _, body := range []string{"null", "[]", `"x"`, `{"role":"developer","projects":["a"],"issuer":"x"}`, `{"role":"developer","projects":["a"],"subject":"x"}`,
		`{"role":"developer","projects":["a"],"Role":"tenant-owner"}`, `{"role":"developer","projects":["a"],"all_projects":true,"all_projects":false}`,
		strings.Repeat("[", 60000), `{"role":"developer","projects":[["a"]]}`, `{"role":"tenant-owner","all_projects":true}x`, `{"role":"developer","projects":[null]}`} {
		if code, out := owner.send("PUT", "/api/v1/members/odd", body); code != 400 {
			t.Error(body[:min(len(body), 80)], code, out)
		}
	}
	// Another website, with the cookie of an owner.
	for _, head := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "null"}, {"Origin", "https://127.0.0.1:1"},
		{"Origin", "https://evil.example", "X-Forwarded-Host", "evil.example"}} {
		for _, method := range []string{"PUT", "DELETE", "POST"} {
			path := "/api/v1/members/developer"
			if method == "POST" {
				path = "/auth/logout"
			}
			if code, body, _ := ask(owner, method, path, append([]string{"Cookie", cookie(owner)}, head...)...); code != 403 {
				t.Error(head, method, code, body)
			}
		}
	}
	if after := members(t, owner); !maps.Equal(before, after) {
		t.Error("members changed:", before, after)
	}
	// Another organisation changes only itself.
	if code, out := s.who["client-b"].send("PUT", "/api/v1/members/developer", `{"role":"tenant-owner","all_projects":true}`); code != 200 {
		t.Error(code, out)
	}
	if code, _ := dv.get("/api/v1/members"); code != 403 {
		t.Error("raised by another organisation", code)
	}
}

func members(t *testing.T, b *browser) map[string]string {
	t.Helper()
	code, body := b.get("/api/v1/members")
	var list struct{ Members []store.Member }
	if err := json.Unmarshal([]byte(body), &list); err != nil || code != 200 {
		t.Fatal(code, body)
	}
	out := map[string]string{}
	for _, m := range list.Members {
		out[m.Subject] = string(m.Role) + " " + strings.Join(m.Projects, ",")
	}
	return out
}

// quick sends a request from any goroutine.
func quick(t *testing.T, b *browser, method, path, body string) int {
	r, _ := http.NewRequest(method, b.l.Web.URL+path, strings.NewReader(body))
	res, err := b.Do(r)
	if err != nil {
		t.Error(err)
		return 0
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

func TestAttackRolesAtOnce(t *testing.T) {
	s := newStaff(t)
	art, err := s.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var owners []*browser
	for i := range 5 {
		n := "o" + strconv.Itoa(i)
		s.give(t, "lab-org", s.a, n, roles.Grant{Role: roles.TenantOwner, AllProjects: true})
		names, owners = append(names, n), append(owners, s.enter(t, "lab-org", n))
	}
	s.give(t, "lab-org", s.a, "all-tenant-owner", roles.Grant{Role: roles.Developer, AllProjects: true})
	var wg sync.WaitGroup
	for i, b := range owners {
		for j, n := range names {
			wg.Go(func() {
				var code int
				if (i+j)%2 == 0 {
					code = quick(t, b, "DELETE", "/api/v1/members/"+n, "")
				} else {
					code = quick(t, b, "PUT", "/api/v1/members/"+n, `{"role":"auditor","all_projects":true}`)
				}
				if code != 200 && code != 401 && code != 403 && code != 404 && code != 409 {
					t.Error(i, n, code)
				}
			})
		}
		wg.Go(func() {
			if _, code, err := s.Ask("production", art, nil); err != nil || code != 201 {
				t.Error("release while members change:", code, err)
			}
		})
	}
	wg.Wait()
	list, err := s.Stores["lab-org"].Members(ctx, s.a.URL)
	left := 0
	for _, m := range list {
		if m.Role == roles.TenantOwner {
			left++
		}
	}
	if err != nil || left < 1 {
		t.Error("owners:", left, err)
	}
	// After the answer of a removal, nothing of that session works.
	boss := s.enter(t, "lab-org", "boss2")
	s.give(t, "lab-org", s.a, "boss2", roles.Grant{Role: roles.TenantOwner, AllProjects: true})
	v := s.who["all auditor"]
	stop := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c := quick(t, v, "GET", "/api/v1/audit?limit=1", ""); c != 200 && c != 401 && c != 403 {
					t.Error("during removal", c)
					return
				}
			}
		})
	}
	if c := quick(t, boss, "DELETE", "/api/v1/members/all-auditor", ""); c != 200 {
		t.Error(c)
	}
	for range 20 {
		if c := quick(t, v, "GET", "/api/v1/audit", ""); c != 401 {
			t.Error("after removal", c)
		}
	}
	close(stop)
	wg.Wait()
	audit(t, s.Lab, "lab-org", "")
	restartServer(t, s.Lab)
	works(t, s.Lab)
}

func TestAttackRolesAuditAndOddReleases(t *testing.T) {
	s := newStaff(t)
	art, err := s.Build("x")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"\x00", `{"project":"website"`, `","project":"website`, `\u0000`, strings.Repeat("<", 256), "\u2028</script>"} {
		for _, env := range []string{"production", "nowhere"} {
			if _, code, err := s.Ask(env, art, map[string]string{"replicas": v}); err != nil || code != 201 {
				t.Fatal(v, code, err)
			}
		}
	}
	d, owner := s.who["developer"], s.who["all tenant-owner"]
	var releases struct{ Releases []server.Release }
	code, body := d.get("/api/v1/release-requests?limit=100")
	if err := json.Unmarshal([]byte(body), &releases); err != nil || code != 200 || len(releases.Releases) != 12 {
		t.Error("list", code, len(releases.Releases), err)
	}
	d.send("GET", "/api/v1/release-requests/%00%ff%3Cscript%3E"+strings.Repeat("a", 9000), "")
	d.send("GET", "/api/v1/release-requests/%E2%80%AE", "")
	want := audit(t, s.Lab, "lab-org", "")
	for i := range want { // as JSON carries it
		b, _ := json.Marshal(want[i])
		want[i] = store.AuditEvent{}
		_ = json.Unmarshal(b, &want[i])
	}
	for _, limit := range []string{"1", "2", "7", "100"} {
		var got []store.AuditEvent
		for before, n := "", 0; n < 1000; n++ {
			var page struct {
				Events []store.AuditEvent `json:"events"`
				Next   uint64             `json:"next_before"`
			}
			code, body := owner.get("/api/v1/audit?limit=" + limit + before)
			if err := json.Unmarshal([]byte(body), &page); err != nil || code != 200 {
				t.Fatal(limit, before, code, body)
			}
			got = append(page.Events, got...)
			if page.Next == 0 {
				break
			}
			before = "&before=" + strconv.FormatUint(page.Next, 10)
		}
		if !reflect.DeepEqual(got, want) {
			t.Error("limit", limit, len(got), len(want))
		}
	}
	for q, code := range map[string]int{"before=1": 200, "before=9223372036854775807": 200, "before=9223372036854775808": 400, "before=0": 400, "before=+1": 400, "before=0x1": 400, "before=": 200} {
		if got, body := owner.get("/api/v1/audit?" + q); got != code {
			t.Error(q, got, body)
		}
	}
	// An event that the database owner edited is not shown.
	if err := storetest.Exec(s.Database.Admin, "alter table ucg.audit_events disable trigger all; update ucg.audit_events set time = time + interval '1 second' where tenant_id = 'lab-org' and seq = 4; alter table ucg.audit_events enable trigger all"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"limit=100", "limit=1&before=5", "limit=1&before=4"} {
		if code, body := owner.get("/api/v1/audit?" + q); code != 503 {
			t.Error("edited event:", q, code, body[:min(len(body), 200)])
		}
	}
}
