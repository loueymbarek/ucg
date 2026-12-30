//go:build unix

package lab

import (
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/store/storetest"
)

func leaked(t *testing.T, s *staff, more string) {
	t.Helper()
	_, record := s.who["all tenant-owner"].get("/api/v1/audit?limit=100")
	for place, text := range map[string]string{"an answer": more, "the log": s.log.String(), "the database": dump(t, s.Lab), "the audit record": record} {
		if i := strings.Index(text, "CANARY"); i >= 0 {
			t.Error("the token is in", place, text[max(0, i-200):min(len(text), i+60)])
		}
	}
}

// Hostile JSON with a token in it: all refused, nothing saved, nothing repeated.
func TestAttackHostileConnectionBodies(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	const k = readToken
	head := `{"name":"x","ci_system":"gitlab",`
	var answers strings.Builder
	for name, body := range map[string]string{
		"twice, other case":   head + `"token":"` + k + `","Token":"` + k + `"}`,
		"twice, escaped":      head + `"token":"` + k + `","\u0074oken":"` + k + `"}`,
		"twice, kelvin":       head + `"token":"` + k + `","to\u212aen":"` + k + `"}`,
		"invalid UTF-8 value": head + `"token":"` + k + "\xff" + `"}`,
		"invalid UTF-8 name":  head + `"token` + "\xff" + `":"` + k + `"}`,
		"NUL":                 head + `"token":"` + k + `\u0000"}`,
		"newline":             head + `"token":"` + k + `\nX: y"}`,
		"surrogate":           head + `"token":"` + k + `\ud800"}`,
		"deep":                head + `"token":` + strings.Repeat("[", 100000) + `"` + k + `"` + strings.Repeat("]", 100000) + `}`,
		"deep object":         strings.Repeat(`{"`+k+`":`, 50000),
		"huge token":          head + `"token":"` + strings.Repeat(k, 30000) + `"}`,
		"too large":           head + `"token":"` + strings.Repeat(k, 100000) + `"}`,
		"number":              head + `"token":1234567890123456789,"x":"` + k + `"}`,
		"trailing":            head + `"token":"` + k + `"} ` + k,
		"trailing bracket":    head + `"token":"` + k + `"}]`,
		"array":               `[` + head + `"token":"` + k + `"}]`,
		"huge name":           `{"name":"` + strings.Repeat(k, 1000) + `","ci_system":"gitlab","token":"` + k + `"}`,
		"name with newline":   `{"name":"a\nb","ci_system":"gitlab","token":"` + k + `"}`,
	} {
		for _, r := range [][2]string{{"POST", connectionsAPI}, {"PUT", connectionsAPI + "/" + c.ID + "/token"}} {
			code, text := owner.send(r[0], r[1], body)
			if code != 400 && code != 413 {
				t.Error(name, r[0], code, text[:min(len(text), 200)])
			}
			answers.WriteString(text)
		}
	}
	if list := owner.integrations(); len(list) != 1 || !list[0].TokenSince.Equal(c.TokenSince) {
		t.Error("something changed:", list)
	}
	leaked(t, s.staff, answers.String())
}

// A token in a query or a header, and odd ids: not in the log or the record.
func TestAttackTokenInQueryAndHeaders(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	var answers strings.Builder
	for _, name := range []string{"all tenant-owner", "all auditor", "no role"} {
		b := s.who[name]
		b.t = t
		for _, r := range [][2]string{{"GET", connectionsAPI}, {"POST", connectionsAPI}, {"PUT", connectionsAPI + "/none/token"}, {"DELETE", connectionsAPI + "/%00%ff"}} {
			req, err := http.NewRequest(r[0], s.Web.URL+r[1]+"?token="+readToken, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+readToken)
			req.Header.Set("X-Token", readToken)
			req.Header.Set("Idempotency-Key", readToken)
			code, text, _ := b.do(req, nil)
			if code < 300 && r[0] != "GET" {
				t.Error(name, r, code)
			}
			answers.WriteString(text)
		}
	}
	leaked(t, s.staff, answers.String())
}

// Nobody else gets in: a gateway, a pipeline key, another website without Sec-Fetch-Site.
func TestAttackOtherCallers(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	all := [][2]string{{"GET", connectionsAPI}, {"POST", connectionsAPI}, {"PUT", connectionsAPI + "/" + c.ID + "/token"}, {"DELETE", connectionsAPI + "/" + c.ID}}
	for _, r := range all {
		req, _ := http.NewRequest(r[0], s.Web.URL+r[1], strings.NewReader(addGitLab))
		res, err := s.Client.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Error("a gateway:", r, res.StatusCode)
		}
		if r[0] == "GET" {
			continue
		}
		req, _ = http.NewRequest(r[0], s.Web.URL+r[1], strings.NewReader(strings.Replace(addGitLab, "main", "evil", 1)))
		req.Header.Set("Origin", "https://evil.example")
		if code, text, _ := owner.do(req, nil); code != 403 {
			t.Error("another origin:", r, code, text)
		}
	}
	if list := owner.integrations(); len(list) != 1 || list[0].Status != "working" || !list[0].TokenSince.Equal(c.TokenSince) {
		t.Error(list)
	}
}

// Releases go on while connections change, with a damaged row, and without a key.
func TestAttackReleasesDuringConnectionWork(t *testing.T) {
	s := connected(t)
	s.Log = slog.New(slog.DiscardHandler)
	s.restart(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	art, err := s.Build("v1")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				code, text := owner.send("POST", connectionsAPI, addGitLab)
				if code != 201 && code != 409 {
					t.Error(code, text)
					return
				}
				_, list := owner.get(connectionsAPI)
				if i := strings.Index(list, `"id":"con_`); i >= 0 {
					id := list[i+6 : i+6+36]
					owner.send("PUT", connectionsAPI+"/"+id+"/token", `{"token":"`+otherToken+`"}`)
					if code, text := owner.send("DELETE", connectionsAPI+"/"+id, ""); code != 200 && code != 404 {
						t.Error(code, text)
						return
					}
				}
				s.Server.DeleteOldConnections(t.Context())
			}
		})
	}
	release(t, s.Lab, "production", art, "succeeded")
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()
	owner.integrations() // the records are still whole
	if err := storetest.Exec(s.Database.Admin, "update ucg.connections set name = 'z' || id"); err != nil {
		t.Fatal(err)
	}
	if code, _ := owner.get(connectionsAPI); code != 503 {
		t.Error("damaged rows:", code)
	}
	release(t, s.Lab, "production", art, "succeeded")
}

// Retention with the server's clock: at the limit, before the removal, and after.
func TestAttackRetentionClock(t *testing.T) {
	s := connected(t)
	owner := s.who["all tenant-owner"]
	owner.t = t
	at := time.Now().UTC().Truncate(time.Microsecond)
	clock := at
	s.Now = func() time.Time { return clock }
	s.restart(t)
	c := owner.integration("POST", connectionsAPI, addGitLab, 201)
	owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	left := func(offset time.Duration) int {
		clock = at.Add(offset)
		s.Server.DeleteOldConnections(t.Context())
		list, err := s.Stores["lab-org"].Connections(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	const keep = 90 * 24 * time.Hour
	for _, offset := range []time.Duration{-1000 * keep, 0, keep - time.Hour, keep} {
		if left(offset) != 1 {
			t.Error("deleted too early at", offset)
		}
	}
	if left(keep+time.Microsecond) != 0 {
		t.Error("not deleted after the time")
	}
}
