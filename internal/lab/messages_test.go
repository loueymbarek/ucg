//go:build unix

package lab

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/server"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

type hooked struct{ Address, Secret, Note string }

// webhook makes a secret for the messages of a connection.
func (s *copying) webhook(t *testing.T, id string) (h hooked) {
	t.Helper()
	code, text := s.owner.send("POST", connectionsAPI+"/"+id+"/webhook", "")
	if code != 201 || json.Unmarshal([]byte(text), &h) != nil || !strings.HasSuffix(h.Address, "/api/v1/webhooks/gitlab/"+id) || !strings.HasPrefix(h.Secret, "whsec_") {
		t.Fatal(code, text)
	}
	return h
}

// signed is a message like those of GitLab.
func (s *copying) signed(t *testing.T, id, secret, message, body string, at time.Time) *http.Request {
	t.Helper()
	r, err := http.NewRequest("POST", s.Web.URL+"/api/v1/webhooks/gitlab/"+id, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s.%d.%s", message, at.Unix(), body)
	r.Header.Set("webhook-id", message)
	r.Header.Set("webhook-timestamp", fmt.Sprint(at.Unix()))
	r.Header.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(m.Sum(nil)))
	return r
}

// post sends it without a session, as GitLab does.
func (s *copying) post(t *testing.T, r *http.Request) (int, string) {
	t.Helper()
	c := *s.Web.Client()
	c.Jar = nil
	res, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

func (s *copying) messages(t *testing.T, id string) (list []store.Message) {
	t.Helper()
	var v struct{ Messages []store.Message }
	s.read(t, id+"/messages", &v)
	return v.Messages
}

// handled waits until no message waits.
func (s *copying) handled(t *testing.T, id string) []store.Message {
	t.Helper()
	for range 500 {
		if list := s.messages(t, id); !slices.ContainsFunc(list, func(m store.Message) bool { return m.Status == store.MessageWaiting }) {
			return list
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(s.messages(t, id))
	return nil
}

func pipelineMessage(run int, status string) string {
	return fmt.Sprintf(`{"object_kind":"pipeline","object_attributes":{"id":%d,"status":%q},"project":{"id":1}}`, run, status)
}

// messaging has one copied connection, with a secret for messages.
func messaging(t *testing.T) (s *copying, c server.Integration, h hooked) {
	t.Helper()
	s = newCopying(t)
	s.gitlab.Run("1", 11, "running", time.Now())
	c = s.owner.integration("POST", connectionsAPI, addGitLab, 201)
	s.until(t, c.ID, "copied", copied)
	return s, c, s.webhook(t, c.ID)
}

// FR-007: UCG knows about a run at once, and believes only what GitLab itself says.
func TestMessageFromGitLab(t *testing.T) {
	s, c, h := messaging(t)
	if v := s.owner.integrations()[0]; v.Messages.IsZero() {
		t.Error(v)
	}
	s.gitlab.Run("1", 12, "failed", time.Now())
	// The message says success, but GitLab says failed.
	body := pipelineMessage(12, "success")
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "m-1", body, time.Now())); code != 202 || !strings.Contains(text, "accepted") {
		t.Fatal(code, text)
	}
	list := s.handled(t, c.ID)
	if len(list) != 1 || list[0].ID != "m-1" || list[0].Status != "done" || list[0].Run != "12" || list[0].Repository != "1" {
		t.Errorf("%+v", list)
	}
	if got := s.runs(t, c.ID, "1"); !slices.Equal(got, []string{"12 failed", "11 running"}) {
		t.Error(got)
	}
	if v := s.owner.integrations()[0]; v.Status != "working" || !v.Copied.Equal(s.owner.integrations()[0].Copied) {
		t.Error(v)
	}
	if everything := dump(t, s.Lab) + s.log.String(); strings.Contains(everything, h.Secret) || strings.Contains(everything, h.Secret[6:]) {
		t.Error("the secret is in the log or the database")
	}
	_, all := s.owner.get(connectionsAPI)
	if _, audit := s.owner.get("/api/v1/audit"); strings.Contains(all+audit, h.Secret[6:]) || !strings.Contains(audit, "secret for messages made") {
		t.Error("the secret is shown again, or its making is not in the audit record")
	}
}

// AT-002: false messages are refused, and a repeated one counts once.
func TestFalseMessagesAreRefused(t *testing.T) {
	s, c, h := messaging(t)
	second := s.owner.integration("POST", connectionsAPI, strings.Replace(addGitLab, `"main"`, `"second"`, 1), 201)
	other := s.webhook(t, second.ID)
	body, now := pipelineMessage(11, "success"), time.Now()
	asked := func() int { return s.gitlab.Asked("/pipelines/11") }
	s.until(t, second.ID, "copied", copied)
	before := asked()
	changed := s.signed(t, c.ID, h.Secret, "m-1", body, now)
	changed.Header.Set("webhook-id", "m-2")
	plain := s.signed(t, c.ID, h.Secret, "m-1", body, now)
	plain.Header.Del("webhook-signature")
	plain.Header.Set("X-Gitlab-Token", h.Secret)
	for name, r := range map[string]*http.Request{
		"another connection's secret": s.signed(t, c.ID, other.Secret, "m-1", body, now),
		"an invented secret":          s.signed(t, c.ID, "whsec_"+strings.Repeat("A", 43)+"=", "m-1", body, now),
		"too old":                     s.signed(t, c.ID, h.Secret, "m-1", body, now.Add(-6*time.Minute)),
		"too new":                     s.signed(t, c.ID, h.Secret, "m-1", body, now.Add(6*time.Minute)),
		"another ID":                  changed,
		"not signed":                  plain,
		"no such connection":          s.signed(t, "con_"+strings.Repeat("0", 32), h.Secret, "m-1", body, now),
	} {
		if code, text := s.post(t, r); code != 401 || !strings.Contains(text, "MESSAGE_REFUSED") || strings.Contains(text, "5 minutes") != strings.HasPrefix(name, "too ") {
			t.Error(name, code, text)
		}
	}
	if list := s.messages(t, c.ID); len(list) != 0 || asked() != before {
		t.Error("something was accepted:", list)
	}
	for i := range 3 {
		code, text := s.post(t, s.signed(t, c.ID, h.Secret, "m-1", body, now.Add(time.Duration(i)*time.Second)))
		if code != 202 || strings.Contains(text, "accepted") != (i == 0) || strings.Contains(text, "known") != (i > 0) {
			t.Error(i, code, text)
		}
		s.handled(t, c.ID)
	}
	if list := s.messages(t, c.ID); len(list) != 1 || asked() != before+2 { // the run and its jobs, once
		t.Error(list, asked()-before)
	}
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "m-3", "{}", now)); code != 202 {
		t.Error(code, text)
	}
	if list := s.handled(t, c.ID); len(list) != 2 || list[0].Status != "not_understood" {
		t.Error("not kept aside:", list)
	}
	// The other connection has its own IDs.
	if code, text := s.post(t, s.signed(t, second.ID, other.Secret, "m-1", body, now)); code != 202 || !strings.Contains(text, "accepted") {
		t.Error(code, text)
	}
}

// A repeated message is known after a new start of the server, and a waiting one is not lost.
func TestMessagesAfterANewStart(t *testing.T) {
	s, c, h := messaging(t)
	s.stop()
	body := pipelineMessage(12, "running")
	s.gitlab.Run("1", 12, "running", time.Now())
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "m-1", body, time.Now())); code != 202 {
		t.Fatal(code, text)
	}
	s.restart(t)
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "m-1", body, time.Now())); code != 202 || !strings.Contains(text, "known") {
		t.Error(code, text)
	}
	s.start()
	if list := s.handled(t, c.ID); len(list) != 1 || list[0].Status != "done" || list[0].Tries != 1 {
		t.Error(list)
	}
	if got := s.runs(t, c.ID, "1"); !slices.Contains(got, "12 running") {
		t.Error(got)
	}
}

// A new secret, no secret and a removed connection end the old secret at once.
func TestEndOfASecret(t *testing.T) {
	s, c, first := messaging(t)
	send := func(secret, id string) int {
		code, _ := s.post(t, s.signed(t, c.ID, secret, id, pipelineMessage(11, "running"), time.Now()))
		return code
	}
	second := s.webhook(t, c.ID)
	if a, b := send(first.Secret, "m-1"), send(second.Secret, "m-1"); a != 401 || b != 202 {
		t.Error(a, b)
	}
	s.handled(t, c.ID)
	if v := s.owner.integration("DELETE", connectionsAPI+"/"+c.ID+"/webhook", "", 200); !v.Messages.IsZero() {
		t.Error(v)
	}
	if code, text := s.owner.send("DELETE", connectionsAPI+"/"+c.ID+"/webhook", ""); code != 404 {
		t.Error(code, text)
	}
	if code := send(second.Secret, "m-2"); code != 401 {
		t.Error("removed:", code)
	}
	third := s.webhook(t, c.ID)
	if code := send(third.Secret, "m-3"); code != 202 {
		t.Error(code)
	}
	s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 200)
	if code := send(third.Secret, "m-4"); code != 202 {
		t.Error("a new token is not a new secret:", code)
	}
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
	if code := send(third.Secret, "m-5"); code != 401 {
		t.Error("disconnected:", code)
	}
	if n, err := storetest.Text(s.Database.Admin, "select count(*) from ucg.webhook_secrets"); err != nil || n != "0" {
		t.Error("left:", n, err)
	}
	for _, r := range []string{"POST", "DELETE"} {
		if code, text := s.owner.send(r, connectionsAPI+"/"+c.ID+"/webhook", ""); code != 404 {
			t.Error(r, code, text)
		}
	}
	if list := s.messages(t, c.ID); len(list) != 3 {
		t.Error("the list stays until the connection is deleted:", list)
	}
}

// AT-001: only an owner makes a secret, and nobody sees the messages of another organisation.
func TestWhoMayUseMessages(t *testing.T) {
	s, c, _ := messaging(t)
	for name, b := range s.who {
		b.t = t
		mayRead, mayChange := false, false
		if code, _ := b.get(connectionsAPI); code == 200 {
			_, text := b.get(connectionsAPI)
			mayRead = strings.Contains(text, c.ID)
		}
		mayChange = name == "all tenant-owner"
		if code, text := b.get(connectionsAPI + "/" + c.ID + "/messages"); (code == 200) != mayRead {
			t.Error(name, "reads", code, text)
		}
		if mayChange {
			continue
		}
		for _, method := range []string{"POST", "DELETE"} {
			if code, text := b.send(method, connectionsAPI+"/"+c.ID+"/webhook", ""); code != 403 && code != 404 && code != 401 || strings.Contains(text, "whsec_") {
				t.Error(name, method, code, text)
			}
		}
	}
	for _, q := range []string{"limit=0", "before=" + strings.Repeat("a", 101)} {
		if code, _ := s.owner.get(connectionsAPI + "/" + c.ID + "/messages?" + q); code != 400 {
			t.Error(q, code)
		}
	}
}

// While GitLab does not answer, messages are taken quickly and releases go on.
func TestMessagesWhileGitLabHangs(t *testing.T) {
	s, c, h := messaging(t)
	arrived, release := s.waiting("/pipelines/11")
	defer release()
	for i := range 5 {
		began := time.Now()
		if code, text := s.post(t, s.signed(t, c.ID, h.Secret, fmt.Sprint("m-", i), pipelineMessage(11, "running"), time.Now())); code != 202 || time.Since(began) > 2*time.Second {
			t.Error(code, text, time.Since(began))
		}
	}
	arrives(t, arrived)
	s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200) // stops the question at once
	release()
	if list := s.messages(t, c.ID); len(list) != 5 || slices.ContainsFunc(list, func(m store.Message) bool { return m.Status == "done" }) {
		t.Error(list)
	}
}

// The rare answers, as the contract has them.
func TestRareAnswersAboutMessages(t *testing.T) {
	s, c, h := messaging(t)
	base := connectionsAPI + "/" + c.ID
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "large", `{"x":"`+strings.Repeat("x", 1<<20)+`"}`, time.Now())); code != 413 {
		t.Error(code, text)
	}
	now := time.Now()
	limited := 0
	for i := range 310 { // the limit is 300 in a minute
		code, text := s.post(t, s.signed(t, c.ID, h.Secret, fmt.Sprint("m-", i), `{"object_kind":"push"}`, now))
		if code == 429 && strings.Contains(text, "TOO_MANY_MESSAGES") {
			limited++
		} else if code != 202 {
			t.Fatal(i, code, text)
		}
	}
	if limited != 10 {
		t.Error("limited:", limited)
	}
	s.stop()
	keys := s.TokenKeys
	s.TokenKeys = nil
	s.restart(t)
	if code, text := s.owner.send("POST", base+"/webhook", ""); code != 409 || !strings.Contains(text, "NO_TOKEN_KEY") {
		t.Error(code, text)
	}
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "no-key", "{}", time.Now())); code != 503 {
		t.Error("without the key:", code, text)
	}
	s.TokenKeys = keys
	s.restart(t)
	if err := damage(s); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{{"POST", "/webhook"}, {"DELETE", "/webhook"}, {"GET", "/messages"}} {
		if code, text := s.owner.send(r[0], base+r[1], ""); code != 503 || strings.Contains(text, "whsec_") {
			t.Error(r, code, text)
		}
	}
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "damaged", "{}", time.Now())); code != 503 {
		t.Error(code, text)
	}
}
