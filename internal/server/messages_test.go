//go:build unix

package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector"
	"guardian/internal/connector/gitlabtest"
	"guardian/internal/store"
)

const messageConnection = "con_00000000000000000000000000000001"

func pipelineOf(project, run int) string {
	return fmt.Sprintf(`{"object_kind":"pipeline","object_attributes":{"id":%d},"project":{"id":%d}}`, run, project)
}

// messageRig is syncRig with a secret for messages, and a run in GitLab. send sends a signed message.
func messageRig(t *testing.T) (x *rig, o *organisation, send func(id, body string) (int, string), log *bytes.Buffer) {
	t.Helper()
	x, o, _, log = syncRig(t)
	c := &x.store.connections[0]
	token, err := o.Tokens.Open(o.place(*c), c.Token)
	if err != nil {
		t.Fatal(err)
	}
	c.ID = messageConnection
	c.Token = o.Tokens.Seal(o.place(*c), token)
	secret := connector.NewMessageSecret()
	x.store.hooks = map[string]store.Webhook{c.ID: {Connection: c.ID, Secret: o.Tokens.Seal(o.hookPlace(*c), secret)}}
	x.gitlab.Run("1", 31, "success", time.Now())
	x.gitlab.Run("1", 32, "failed", time.Now())
	x.store.copies = map[string][]store.Copy{"": {asCopy(copyRepository, "1", connector.Repository{ID: "1", Name: "group/pay"}), asCopy(copyRepository, "2", connector.Repository{ID: "2", Name: "group/other"})}, "1": nil}
	return x, o, func(id, body string) (int, string) {
		r := httptest.NewRequest("POST", messagesPath+"gitlab/"+c.ID, strings.NewReader(body))
		signMessage(r.Header, secret.Reveal(), id, body)
		w := httptest.NewRecorder()
		x.s.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}, log
}

func signMessage(h http.Header, secret, id, body string) {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	at := fmt.Sprint(time.Now().Unix())
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s.%s.%s", id, at, body)
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", at)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(m.Sum(nil)))
}

func (x *rig) statuses() (all string) {
	for _, m := range x.store.messages {
		all += fmt.Sprintf("%s %s %d; ", m.ID, m.Status, m.Tries)
	}
	return all
}

// AT-002: several messages about one run need one question, and only what GitLab says is saved.
func TestMessagesAreHints(t *testing.T) {
	x, o, send, _ := messageRig(t)
	for id, body := range map[string]string{
		"a": pipelineOf(1, 31), "b": pipelineOf(1, 31), "c": `{"object_kind":"build","project_id":1,"pipeline_id":31,"build_status":"failed"}`,
		"d": pipelineOf(2, 31), "e": pipelineOf(7, 31), "f": `{"object_kind":"push"}`, "g": "[]"} {
		if code, out := send(id, body); code != 202 || !strings.Contains(out, "accepted") {
			t.Fatal(code, out)
		}
	}
	if code, out := send("a", pipelineOf(1, 32)); code != 202 || !strings.Contains(out, "known") || len(x.store.messages) != 7 {
		t.Error(code, out)
	}
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	got := x.statuses()
	for _, want := range []string{"a done 1", "b done 1", "c done 1", "d ignored 1", "e ignored 1", "f ignored 0", "g not_understood 0"} {
		if !strings.Contains(got, want) {
			t.Error(want, "is not in", got)
		}
	}
	if n := x.gitlab.Asked("/pipelines/31"); n != 2 { // the run and its jobs
		t.Error("asked", n)
	}
	var run connector.Run
	if list := x.store.copies["1"]; len(list) != 2 || json.Unmarshal(list[0].Data, &run) != nil || run.State != connector.Succeeded || run.ID != "31" {
		t.Errorf("%+v %+v", list, run)
	}
	if n := x.gitlab.Asked("/projects/2") + x.gitlab.Asked("/projects/7"); n != 0 {
		t.Error("asked about a project that the policy does not name")
	}
}

// Nothing is told as accepted when it was not saved.
func TestMessagesWithoutTheDatabase(t *testing.T) {
	for broken, want := range map[string]int{"Webhooks": 503, "Connections": 503, "AddMessage": 503, "unsure AddMessage": 503, "late AddMessage": 401} {
		x, _, send, _ := messageRig(t)
		x.store.broken = broken
		if code, out := send("a", pipelineOf(1, 31)); code != want || len(x.store.messages) != 0 || strings.Contains(out, "accepted") {
			t.Error(broken, code, out)
		}
		x.store.broken = ""
		clear(x.s.inbox.retry) // 10 seconds later
		if code, out := send("a", pipelineOf(1, 31)); code != 202 {
			t.Error("later:", broken, code, out)
		}
	}
	x, o, send, _ := messageRig(t)
	o.Tokens = nil
	if code, out := send("a", pipelineOf(1, 31)); code != 503 || len(x.store.messages) != 0 {
		t.Error("no key:", code, out)
	}
	for _, broken := range []string{"WaitingMessages", "SetMessages", "Copies", "SetRun31", "Connections"} {
		x, o, send, log := messageRig(t)
		send("a", pipelineOf(1, 31))
		x.store.broken = broken
		x.s.onlyMessages(t.Context(), o, x.store.connections[0])
		if got := x.statuses(); strings.Contains(got, "done") || len(x.store.copies["1"]) != 0 || strings.Contains(log.String(), "canary") {
			t.Error(broken, got)
		}
		if (broken == "SetMessages" || broken == "WaitingMessages") && x.gitlab.Asked("") != 0 {
			t.Error("asked before the try was counted")
		}
	}
}

// A failure is tried again, later each time, and has an end.
func TestTriesOfAMessage(t *testing.T) {
	x, o, send, _ := messageRig(t)
	now := time.Now()
	x.s.cfg.Now = func() time.Time { return now }
	send("a", pipelineOf(1, 99)) // GitLab does not have it
	send("b", pipelineOf(1, 31))
	for n, wait := range []time.Duration{1, 2, 4, 8} {
		x.s.onlyMessages(t.Context(), o, x.store.connections[0])
		m := x.store.messages[0]
		if m.Status != store.MessageWaiting || m.Tries != n+1 || m.Next.Sub(exact(now)) != wait*time.Minute || !strings.Contains(m.Detail, "not") {
			t.Errorf("%+v", m)
		}
		asked := x.gitlab.Asked("")
		x.s.onlyMessages(t.Context(), o, x.store.connections[0])
		if x.gitlab.Asked("") != asked {
			t.Error("asked too early")
		}
		now = now.Add(wait * time.Minute)
	}
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	if got := x.statuses(); got != "a failed 5; b done 1; " {
		t.Error(got)
	}
}

// When GitLab refuses the token, one question is enough for all messages.
func TestMessagesWithABadToken(t *testing.T) {
	for name, change := range map[string]func(x *rig){
		"refused":   func(x *rig) { x.gitlab.Tokens = nil },
		"can write": func(x *rig) { x.gitlab.Scopes = []string{"api"} },
	} {
		x, o, send, _ := messageRig(t)
		change(x)
		send("a", pipelineOf(1, 31))
		send("b", pipelineOf(1, 32))
		x.s.onlyMessages(t.Context(), o, x.store.connections[0])
		if got := x.statuses(); got != "a waiting 1; b waiting 1; " || x.gitlab.Asked("/pipelines") != 0 || len(x.store.copies["1"]) != 0 {
			t.Error(name, got)
		}
	}
	x, o, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	send("b", pipelineOf(1, 32))
	x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/pipelines") {
			w.WriteHeader(401)
			return true
		}
		return false
	}
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	if n := x.gitlab.Asked("/pipelines"); n != 1 || x.statuses() != "a waiting 1; b waiting 1; " {
		t.Error("asked", n, x.statuses())
	}
}

type panicCopies struct{ *brokenStore }

func (panicCopies) Copies(context.Context, string, string, string, string, int) ([]store.Copy, error) {
	panic("canary")
}

func TestMistakeWithMessages(t *testing.T) {
	x, o, send, log := messageRig(t)
	send("a", pipelineOf(1, 31))
	o.Store = panicCopies{x.store}
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	if x.statuses() != "a waiting 1; " || !strings.Contains(log.String(), "mistake") || strings.Contains(log.String(), "canary") {
		t.Error(x.statuses(), log)
	}
}

// A copy handles the messages too, so they do not wait for its end.
func TestMessagesDuringACopy(t *testing.T) {
	x, o, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	x.s.syncOne(t.Context(), o, x.store.connections[0])
	saved := strings.Join(x.store.saved, " ")
	if x.statuses() != "a done 1; " || strings.Index(saved, "SetRun31") > strings.Index(saved, "SetCopies1") || !x.store.has("SetRun31") {
		t.Error(x.statuses(), saved)
	}
}

// Messages and a copy never ask at the same time, and copies do not use up the limit for messages.
func TestWhenToHandleMessages(t *testing.T) {
	q, now := newSyncs(), time.Now()
	if _, j := q.beginMessages(t.Context(), "org", "a", now); j != nil {
		t.Error("before the first copy")
	}
	_, a := q.begin(t.Context(), "org", "a", now)
	if _, j := q.beginMessages(t.Context(), "org", "a", now); j != nil {
		t.Error("during a copy")
	}
	q.end(a)
	_, a = q.beginMessages(t.Context(), "org", "a", now)
	if a == nil {
		t.Fatal("after a copy")
	}
	if _, j := q.begin(t.Context(), "org", "a", now.Add(time.Hour)); j != nil {
		t.Error("a copy during messages")
	}
	q.end(a)
	if _, a = q.begin(t.Context(), "org", "a", now.Add(time.Minute)); a != nil {
		t.Error("messages must not make a copy due")
	}
	for _, id := range []string{"b", "c", "d", "e"} {
		if _, j := q.begin(t.Context(), "org", id, now); j != nil && (id == "b" || id == "c") {
			q.end(j)
		}
	}
	for i, id := range []string{"a", "b", "c"} {
		if ctx, j := q.beginMessages(t.Context(), "org", id, now); (j != nil) != (i < syncsAtOnce) {
			t.Error(id, j)
		} else if id == "a" {
			q.forget("a")
			if ctx.Err() == nil {
				t.Error("disconnecting does not stop it")
			}
		}
	}
}

func TestLimitsOfMessages(t *testing.T) {
	b, now := newInbox(), time.Now()
	cut := 0
	enter := func(id string, at time.Duration) *reading { return b.enter(id, now.Add(at), func() { cut++ }) }
	first := enter("a", 0)
	for range messagesOfOne - 1 {
		enter("a", messageHurry/2)
	}
	if enter("a", messageHurry-1) != nil || cut != 0 {
		t.Error("one more, and nobody is slow")
	}
	if enter("a", messageHurry) == nil || cut != 1 || slices.Contains(b.open, first) || enter("a", messageHurry) != nil {
		t.Error("the slowest one must go:", cut)
	}
	for i := range messagesAtOnce - messagesOfOne {
		if enter(fmt.Sprint(i), messageHurry) == nil {
			t.Error(i)
		}
	}
	if last := enter("z", messageHurry); last != nil || len(b.open) != messagesAtOnce {
		t.Error("the whole server:", len(b.open))
	}
	last := enter("z", 2*messageHurry)
	if last == nil || cut != 2 || len(b.open) != messagesAtOnce {
		t.Error("the slowest one of all must go:", cut)
	}
	b.leave(last)
	if b.leave(first); len(b.open) != messagesAtOnce-1 {
		t.Error(len(b.open))
	}
	for i := range messagesPerMinute + 1 {
		if b.count("a", now) != (i < messagesPerMinute) {
			t.Error(i)
		}
	}
	if !b.count("1", now) || !b.count("a", now.Add(time.Minute)) || !b.count("a", now.Add(-time.Hour)) {
		t.Error("another connection or minute")
	}
	x, _, send, _ := messageRig(t)
	for range messagesOfOne {
		x.s.inbox.enter(messageConnection, time.Now().Add(time.Hour), func() {})
	}
	if code, out := send("a", pipelineOf(1, 31)); code != 429 || !strings.Contains(out, "TOO_MANY_MESSAGES") {
		t.Error(code, out)
	}
	x.s.inbox.open = nil
	x.s.inbox.sent[messageConnection] = &minute{began: time.Now(), count: messagesPerMinute}
	if code, out := send("a", pipelineOf(1, 31)); code != 429 || !strings.Contains(out, "TOO_MANY_MESSAGES") || len(x.store.messages) != 0 {
		t.Error(code, out)
	}
	clear(x.s.inbox.sent)
	large := `{"object_kind":"pipeline","object_attributes":{"id":31},"project":{"id":1},"x":"` + strings.Repeat("x", 200<<10) + `"}`
	if code, out := send("large", large); code != 202 {
		t.Error("200 KB:", code, out)
	}
	if code, out := send("huge", large+strings.Repeat(" ", maxMessage)); code != 413 {
		t.Error(code, out)
	}
	if len(x.s.inbox.open) != 0 {
		t.Error("a place is not free again")
	}
	if code, _ := x.do(asPerson, "POST", "/api/v1/integrations", strings.Repeat(" ", 100<<10), "Sec-Fetch-Site", "same-origin"); code != 413 {
		t.Error("the larger limit is only for messages:", code)
	}
}

// An invented ID costs no question to the database.
func TestInventedConnections(t *testing.T) {
	x, _, send, log := messageRig(t)
	send("a", pipelineOf(1, 31))
	x.store.broken = "Webhooks"
	secret := connector.NewMessageSecret().Reveal()
	for _, id := range []string{"con_00000000000000000000000000000002", "canary", "con_canary"} {
		r := httptest.NewRequest("POST", messagesPath+"gitlab/"+id, strings.NewReader("{}"))
		signMessage(r.Header, secret, "a", "{}")
		w := httptest.NewRecorder()
		x.s.ServeHTTP(w, r)
		if w.Code != 401 || !strings.Contains(w.Body.String(), "MESSAGE_REFUSED") {
			t.Error(id, w.Code, w.Body)
		}
	}
	if code, _ := x.do("nobody", "POST", messagesPath+"canary/"+messageConnection, ""); code != 404 {
		t.Error(code)
	}
	if len(x.s.inbox.sent) != 1 || strings.Contains(log.String(), "canary") {
		t.Error(len(x.s.inbox.sent), log)
	}
}

// The secret for messages and the token do not open in the place of the other one.
func TestSecretsHaveTheirPlace(t *testing.T) {
	x, o, _, _ := messageRig(t)
	c := x.store.connections[0]
	if _, err := o.Tokens.Open(o.place(c), x.store.hooks[c.ID].Secret); !errors.Is(err, connector.ErrSealed) {
		t.Error(err)
	}
	if _, err := o.Tokens.Open(o.hookPlace(c), c.Token); !errors.Is(err, connector.ErrSealed) {
		t.Error(err)
	}
}

func TestFailedChangesOfWebhooks(t *testing.T) {
	for _, r := range [][3]string{{"SetWebhook", "POST", "webhook"}, {"RemoveWebhook", "DELETE", "webhook"}, {"Messages", "GET", "messages"}, {"Connections", "GET", "messages"}} {
		for broken, want := range map[string]string{r[0]: "UNAVAILABLE", "unsure " + r[0]: "OUTCOME_UNKNOWN", "Member": "UNAVAILABLE"} {
			if r[1] == "GET" && strings.HasPrefix(broken, "unsure") {
				continue
			}
			x, _, _, _ := messageRig(t)
			x.store.broken = broken
			code, out := x.do(asPerson, r[1], "/api/v1/integrations/"+messageConnection+"/"+r[2], "", "Sec-Fetch-Site", "same-origin")
			if code != 503 || !strings.Contains(out, want) || strings.Contains(out, "whsec_") {
				t.Error(r, broken, code, out)
			}
		}
	}
	x, o, _, _ := messageRig(t)
	o.Tokens = nil
	if code, out := x.do(asPerson, "POST", "/api/v1/integrations/"+messageConnection+"/webhook", "", "Sec-Fetch-Site", "same-origin"); code != 409 || !strings.Contains(out, "NO_TOKEN_KEY") {
		t.Error(code, out)
	}
}

// While one organisation cannot be read, the messages of the others go on, and invented IDs do not ask the database each time.
func TestDamagedOrganisationAndMessages(t *testing.T) {
	x, o, send, _ := messageRig(t)
	other := &organisation{Organisation: o.Organisation, name: "other"}
	broken := &countingStore{brokenStore: &brokenStore{broken: "Webhooks"}}
	other.Store = broken
	x.s.organisations["other"], x.s.organisations["without a database"] = other, &organisation{}
	for range 3 {
		if code, out := x.do("nobody", "POST", messagesPath+"gitlab/con_00000000000000000000000000000002", "{}", "webhook-id", "a", "webhook-timestamp", fmt.Sprint(time.Now().Unix()), "webhook-signature", "v1,AA=="); code != 503 {
			t.Error("UCG does not know yet:", code, out)
		}
	}
	if broken.n != 1 {
		t.Error("asked", broken.n)
	}
	if code, out := send("a", pipelineOf(1, 31)); code != 202 {
		t.Error(code, out)
	}
	clear(x.s.inbox.retry)
	if send("c", pipelineOf(1, 31)); broken.n != 1 {
		t.Error("asked for a connection that is known")
	}
	broken.broken = ""
	for range 2 {
		if code, out := x.do("nobody", "POST", messagesPath+"gitlab/con_00000000000000000000000000000002", "{}", "webhook-id", "a", "webhook-timestamp", fmt.Sprint(time.Now().Unix()), "webhook-signature", "v1,AA=="); code != 401 {
			t.Error(code, out)
		}
	}
	clear(x.s.inbox.retry)
	send("b", pipelineOf(1, 31))
	x.do("nobody", "POST", messagesPath+"gitlab/con_00000000000000000000000000000002", "{}", "webhook-id", "a", "webhook-timestamp", fmt.Sprint(time.Now().Unix()), "webhook-signature", "v1,AA==")
	if broken.n != 2 {
		t.Error("asked", broken.n)
	}
}

type countingStore struct {
	*brokenStore
	n int
}

func (c *countingStore) Webhooks(ctx context.Context) (map[string]store.Webhook, error) {
	c.n++
	return c.brokenStore.Webhooks(ctx)
}

// A false message costs no question to the database, and a change of the secret is known at once.
func TestSecretInMemory(t *testing.T) {
	x, o, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	x.store.broken = "Webhooks"
	if code, out := send("b", pipelineOf(1, 31)); code != 202 {
		t.Error("asked again:", code, out)
	}
	x.s.inbox.changed(messageConnection)
	if code, _ := send("c", pipelineOf(1, 31)); code != 503 {
		t.Error("not forgotten:", code)
	}
	x.store.broken = ""
	// Somebody reads the old secret, and then it changes.
	o.Store = changingStore{x.store, x.s.inbox}
	if _, err := x.s.hook(t.Context(), o, connector.GitLab, messageConnection); err != nil || len(x.s.inbox.keys) != 0 {
		t.Error("an old secret stays:", err)
	}
	if _, err := x.s.hook(t.Context(), o, connector.GitHub, messageConnection); !errors.Is(err, store.ErrNotFound) {
		t.Error("another CI system:", err)
	}
	o.Store = x.store
	x.store.hooks = nil
	x.s.inbox.changed(messageConnection)
	if code, _ := send("d", pipelineOf(1, 31)); code != 401 {
		t.Error("removed:", code)
	}
}

type changingStore struct {
	*brokenStore
	b *inbox
}

func (c changingStore) Connections(ctx context.Context) ([]store.Connection, error) {
	c.b.changed(messageConnection)
	return c.brokenStore.Connections(ctx)
}

// Also "there is no secret" and "it does not open" cost only one question. A change ends both.
func TestUselessSecretInMemory(t *testing.T) {
	for want, change := range map[int]func(*rig, *organisation){
		401: func(x *rig, _ *organisation) { x.store.hooks = map[string]store.Webhook{} },
		503: func(_ *rig, o *organisation) { o.Tokens, _ = connector.NewBox(bytes.Repeat([]byte{7}, 32)) },
	} {
		x, o, send, log := messageRig(t)
		x.s.inbox.add(messageConnection, o)
		change(x, o)
		counting := &countingStore{brokenStore: x.store}
		o.Store = counting
		for range 3 {
			if code, out := send("a", pipelineOf(1, 31)); code != want {
				t.Error(want, code, out)
			}
		}
		if counting.n != 1 || strings.Count(log.String(), "does not open") != want/503 || strings.Count(log.String(), "level=ERROR") != want/503 {
			t.Error(want, "asked", counting.n, log)
		}
		v := x.s.showConnection(o, x.store.connections[0], known{hooks: map[string]store.Webhook{messageConnection: {Since: time.Now(), Secret: x.store.hooks[messageConnection].Secret}}})
		if !v.Messages.IsZero() {
			t.Error("shown as if messages worked")
		}
	}
}

// Somebody who caught one message cannot use up the limit with it.
func TestKnownMessagesDoNotCount(t *testing.T) {
	x, _, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	for range 5 {
		if code, out := send("a", pipelineOf(1, 31)); code != 202 || !strings.Contains(out, "known") {
			t.Error(code, out)
		}
	}
	m := x.s.inbox.sent[messageConnection]
	if m.count != 1 {
		t.Error("counted", m.count)
	}
	m.seen["old"], m.seen["new"] = time.Now().Add(-4*connector.MessageAge), time.Now().Add(-2*connector.MessageAge)
	m.began = time.Time{}
	if send("b", pipelineOf(1, 31)); len(m.seen) != 3 || m.seen["old"] != (time.Time{}) {
		t.Error(m.seen)
	}
}

// A message brings no more than a copy would.
func TestLimitsOfARunInAMessage(t *testing.T) {
	x, o, send, _ := messageRig(t)
	x.gitlab.Run("1", 33, "success", time.Now().Add(-31*24*time.Hour))
	many := x.gitlab.Jobs["32"][0]
	x.gitlab.Jobs["32"] = nil
	for i := range maxJobs + 1 {
		j := gitlabtest.Object{}
		for k, v := range many {
			j[k] = v
		}
		j["id"] = i + 1
		x.gitlab.Jobs["32"] = append(x.gitlab.Jobs["32"], j)
	}
	send("old", pipelineOf(1, 33))
	send("many", pipelineOf(1, 32))
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	if got := x.statuses(); got != "old ignored 1; many done 1; " || !strings.Contains(x.store.messages[1].Detail, "200 jobs") || x.store.has("SetRun33") {
		t.Error(got, x.store.messages)
	}
	x, o, send, _ = messageRig(t)
	o.Store = fullStore{x.store}
	send("a", pipelineOf(1, 31))
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	if got := x.statuses(); got != "a ignored 1; " {
		t.Error(got)
	}
	// Between two projects of a copy, only some.
	x, o, send, _ = messageRig(t)
	limited := &limitStore{brokenStore: x.store}
	o.Store = limited
	send("a", pipelineOf(1, 31))
	x.s.syncOne(t.Context(), o, x.store.connections[0])
	x.s.onlyMessages(t.Context(), o, x.store.connections[0])
	if fmt.Sprint(limited.asked) != fmt.Sprint([]int{messagesDuringACopy, messagesTogether}) {
		t.Error(limited.asked)
	}
}

type fullStore struct{ *brokenStore }

func (fullStore) SetRun(context.Context, string, time.Time, string, string, []store.Copy) error {
	return store.ErrTooLarge
}

type limitStore struct {
	*brokenStore
	asked []int
}

func (l *limitStore) WaitingMessages(ctx context.Context, id string, now time.Time, limit int) ([]store.Message, error) {
	l.asked = append(l.asked, limit)
	return l.brokenStore.WaitingMessages(ctx, id, now, limit)
}

func TestNoMessagesWithoutAConnector(t *testing.T) {
	x, _, _, _ := messageRig(t)
	x.store.connections[0].Kind = "jenkins"
	if code, out := x.do(asPerson, "POST", "/api/v1/integrations/"+messageConnection+"/webhook", "", "Sec-Fetch-Site", "same-origin"); code != 409 || !strings.Contains(out, "CONNECTION_CONFLICT") || x.store.has("SetWebhook") {
		t.Error(code, out)
	}
}

// Work that cannot begin reports it, so that the loop rests, and uses up no try.
func TestMessagesThatCannotBegin(t *testing.T) {
	x, o, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	for _, broken := range []string{"WaitingMessages", "SetMessages", "Connections"} {
		if x.store.broken = broken; x.s.onlyMessages(t.Context(), o, x.store.connections[0]) {
			t.Error(broken)
		}
	}
	x.store.broken = ""
	good := x.store.connections[0]
	x.store.connections[0].Address = "https://moved.example"
	if x.s.onlyMessages(t.Context(), o, good) || x.statuses() != "a waiting 0; " {
		t.Error("another address:", x.statuses())
	}
	x.store.connections[0] = good
	x.store.messages = append(x.store.messages, store.Message{ID: "ended", Repository: "1", Run: "32", Status: store.MessageWaiting, Tries: messageTries})
	if !x.s.onlyMessages(t.Context(), o, good) || x.statuses() != "a done 1; ended failed 5; " || x.gitlab.Asked("/pipelines/32") != 0 {
		t.Error(x.statuses())
	}
}

// "Too many requests" from the CI system stops the work for a minute, also for new messages.
func TestMessagesRestWhenTheCISystemIsBusy(t *testing.T) {
	x, o, send, _ := messageRig(t)
	send("a", pipelineOf(1, 31))
	busy := false
	x.gitlab.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if !busy || !strings.Contains(r.URL.Path, "/pipelines/") {
			return false
		}
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(429)
		return true
	}
	busy = true
	if x.s.onlyMessages(t.Context(), o, x.store.connections[0]) {
		t.Error("goes on")
	}
	busy = false
	x.store.messages[0].Next = time.Time{}
	if !x.s.onlyMessages(t.Context(), o, x.store.connections[0]) || x.statuses() != "a done 2; " {
		t.Error(x.statuses())
	}
}
