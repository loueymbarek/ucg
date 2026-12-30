package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"guardian/internal/roles"
	"guardian/internal/store/storetest"
)

func hook(connection string, since time.Time) Webhook {
	return Webhook{Connection: connection, Since: since, Secret: []byte("sealed-hook-" + connection)}
}

func message(id string, at time.Time) Message {
	return Message{ID: id, Received: exact(at), Sent: exact(at), Kind: "pipeline", Repository: "1", Run: "31", Status: MessageWaiting}
}

func messageIDs(list []Message, err error) string {
	all := []string{}
	for _, m := range list {
		all = append(all, m.ID)
	}
	if err != nil {
		all = append(all, err.Error())
	}
	return strings.Join(all, " ")
}

func TestWebhookSecrets(t *testing.T) {
	db, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, o.SetWebhook(ctx, by("o1"), hook("c1", now)))
	second := hook("c1", now.Add(time.Minute))
	second.Secret = []byte("second")
	must(t, o.SetWebhook(ctx, by("o1"), second))
	for name, err := range map[string]error{
		"nobody": o.SetWebhook(ctx, by("nobody"), second), "remove": o.RemoveWebhook(ctx, by("nobody"), "c1"),
	} {
		if !errors.Is(err, ErrNotAllowed) {
			t.Error(name, err)
		}
	}
	if err := o.SetWebhook(ctx, by("o1"), hook("none", now)); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	must(t, o.Close())
	o = open(t, db)
	all, err := o.Webhooks(ctx)
	if err != nil || len(all) != 1 || string(all["c1"].Secret) != "second" || !all["c1"].Since.Equal(exact(second.Since)) {
		t.Error(all, err)
	}
	must(t, o.RemoveWebhook(ctx, by("o1"), "c1"))
	if err := o.RemoveWebhook(ctx, by("o1"), "c1"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	must(t, o.SetWebhook(ctx, by("o1"), second))
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", now)) // takes the secret away too
	if all, err := o.Webhooks(ctx); err != nil || len(all) != 0 {
		t.Error(all, err)
	}
	if err := o.SetWebhook(ctx, by("o1"), second); !errors.Is(err, ErrNotFound) {
		t.Error("removed:", err)
	}
	events, _, err := o.Events(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(events)
	if text := string(b); strings.Count(text, "secret for messages made") != 3 || strings.Count(text, "secret for messages removed") != 1 || strings.Contains(text, "second\"") {
		t.Error(text)
	}
	must(t, o.Close())
	open(t, db)
}

func TestChangedWebhookSecrets(t *testing.T) {
	for _, change := range []string{
		"update ucg.webhook_secrets set secret = 'other'",
		"update ucg.webhook_secrets set since = now()",
		"update ucg.webhook_secrets set connection = 'c2'",
		"delete from ucg.webhook_secrets",
		"insert into ucg.webhook_secrets (tenant_id, connection, since, secret) values ('org-a', 'c2', now(), 'x')",
	} {
		db, o := withOwner(t)
		must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
		must(t, o.SetWebhook(ctx, by("o1"), hook("c1", now)))
		must(t, storetest.Exec(db.Admin, change))
		if all, err := o.Webhooks(ctx); !errors.Is(err, ErrCorrupt) || all != nil {
			t.Error("while it runs:", change, err)
		}
		must(t, o.Close())
		if _, err := start(db); !errors.Is(err, ErrCorrupt) {
			t.Error("at the start:", change, err)
		}
	}
}

func TestPossibleWebhook(t *testing.T) {
	gone := sampleConnection("c2")
	gone.Removed = now
	set, removed := *hook("c1", now).change(by("o1")), webhookChange{Webhook: Webhook{Connection: "c1"}}
	other, noTime := set, set
	other.Connection, noTime.Since = "c2", time.Time{}
	for _, x := range []struct {
		kind  string
		w     *webhookChange
		there bool
		ok    bool
	}{
		{"webhook_secret_set", &set, false, true}, {"webhook_secret_set", &set, true, true}, {"webhook_secret_removed", &removed, true, true},
		{"webhook_secret_set", nil, false, false}, {"webhook_secret_removed", nil, true, false}, {"webhook_secret_removed", &removed, false, false},
		{"webhook_secret_removed", &set, true, false}, {"webhook_secret_set", &removed, true, false}, {"webhook_secret_set", &other, false, false}, {"webhook_secret_set", &noTime, false, false}, {"webhook_secret_set", &webhookChange{Webhook: Webhook{Connection: "c1", Since: now}}, false, false},
		{"webhook_secret_set", &webhookChange{Webhook: Webhook{Connection: "none", Since: now}, Secret: "x"}, false, false},
	} {
		a := newAdmin()
		a.connections["c1"], a.connections["c2"] = *sampleConnection("c1").change(By{}), *gone.change(By{})
		if x.there {
			a.webhooks["c1"] = set
		}
		if a.note(event{Type: x.kind, Webhook: x.w}, now) != x.ok {
			t.Errorf("%+v", x)
		}
	}
}

// AT-002: a message counts once, also after a new start, and only with the secret in use.
func TestMessages(t *testing.T) {
	db, o := withOwner(t)
	since := exact(now)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c2")))
	add := func(c, id string, at time.Time, want bool) {
		t.Helper()
		if fresh, err := o.AddMessage(ctx, c, since, message(id, at)); err != nil || fresh != want {
			t.Error(c, id, fresh, err)
		}
	}
	if fresh, err := o.AddMessage(ctx, "c1", since, message("a", now)); fresh || !errors.Is(err, ErrNotFound) {
		t.Error("no secret:", err)
	}
	if fresh, err := o.AddMessage(ctx, "c1", time.Time{}, message("a", now)); fresh || !errors.Is(err, ErrNotFound) {
		t.Error("no secret and no time:", err)
	}
	for _, c := range []string{"c1", "c2"} {
		must(t, o.SetWebhook(ctx, by("o1"), hook(c, now)))
	}
	add("c1", "a", now, true)
	add("c1", "a", now.Add(time.Minute), false)
	add("c2", "a", now, true) // another connection has its own IDs
	add("c1", "b", now, true)
	add("c1", "c", now.Add(time.Minute), true)
	must(t, o.Close())
	o = open(t, db)
	add("c1", "a", now.Add(time.Minute), false)
	for before, want := range map[string]string{"": "c b", "c": "b a", "b": "a", "a": "", "none": ""} {
		if got := messageIDs(o.Messages(ctx, "c1", before, 2)); got != want {
			t.Errorf("before %q: %s", before, got)
		}
	}
	if got := messageIDs(o.WaitingMessages(ctx, "c1", now, 10)); got != "a b" {
		t.Error(got)
	}
	if got := messageIDs(o.WaitingMessages(ctx, "c1", now.Add(time.Hour), 1)); got != "a" {
		t.Error(got)
	}
	a, b := message("a", now), message("b", now)
	a.Status, a.Tries, a.Detail = MessageDone, 1, "d"
	b.Tries, b.Next = 1, exact(now.Add(2*time.Hour))
	must(t, o.SetMessages(ctx, "c1", since, []Message{a, b}))
	a.Status = MessageFailed
	must(t, o.SetMessages(ctx, "c1", since, []Message{a})) // it has ended already
	if got := messageIDs(o.WaitingMessages(ctx, "c1", now.Add(time.Hour), 10)); got != "c" {
		t.Error(got)
	}
	list, err := o.Messages(ctx, "c1", "", 10)
	if err != nil || len(list) != 3 || list[1] != b || list[2].Status != MessageDone || list[2].Detail != "d" || list[2].Tries != 1 || !list[2].Next.IsZero() {
		t.Error(list, err)
	}
	if all, err := o.ConnectionsWithMessages(ctx, now); err != nil || len(all) != 1 || !all["c2"] {
		t.Error(all, err)
	}
	if err := o.SetMessages(ctx, "c1", since.Add(time.Second), []Message{b}); !errors.Is(err, ErrNotFound) {
		t.Error("another token:", err)
	}
	if fresh, err := o.AddMessage(ctx, "c1", since.Add(time.Second), message("d", now)); fresh || !errors.Is(err, ErrNotFound) {
		t.Error("another secret:", err)
	}
	add("c1", "e", now.Add(keepMessages+time.Second), true)
	if got := messageIDs(o.Messages(ctx, "c1", "", 10)); got != "e c" {
		t.Error("old ones must go:", got)
	}
	if got := messageIDs(o.Messages(ctx, "c2", "", 10)); got != "a" {
		t.Error("of another connection:", got)
	}
	must(t, o.RemoveConnection(ctx, by("o1"), "c1", now))
	if fresh, err := o.AddMessage(ctx, "c1", since, message("f", now)); fresh || !errors.Is(err, ErrNotFound) {
		t.Error("removed:", err)
	}
	if n, err := o.DeleteConnections(ctx, now.Add(time.Hour)); err != nil || n != 1 {
		t.Error(n, err)
	}
	if left, err := storetest.Text(db.Admin, "select string_agg(connection || id, ' ') from ucg.messages"); err != nil || left != "c2a" {
		t.Error(left, err)
	}
}

func TestMessagesHaveALimit(t *testing.T) {
	db, o := withOwner(t)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, o.SetWebhook(ctx, by("o1"), hook("c1", now)))
	must(t, storetest.Exec(db.Admin, fmt.Sprintf(`insert into ucg.messages (tenant_id, connection, id, received, sent, kind, repository, run, status, tries, next, detail)
		select 'org-a', 'c1', 'old' || n, timestamptz '%s' - n * interval '1 second', now(), 'pipeline', '1', '1', 'done', 0, now(), '' from generate_series(1, %d) n`, now.UTC().Format(time.RFC3339), maxMessages+10)))
	if _, err := o.AddMessage(ctx, "c1", exact(now), message("new", now)); err != nil {
		t.Fatal(err)
	}
	if n, err := storetest.Text(db.Admin, "select count(*) || ' ' || count(*) filter (where id in ('new', 'old1')) from ucg.messages"); err != nil || n != fmt.Sprint(maxMessages, " 2") {
		t.Error(n, err)
	}
}

func TestSetRun(t *testing.T) {
	_, o := withOwner(t)
	since := exact(now)
	must(t, o.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, o.SetCopies(ctx, "c1", since, "1", append(copies("run", 5, 6), copies("jobs", 5, 6)...)))
	fresh := []Copy{{"run", "5", json.RawMessage(`{"id": 50}`)}, {"jobs", "5", json.RawMessage(`[]`)}}
	must(t, o.SetRun(ctx, "c1", since, "1", "5", fresh))
	must(t, o.SetRun(ctx, "c1", since, "1", "7", []Copy{{"run", "7", json.RawMessage(`{}`)}}))
	list, err := o.Copies(ctx, "c1", "1", "", "", 0)
	text := ""
	for _, c := range list {
		text += c.Kind + c.ID + string(c.Data) + " "
	}
	for _, want := range []string{`run5{"id": 50}`, "jobs5[]", `run6{"id": 6}`, `jobs6{"id": 6}`, "run7{}"} {
		if err != nil || len(list) != 5 || !strings.Contains(text, want) {
			t.Error(want, text, err)
		}
	}
	if err := o.SetRun(ctx, "c1", since.Add(1), "1", "5", fresh); err != nil && !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := o.SetRun(ctx, "c1", since.Add(time.Hour), "1", "5", fresh); !errors.Is(err, ErrNotFound) {
		t.Error("another token:", err)
	}
	if err := o.SetRun(ctx, "c1", since, "1", "5", []Copy{{"run", "5", json.RawMessage(`"` + strings.Repeat("x", MaxCopies/8) + `"`)}}); !errors.Is(err, ErrTooLarge) {
		t.Error(err)
	}
	// All runs of one project together have a limit, too.
	big, saved := json.RawMessage(`"`+strings.Repeat("x", MaxCopies/8-10)+`"`), 0
	for i := range 20 {
		err := o.SetRun(ctx, "c1", since, "2", fmt.Sprint(i+1), []Copy{{"run", fmt.Sprint(i + 1), big}})
		if err == nil {
			saved++
		} else if !errors.Is(err, ErrTooLarge) {
			t.Fatal(err)
		}
	}
	if list, err := o.Copies(ctx, "c1", "2", "", "", 0); err != nil || saved != 10 || len(list) != saved {
		t.Error(saved, len(list), err)
	}
	must(t, o.SetRun(ctx, "c1", since, "3", "1", fresh)) // another project
}

// AT-001 for messages and their secrets.
func TestMessagesOfTwoOrganisations(t *testing.T) {
	db, a, b := two(t)
	for _, o := range []*Organisation{a, b} {
		must(t, o.SetMember(ctx, admin1, member("o1", roles.TenantOwner)))
	}
	must(t, a.AddConnection(ctx, by("o1"), sampleConnection("c1")))
	must(t, a.SetWebhook(ctx, by("o1"), hook("c1", now)))
	if _, err := a.AddMessage(ctx, "c1", exact(now), message("m", now)); err != nil {
		t.Fatal(err)
	}
	if err := b.SetWebhook(ctx, by("o1"), hook("c1", now)); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if fresh, err := b.AddMessage(ctx, "c1", exact(now), message("n", now)); fresh || !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if all, err := b.Webhooks(ctx); err != nil || len(all) != 0 {
		t.Error(all, err)
	}
	if got := messageIDs(b.Messages(ctx, "c1", "", 10)); got != "" {
		t.Error(got)
	}
	must(t, a.Close())
	c := connectAs(t, db.Server)
	for _, q := range []string{"update webhook_secrets set secret = 'x'", "update messages set run = '9'", "update messages set id = 'x'", "truncate messages",
		"insert into webhook_secrets (tenant_id, connection, since, secret) values ('org-a', 'c9', now(), 'x')"} {
		tx, err := c.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, setTenant, "org-b")
		must(t, err)
		if _, err := tx.Exec(ctx, q); err == nil {
			t.Error("the server's user can:", q)
		}
		must(t, tx.Rollback(ctx))
	}
}
