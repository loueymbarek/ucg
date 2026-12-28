//go:build unix

package lab

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/store/storetest"
)

// connections allows or refuses connections to the lab's database, and ends the open ones.
func connections(t *testing.T, l *Lab, allow string) {
	t.Helper()
	u, err := url.Parse(l.Database.Admin)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(u.Path, "/")
	for _, q := range []string{"alter database " + name + " allow_connections " + allow, "select pg_terminate_backend(pid, 5000) from pg_stat_activity where datname = '" + name + "'"} {
		if err := storetest.Exec(os.Getenv(storetest.Variable), q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLostDatabase(t *testing.T) {
	l, art := build(t)
	waiting, code, err := l.Ask("production", art, map[string]string{"replicas": "1"})
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	connections(t, l, "false")
	if _, code, err := l.Ask("production", art, nil); err != nil || code != 503 {
		t.Fatal("request without a database:", code, err)
	}
	if code, err := l.Call("GET", "/api/v1/release-requests/"+waiting.ID, l.Key, nil, nil); err != nil || code != 503 {
		t.Fatal("status without a database:", code, err)
	}
	if g, _, err := l.Client.Grants(ctx, l.Gateway.Ledger()); err == nil || len(g) != 0 {
		t.Fatal("grants without a database:", g)
	}
	deployments(t, l, 0)

	connections(t, l, "true")
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	if r, err := l.Status(waiting.ID); err != nil || r.Status != "succeeded" {
		t.Fatal(r.Status, err)
	}
	deployments(t, l, 1)
}

// The gateway deploys, but its report cannot be saved. It must report later and not deploy again.
func TestDatabaseLostDuringDeployment(t *testing.T) {
	l, art := build(t)
	release(t, l, "production", art, "succeeded") // the server knows the gateway now
	g := grants(t, l, art)
	var id struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(g.Payload, &id); err != nil {
		t.Fatal(err)
	}
	connections(t, l, "false")
	if o := l.Gateway.Process(ctx, g, l.Signed["lab-org"]); o.Refused != nil {
		t.Fatal(o.Refused)
	}
	if err := l.Gateway.Once(ctx, l.Client); err == nil {
		t.Fatal("no error without a database")
	}
	connections(t, l, "true")
	for range 2 {
		if err := l.Gateway.Once(ctx, l.Client); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := l.Status(id.RequestID); err != nil || r.Status != "succeeded" {
		t.Fatal(r.Status, err)
	}
	deployments(t, l, 2)
}

// The database hangs, and pipelines give up. Their requests must not be
// authorized later, when nobody expects a deployment any more.
func TestAbandonedRequests(t *testing.T) {
	l, art := build(t)
	c, err := pgx.Connect(ctx, l.Database.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, "begin; lock table ucg.releases"); err != nil {
		t.Fatal(err)
	}
	body := `{"project":"payments","environment":"production","artifact":"` + art + `"}`
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			gone, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(gone, "POST", l.Web.URL+"/api/v1/release-requests", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+l.Key)
			if res, err := l.Web.Client().Do(req); err == nil {
				res.Body.Close()
				t.Error("an answer from a hanging database:", res.Status)
			}
		})
	}
	wg.Wait()
	time.Sleep(300 * time.Millisecond) // a busy computer needs a moment to tell the server that they left
	if _, err := c.Exec(ctx, "commit"); err != nil {
		t.Fatal(err)
	}
	if _, code, err := l.Ask("production", art, nil); err != nil || code != 201 {
		t.Fatal(code, err)
	}
	var n int
	if err := c.QueryRow(ctx, "select count(*) from ucg.releases").Scan(&n); err != nil || n > 2 {
		t.Fatal(n, "releases; at most the one in progress and the last one are expected", err)
	}
}

// post sends a release request with a pipeline key and an idempotency key,
// and returns code and body.
func post(t *testing.T, l *Lab, key, idem, body string) (int, string) {
	req, err := http.NewRequest("POST", l.Web.URL+"/api/v1/release-requests", strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Idempotency-Key", idem)
	res, err := l.Web.Client().Do(req)
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestIdenticalRequestsAtOnce(t *testing.T) {
	l, art := build(t)
	body := `{"project":"payments","environment":"production","artifact":"` + art + `","params":{"replicas":"1"}}`
	var wg sync.WaitGroup
	codes := make([]int, 20)
	for i := range codes {
		wg.Go(func() { codes[i], _ = post(t, l, l.Key, "job-1", body) })
	}
	wg.Wait()
	made := 0
	for _, c := range codes {
		if c == 201 {
			made++
		} else if c != 200 {
			t.Error("status code", c)
		}
	}
	if made != 1 {
		t.Error(made, "releases")
	}
	// The key is still known after a restart, also for a different request.
	l.StopServer()
	if err := l.StartServer(); err != nil {
		t.Fatal(err)
	}
	if c, _ := post(t, l, l.Key, "job-1", body); c != 200 {
		t.Error("repeated after a restart:", c)
	}
	if c, b := post(t, l, l.Key, "job-1", strings.Replace(body, `"1"`, `"2"`, 1)); c != 409 {
		t.Error("different request with the same key:", c, b)
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	deployments(t, l, 1)
}

// Text that PostgreSQL cannot store must be a clear refusal, not an outage.
func TestTextTheDatabaseCannotStore(t *testing.T) {
	l, art := build(t)
	body := `{"project":"payments","environment":"production","artifact":"` + art + `","params":{"replicas":"\u0000"}}`
	if c, b := post(t, l, l.Key, "job-\xff", body); c != 400 {
		t.Error("idempotency key:", c, b)
	}
	if c, err := l.Call("GET", "/api/v1/release-requests/%00%ff", l.Key, nil, nil); err != nil || c != 404 {
		t.Error("identifier:", c, err)
	}
	if c, b := post(t, l, l.Key, "job-1", body); c != 201 {
		t.Error("parameter:", c, b)
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil { // refused by the gateway's own list, and reported
		t.Error(err)
	}
	deployments(t, l, 0)
	release(t, l, "production", art, "succeeded")
}
