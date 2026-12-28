//go:build unix

package lab

// Attacks on the rules for releases that wait (ADR-0030).

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"guardian/internal/gateway"
)

// Many requests of one key arrive at the same moment. No more than 20 may get in.
// A repeat of an accepted job is still answered, and adds nothing.
func TestAttack0030LimitHoldsForParallelRequests(t *testing.T) {
	l, art := build(t)
	body := `{"project":"payments","environment":"production","artifact":"` + art + `","params":{"replicas":"1"}}`
	ask := func() map[int][]string {
		var wg sync.WaitGroup
		var mu sync.Mutex
		got := map[int][]string{}
		for i := range 40 {
			wg.Go(func() {
				job := fmt.Sprint("job-", i)
				code, _ := post(t, l, l.Key, job, body)
				mu.Lock()
				defer mu.Unlock()
				got[code] = append(got[code], job)
			})
		}
		wg.Wait()
		return got
	}
	first := ask()
	if len(first[201]) != 20 || len(first[429]) != 20 {
		t.Fatal("accepted", len(first[201]), "refused", len(first[429]))
	}
	again := ask()
	if len(again[200]) != 20 || len(again[429]) != 20 {
		t.Error("after repeating every job: repeated", len(again[200]), "refused", len(again[429]), "new", len(again[201]))
	}
}

// A gateway sends 60 invented refusals, and then shows an old ledger. The server
// must still answer 409, and the audit record must say that the ledger went back.
func TestAttack0030RollbackIsRecordedAfterManyRefusals(t *testing.T) {
	l, art := build(t)
	release(t, l, "production", art, "succeeded")
	if err := l.Gateway.Once(ctx, l.Client); err != nil { // the server sees the newest position
		t.Fatal(err)
	}
	for i := range 60 {
		if err := l.Client.Report(ctx, "", "", gateway.Refused, fmt.Sprint("noise ", i)); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest("GET", l.Web.URL+"/api/v1/gateways/gw-a/grants", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, head := l.Gateway.Ledger().Position()
	req.Header.Set("UCG-Ledger-Epoch", l.Gateway.Ledger().Epoch())
	req.Header.Set("UCG-Ledger-Seq", "0")
	req.Header.Set("UCG-Ledger-Head", head)
	res, err := l.Client.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 409 {
		t.Fatal("an old ledger was answered with", res.StatusCode)
	}
	list := audit(t, l, "lab-org", "")
	for _, e := range list {
		if strings.Contains(e.Detail, "the ledger went back in time") {
			return
		}
	}
	last := list[len(list)-1]
	t.Errorf("the rollback is not in the audit record; it ends with %q by %q", last.Action, last.Actor)
}
