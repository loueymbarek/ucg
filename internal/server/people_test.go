//go:build unix

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"guardian/internal/signin"
)

func TestFlows(t *testing.T) {
	a, err := newFlows()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newFlows()
	now := time.Now().UTC()
	f := flow{Flow: signin.Flow{State: "s", Nonce: "n", Verifier: "secret-verifier"}, Organisation: "org", Began: now}
	sealed, err := a.seal(f)
	if err != nil || strings.Contains(sealed, "secret") {
		t.Fatal(sealed, err)
	}
	if got, ok := a.open(sealed, now); !ok || got != f {
		t.Fatal(got, ok)
	}
	for name, at := range map[string]time.Time{"too late": now.Add(flowLife), "before it began": now.Add(-time.Second)} {
		if _, ok := a.open(sealed, at); ok {
			t.Error(name)
		}
	}
	if _, ok := b.open(sealed, now); ok {
		t.Error("the key of another server")
	}
	for i := range sealed {
		c := byte('A')
		if sealed[i] == c {
			c = 'B'
		}
		if got, ok := a.open(sealed[:i]+string(c)+sealed[i+1:], now); ok && got != f {
			t.Fatal("changed at", i)
		}
	}
	if !a.once(f, now) || a.once(f, now) {
		t.Error("an answer works twice")
	}
	// When the memory is full, nobody can use an answer twice, and old ones make room.
	for i := range maxFlows {
		a.once(flow{Flow: signin.Flow{State: fmt.Sprint(i)}, Organisation: "org", Began: now.Add(time.Second)}, now)
	}
	n := flow{Flow: signin.Flow{State: "new"}, Organisation: "org", Began: now}
	if a.once(n, now) || a.once(f, now) || len(a.used["org"]) > maxFlows {
		t.Error("full:", len(a.used["org"]))
	}
	if !a.once(flow{Flow: signin.Flow{State: "new"}, Organisation: "other", Began: now}, now) {
		t.Error("one organisation blocks another")
	}
	if !a.once(n, now.Add(flowLife)) {
		t.Error("the first answer is old, but made no room")
	}
}
