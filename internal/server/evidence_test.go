//go:build unix

package server

import (
	"crypto/ed25519"
	"testing"
	"time"

	"guardian/internal/evidence"
	"guardian/internal/policyfile"
)

// Evidence needs a key that the audit record knows, and it is not accepted when it cannot be saved.
func TestEvidenceNeedsTheRecord(t *testing.T) {
	x := newRig(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	x.s.organisations["org"].Rules.EvidenceKeys = map[string]policyfile.EvidenceKey{"scan": {Signer: "independent", Projects: []string{"pay"}, Checks: []string{"secrets"}, Key: pub, ID: "k"}}
	st, err := evidence.Statement(evidence.Result{Check: "secrets", Tool: evidence.Tool{Name: "a", Version: "1"}, Status: "passed", Finished: time.Now()}, []string{digest})
	if err != nil {
		t.Fatal(err)
	}
	e, err := evidence.Seal(st, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		broken string
		code   int
		saved  bool
	}{{"RecordKey", 503, false}, {"AddEvidence", 503, false}, {"", 201, true}} {
		x.store.saved, x.store.broken = nil, c.broken
		x.s.recorded.Clear()
		if code, out := x.do(asPipeline, "POST", evidencePath, `{"project":"pay","evidence":`+string(e)+`}`); code != c.code || x.store.has("AddEvidence") != c.saved {
			t.Error(c.broken, code, out, x.store.saved)
		}
	}
}
