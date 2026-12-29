package policyfile

import (
	"fmt"
	"testing"
)

func TestApprovalSettings(t *testing.T) {
	doc := func(more string) []byte {
		return fmt.Appendf(nil, `{"environments":{"production":{"gateway":"g","projects":["a"],"min_level":1,"mode":"enforce"%s}}}`, more)
	}
	for more, want := range map[string][2]int{"": {0, 0}, `,"approvals":0`: {0, 0}, `,"approvals":1`: {1, 60}, `,"approvals":2,"approval_minutes":1`: {2, 1}, `,"approvals":2,"approval_minutes":1440`: {2, 1440}} {
		r, err := Load(doc(more))
		if err != nil {
			t.Error(more, err)
			continue
		}
		if e := r.Environments["production"]; e.Approvals != want[0] || e.ApprovalMinutes != want[1] {
			t.Error(more, e)
		}
	}
	for _, more := range []string{`,"approvals":-1`, `,"approvals":3`, `,"approvals":"1"`, `,"approvals":1.5`, `,"approval_minutes":5`, `,"approvals":0,"approval_minutes":5`, `,"approvals":1,"approval_minutes":-1`, `,"approvals":1,"approval_minutes":1441`} {
		if _, err := Load(doc(more)); err == nil {
			t.Error("accepted:", more)
		}
	}
}
