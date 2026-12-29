package policyfile

import (
	"testing"
	"time"
)

func TestKeepConnections(t *testing.T) {
	doc := func(more string) []byte {
		return []byte(`{` + more + `"environments":{"production":{"gateway":"gw","projects":["pay"],"min_level":1,"mode":"enforce"}}}`)
	}
	for more, days := range map[string]int{"": 90, `"keep_removed_connections_days":1,`: 1, `"keep_removed_connections_days":3650,`: 3650} {
		if r, err := Load(doc(more)); err != nil || r.KeepConnections() != time.Duration(days)*24*time.Hour {
			t.Error(more, err)
		}
	}
	for _, bad := range []string{"0", "-1", "3651", `"90"`, "1.5"} {
		if _, err := Load(doc(`"keep_removed_connections_days":` + bad + `,`)); err == nil {
			t.Error("accepted:", bad)
		}
	}
}
