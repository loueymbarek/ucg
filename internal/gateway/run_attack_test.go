//go:build unix

package gateway

import (
	"context"
	"log/slog"
	"testing"

	"guardian/internal/ledger"
)

// A command that ends, but leaves a child that works past the time limit, is
// stopped. Its result is not known, whatever code the command ended with.
func TestAttackStoppedChildIsUnknown(t *testing.T) {
	g := &Gateway{log: slog.New(slog.DiscardHandler)}
	for _, script := range []string{"sleep 3 & exit 0", "sleep 3 & exit 1"} {
		state, reason := g.run(context.Background(), &Command{TimeoutSeconds: 1}, []string{"/bin/sh", "-c", script}, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, nil)
		if state != ledger.Unknown {
			t.Error(script, state, reason)
		}
	}
}
