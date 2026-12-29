//go:build unix

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/internal/grant"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

// A server that an attacker controls writes what it wants into the audit record.
// "policy show" must not send control characters from there to the terminal: they
// can hide or change what the administrator reads before signing it again.
func TestAttackShownPolicyIsHarmless(t *testing.T) {
	ctx := context.Background()
	db, err := storetest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Remove)
	dir, _, _ := install(t)
	config := filepath.Join(dir, "server", "server.json")
	settings(t, config, map[string]any{"database": db.Server})
	if err := run([]string{"migrate", "-config", config, "-owner", db.Owner}); err != nil {
		t.Fatal(err)
	}
	records, err := store.Open(ctx, db.Server)
	if err != nil {
		t.Fatal(err)
	}
	defer records.Close()
	o, err := records.Organisation(ctx, "my-organisation")
	if err != nil {
		t.Fatal(err)
	}
	// Not signed by anybody: "policy show" does not check that.
	payload, _ := json.Marshal(map[string]any{"schema_version": 1, "organisation": "my-organisation",
		"signed_at": time.Now(), "expires_at": time.Now().Add(time.Hour), "policy": "harmless\x1b[2J\x1b]0;title\a\rhidden \u202e\u009b2K\nsecond line\n"})
	file, _ := json.Marshal(grant.Envelope{PayloadType: "application/vnd.ucg.policy.v1+json", Payload: payload, KeyID: "k", Signature: []byte("x")})
	if err := o.SetPolicy(ctx, store.Policy{Version: "sha256:bad", Content: "c", Signer: "k", SignedAt: time.Now(), Expires: time.Now().Add(time.Hour), File: file}); err != nil {
		t.Fatal(err)
	}
	text := shown(t, "policy", "show", "-config", config, "-version", "sha256:bad")
	if !strings.Contains(text, "second line") {
		t.Fatalf("%q", text)
	}
	if strings.ContainsAny(text, "\x1b\a\r\u202e\u009b") {
		t.Errorf("control characters on the terminal: %q", text)
	}
}
