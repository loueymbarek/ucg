package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func setup(t *testing.T) (Grant, ed25519.PrivateKey, Expected, time.Time) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	g := Grant{SchemaVersion: 1, ID: "gr_1", Nonce: "n", Organisation: "org", Project: "payments", RequestID: "rel_1", PipelineKeyID: "k",
		Artifact: "reg.tn/app@" + digest, Digest: digest, Environment: "production", Operation: OperationDeploy, GatewayID: "gw", GatewayEpoch: "ep_1",
		PolicyVersion: "p", Level: 1, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(MaxLifetime)}
	return g, key, Expected{Keys: map[string]ed25519.PublicKey{KeyID(pub): pub}, Organisation: "org", GatewayID: "gw", Epoch: "ep_1"}, now
}

func TestVerifyAcceptsGoodGrant(t *testing.T) {
	g, key, want, now := setup(t)
	e, err := Sign(g, key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e) // as it travels
	var got Envelope
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(got, want, now); err != nil || v.ID != g.ID {
		t.Fatal(v, err)
	}
}

// AT-009: any changed byte breaks the grant.
func TestEveryChangedByteIsRefused(t *testing.T) {
	g, key, want, now := setup(t)
	e, _ := Sign(g, key)
	for i := range e.Payload {
		bad := e
		bad.Payload = append([]byte(nil), e.Payload...)
		bad.Payload[i] ^= 1
		if _, err := Verify(bad, want, now); !errors.Is(err, ErrSignature) {
			t.Fatalf("byte %d changed: %v", i, err)
		}
	}
	for i := range e.Signature {
		bad := e
		bad.Signature = append([]byte(nil), e.Signature...)
		bad.Signature[i] ^= 1
		if _, err := Verify(bad, want, now); !errors.Is(err, ErrSignature) {
			t.Fatalf("signature byte %d changed: %v", i, err)
		}
	}
}

// Even a correctly signed grant is refused when it is not meant for this use.
func TestSignedButWrong(t *testing.T) {
	cases := map[string]struct {
		change func(*Grant)
		want   error
	}{
		"other gateway":      {func(g *Grant) { g.GatewayID = "gw-b" }, ErrGateway},
		"earlier epoch":      {func(g *Grant) { g.GatewayEpoch = "ep_0" }, ErrEpoch},
		"no epoch":           {func(g *Grant) { g.GatewayEpoch = "" }, ErrEpoch},
		"other organisation": {func(g *Grant) { g.Organisation = "x" }, ErrContent},
		"other operation":    {func(g *Grant) { g.Operation = "delete" }, ErrContent},
		"digest mismatch":    {func(g *Grant) { g.Digest = strings.Replace(digest, "e3", "aa", 1) }, ErrContent},
		"tag":                {func(g *Grant) { g.Artifact = "reg.tn/app:latest" }, ErrContent},
		"long life":          {func(g *Grant) { g.ExpiresAt = g.ExpiresAt.Add(time.Second) }, ErrContent},
		"reversed times":     {func(g *Grant) { g.ExpiresAt = g.NotBefore }, ErrContent},
		"no request":         {func(g *Grant) { g.RequestID = "" }, ErrContent},
		"no policy version":  {func(g *Grant) { g.PolicyVersion = "" }, ErrContent},
		"no ID":              {func(g *Grant) { g.ID = "" }, ErrContent},
		"no nonce":           {func(g *Grant) { g.Nonce = "" }, ErrContent},
		"odd project":        {func(g *Grant) { g.Project = "../payments" }, ErrContent},
		"odd environment":    {func(g *Grant) { g.Environment = "" }, ErrContent},
		"tag, no digest":     {func(g *Grant) { g.Artifact, g.Digest = "reg.tn/app:latest", "" }, ErrContent},
		"future schema":      {func(g *Grant) { g.SchemaVersion = 2 }, ErrContent},
		"expired":            {func(g *Grant) { g.NotBefore = g.NotBefore.Add(-time.Hour); g.ExpiresAt = g.ExpiresAt.Add(-time.Hour) }, ErrExpired},
		"not yet":            {func(g *Grant) { g.NotBefore = g.NotBefore.Add(time.Hour); g.ExpiresAt = g.ExpiresAt.Add(time.Hour) }, ErrExpired},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g, key, want, now := setup(t)
			c.change(&g)
			e, _ := Sign(g, key)
			if _, err := Verify(e, want, now); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestUnknownKeyAndFields(t *testing.T) {
	g, _, want, now := setup(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	e, _ := Sign(g, other)
	if _, err := Verify(e, want, now); !errors.Is(err, ErrSignature) {
		t.Fatal("unknown key:", err)
	}
	for id := range want.Keys { // an attacker may claim a trusted key id
		e.KeyID = id
	}
	if _, err := Verify(e, want, now); !errors.Is(err, ErrSignature) {
		t.Fatal("false key id:", err)
	}
	g, key, want, now := setup(t)
	e, _ = Sign(g, key)
	e.Payload = append([]byte(`{"surprise":1,`), e.Payload[1:]...)
	e.Signature = ed25519.Sign(key, pae(e.Payload))
	if _, err := Verify(e, want, now); !errors.Is(err, ErrContent) {
		t.Fatal("unknown field:", err)
	}
}

// A gateway that does not know who it is accepts nothing, also not a grant without a name.
func TestVerifyNeedsToKnowTheGateway(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Grant, *Expected)
		want   error
	}{
		"organisation": {func(g *Grant, x *Expected) { g.Organisation, x.Organisation = "", "" }, ErrContent},
		"gateway":      {func(g *Grant, x *Expected) { g.GatewayID, x.GatewayID = "", "" }, ErrGateway},
		"epoch":        {func(g *Grant, x *Expected) { g.GatewayEpoch, x.Epoch = "", "" }, ErrEpoch},
	} {
		g, key, want, now := setup(t)
		c.change(&g, &want)
		e, _ := Sign(g, key)
		if _, err := Verify(e, want, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestOddEnvelopes(t *testing.T) {
	g, key, want, now := setup(t)
	good, _ := Sign(g, key)
	e := good
	e.PayloadType = "application/vnd.other+json"
	if _, err := Verify(e, want, now); !errors.Is(err, ErrSignature) {
		t.Error("other type:", err)
	}
	e = good
	e.Payload = append(append([]byte(nil), e.Payload...), " {}"...)
	e.Signature = ed25519.Sign(key, pae(e.Payload))
	if _, err := Verify(e, want, now); !errors.Is(err, ErrContent) {
		t.Error("data after the grant:", err)
	}
	want.Keys[good.KeyID] = want.Keys[good.KeyID][:31]
	if _, err := Verify(good, want, now); !errors.Is(err, ErrSignature) {
		t.Error("short key:", err)
	}
	g.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) // cannot be written
	if _, err := Sign(g, key); err == nil {
		t.Error("signed a grant that cannot be written")
	}
}
