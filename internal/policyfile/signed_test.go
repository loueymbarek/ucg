package policyfile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"guardian/internal/grant"
)

const doc = `{"environments":{"p":{"gateway":"g","projects":["a"],"min_level":1,"mode":"enforce"}}}`

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func TestSignAndVerify(t *testing.T) {
	pub, key := keys(t)
	now := time.Now()
	file, err := Sign([]byte(doc), "org-a", key, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Verify(file, "org-a", pub, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Signer != grant.KeyID(pub) || !r.Expires.Equal(r.SignedAt.Add(24*time.Hour)) || r.Version() != Version(Rego, []byte(doc)) || len(r.Environments) != 1 {
		t.Errorf("%+v", r)
	}
	for after, want := range map[time.Duration]bool{0: false, 24*time.Hour - time.Second: false, 24 * time.Hour: true, 1000 * time.Hour: true} {
		if r.Expired(now.Add(after)) != want {
			t.Error(after, !want)
		}
	}
	// An expired policy is still readable, because gateways may report results.
	if r, err := Verify(file, "org-a", pub, now.Add(48*time.Hour)); err != nil || !r.Expired(now.Add(48*time.Hour)) {
		t.Error(err)
	}
	// Without a signature there is no end date, and so it is always expired.
	if r, err := Load([]byte(doc)); err != nil || !r.Expired(time.Time{}) || !r.Expired(now) {
		t.Error("an unsigned policy is valid", err)
	}
}

// AT-015
func TestVerifyRefuses(t *testing.T) {
	pub, key := keys(t)
	otherPub, otherKey := keys(t)
	now := time.Now()
	good, err := Sign([]byte(doc), "org-a", key, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var e grant.Envelope
	if err := json.Unmarshal(good, &e); err != nil {
		t.Fatal(err)
	}
	// Every single changed byte of the content.
	for i := range e.Payload {
		c := e
		c.Payload = bytes.Clone(e.Payload)
		c.Payload[i] ^= 1
		b, _ := json.Marshal(c)
		if _, err := Verify(b, "org-a", pub, now); err == nil {
			t.Fatal("accepted a changed byte", i)
		}
	}
	envelope := func(change func(*grant.Envelope)) []byte {
		c := e
		change(&c)
		b, _ := json.Marshal(c)
		return b
	}
	content := func(change func(map[string]any)) []byte { // signed with the right key
		var m map[string]any
		_ = json.Unmarshal(e.Payload, &m)
		change(m)
		b, _ := json.Marshal(m)
		return seal(b, key)
	}
	for name, file := range map[string][]byte{
		"empty": nil, "plain policy": []byte(doc), "data after": append(bytes.Clone(good), "{}"...),
		"unknown field":     []byte(strings.Replace(string(good), "{", `{"x":1,`, 1)),
		"field twice":       []byte(strings.Replace(string(good), "{", `{"Payload":"",`, 1)),
		"no signature":      envelope(func(e *grant.Envelope) { e.Signature = nil }),
		"other type":        envelope(func(e *grant.Envelope) { e.PayloadType = grant.PayloadType }),
		"other name of key": envelope(func(e *grant.Envelope) { e.KeyID = grant.KeyID(otherPub) }),
		"other key":         seal(e.Payload, otherKey),
		"other key, old id": envelope(func(e *grant.Envelope) { e.Signature = ed25519.Sign(otherKey, pae(e.Payload)) }),
		"schema":            content(func(m map[string]any) { m["schema_version"] = 2 }),
		"no organisation":   content(func(m map[string]any) { delete(m, "organisation") }),
		"no end":            content(func(m map[string]any) { delete(m, "expires_at") }),
		"no start":          content(func(m map[string]any) { delete(m, "signed_at") }),
		"end before start":  content(func(m map[string]any) { m["expires_at"] = now.Add(-time.Hour) }),
		"too long":          content(func(m map[string]any) { m["expires_at"] = now.Add(367 * 24 * time.Hour).Truncate(time.Second) }),
		"start too exact":   content(func(m map[string]any) { m["signed_at"] = now.Add(-time.Minute).Truncate(time.Second).Add(123456789) }),
		"for nobody":        content(func(m map[string]any) { m["organisation"] = "" }),
		"signed later": content(func(m map[string]any) {
			m["signed_at"], m["expires_at"] = now.Add(time.Hour), now.Add(2*time.Hour)
		}),
		"end too exact":   content(func(m map[string]any) { m["expires_at"] = now.Add(time.Minute).Truncate(time.Second).Add(123456789) }),
		"unknown content": content(func(m map[string]any) { m["x"] = 1 }),
		"bad policy":      content(func(m map[string]any) { m["policy"] = `{}` }),
	} {
		if _, err := Verify(file, "org-a", pub, now); err == nil {
			t.Error("accepted:", name)
		}
	}
	if _, err := Verify(good, "org-b", pub, now); err == nil {
		t.Error("accepted the policy of another organisation")
	}
	if _, err := Verify(content(func(m map[string]any) { m["organisation"] = "" }), "", pub, now); err == nil {
		t.Error("accepted a policy without a name, for an organisation without a name")
	}
	if _, err := Verify(good, "org-a", otherPub, now); err == nil {
		t.Error("accepted with another public key")
	}
	if _, err := Verify(good, "org-a", nil, now); err == nil {
		t.Error("accepted without a public key")
	}
	if _, err := Verify(content(func(map[string]any) {}), "org-a", pub, now); err != nil {
		t.Error("control:", err)
	}
	// A signature for a grant is not one for a policy.
	g, err := grant.Sign(grant.Grant{}, key)
	if err == nil {
		b, _ := json.Marshal(g)
		if _, err := Verify(b, "org-a", pub, now); err == nil {
			t.Error("accepted a grant")
		}
	}
}

func TestSignRefuses(t *testing.T) {
	_, key := keys(t)
	for name, c := range map[string]struct {
		doc, org string
		life     time.Duration
	}{"mistake": {`{}`, "a", time.Hour}, "organisation": {doc, "A", time.Hour}, "no time": {doc, "a", 0}, "negative": {doc, "a", -time.Hour}, "too long": {doc, "a", 367 * 24 * time.Hour}} {
		if _, err := Sign([]byte(c.doc), c.org, key, time.Now(), c.life); err == nil {
			t.Error("signed:", name)
		}
	}
}

// Older versions of Go have no limit of their own, and a crash stops all organisations.
func TestLimitsOfAFile(t *testing.T) {
	nested := func(n int) []byte { return []byte(strings.Repeat("[", n) + strings.Repeat("]", n)) }
	var v any
	if err := strict(nested(maxDepth), &v); err != nil {
		t.Error(err)
	}
	if err := strict(nested(maxDepth+1), &v); err == nil || !strings.Contains(err.Error(), "deep") {
		t.Error(err)
	}
	if err := strict(append(bytes.Repeat([]byte(" "), maxFile-1), '1'), &v); err != nil {
		t.Error(err)
	}
	if err := strict(append(bytes.Repeat([]byte(" "), maxFile), '1'), &v); err == nil || !strings.Contains(err.Error(), "large") {
		t.Error(err)
	}
}

func TestIsSigned(t *testing.T) {
	_, key := keys(t)
	good, err := Sign([]byte(doc), "org-a", key, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := json.Marshal(grant.Envelope{PayloadType: grant.PayloadType})
	for name, c := range map[string]struct {
		file string
		want bool
	}{"signed": {string(good), true}, "plain": {doc, false}, "a grant": {string(g), false}, "nothing": {"", false}, "data after": {string(good) + "{}", false}} {
		if IsSigned([]byte(c.file)) != c.want {
			t.Error(name)
		}
	}
}
