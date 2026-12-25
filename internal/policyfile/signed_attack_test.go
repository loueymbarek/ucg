package policyfile

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"guardian/internal/grant"
)

// A policy file is read before its signature is checked. Deep nesting must give
// an error, not end the process (which would stop every organisation).
func TestAttackDeeplyNestedPolicyFile(t *testing.T) {
	pub, key := keys(t)
	deep := []byte(strings.Repeat("[", 8<<20))
	if _, err := Verify(deep, "org-a", pub, time.Now()); err == nil {
		t.Error("accepted as envelope")
	}
	if _, err := Verify(seal(deep, key), "org-a", pub, time.Now()); err == nil {
		t.Error("accepted as content")
	}
	if _, err := Load(deep); err == nil {
		t.Error("accepted as policy")
	}
	if IsSigned([]byte(strings.Repeat(`{"a":`, 2<<20))) {
		t.Error("signed")
	}
}

// What Sign accepts is exactly what the server loads, also with unusual JSON.
func TestAttackSignedTextIsLoadedText(t *testing.T) {
	pub, key := keys(t)
	now := time.Now()
	for _, d := range []string{
		doc,
		" \r\n\t" + doc + "\n\n",
		"\ufeff" + doc,
		strings.Replace(doc, `"p"`, `"\u0070"`, 1),
		strings.Replace(doc, `"p"`, "\"p\xff\"", 1),
		strings.Replace(doc, `"g"`, "\"g\xc3\"", 1),
		strings.Replace(doc, `"g"`, `"g\ud800"`, 1),
		strings.Replace(doc, `"a"`, "\"a\xed\xa0\x80\"", 1),
		strings.Replace(doc, `"projects"`, "\"proje\u017fts\"", 1),
		strings.Replace(doc, `"environments"`, "\"environments\xff\"", 1),
		doc + "\x00",
	} {
		file, err := Sign([]byte(d), "org-a", key, now, time.Hour)
		if err != nil {
			continue
		}
		want, err := Load([]byte(d))
		if err != nil {
			t.Fatalf("%q: %v", d, err)
		}
		got, err := Verify(file, "org-a", pub, now)
		var e grant.Envelope
		var c content
		if err != nil || json.Unmarshal(file, &e) != nil || json.Unmarshal(e.Payload, &c) != nil {
			t.Fatalf("%q: %v", d, err)
		}
		if c.Policy != d || got.Version() != want.Version() || !utf8.ValidString(d) {
			t.Errorf("signed %q, loaded %q", d, c.Policy)
		}
	}
}

// Names that differ only in case or by a unicode fold are never silently merged.
func TestAttackFoldedDuplicateNames(t *testing.T) {
	pub, key := keys(t)
	now := time.Now()
	payload := `{"schema_version":1,"organisation":"org-b","Organisation":"org-a","signed_at":"` + now.Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Hour).Format(time.RFC3339) + `","policy":` + string(mustJSON(doc)) + `}`
	for _, p := range []string{payload, strings.Replace(payload, `"Organisation"`, "\"organi\u017fation\"", 1)} {
		if _, err := Verify(seal([]byte(p), ed25519.PrivateKey(key)), "org-a", pub, now); err == nil {
			t.Error("accepted", p)
		}
	}
}

func mustJSON(s string) []byte { b, _ := json.Marshal(s); return b }
