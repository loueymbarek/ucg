package connector

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

var messageNow = time.Unix(1800000000, 0)

const pipelineMessage = `{"object_kind":"pipeline","object_attributes":{"id":31,"status":"success"},"project":{"id":1}}`

func signed(secret Token, id, at, body string) http.Header {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret.Reveal(), "whsec_"))
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s.%s.%s", id, at, body)
	return http.Header{"Webhook-Id": {id}, "Webhook-Timestamp": {at}, "Webhook-Signature": {"v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))}}
}

func take(k Kind, secret Token, h http.Header, body string) (Event, error) {
	e, err := Open(k, h, messageNow)
	if err != nil {
		return Event{}, err
	}
	return e.Event(secret, []byte(body))
}

// The signature was made with openssl, so the test does not only believe itself.
func TestSignatureFromOutside(t *testing.T) {
	h := http.Header{"Webhook-Id": {"m-1"}, "Webhook-Timestamp": {"1800000000"}, "Webhook-Signature": {"v1,FReSQH6nYa63T1X0Lbew0wnrKuJkfK5h8oL6Ih3VOWc="}}
	if ev, err := take(GitLab, hide("whsec_a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="), h, `{"object_kind":"push"}`); err != nil || ev.Kind != "push" {
		t.Error(ev, err)
	}
}

func TestMessage(t *testing.T) {
	secret, at := NewMessageSecret(), "1800000000"
	if len(secret.Reveal()) != 50 || secret.Reveal() == NewMessageSecret().Reveal() {
		t.Error("a bad secret")
	}
	for body, want := range map[string]Event{
		pipelineMessage: {Kind: "pipeline", Repository: "1", Run: "31"},
		`{"object_kind":"build","project_id":2,"pipeline_id":32,"build_id":5,"project":{"id":9}}`: {Kind: "build", Repository: "2", Run: "32"},
		`{"object_kind":"push","project_id":2,"object_attributes":"text"}`:                        {Kind: "push"},
	} {
		want.ID, want.Time = "m-1", messageNow.UTC()
		if ev, err := take(GitLab, secret, signed(secret, "m-1", at, body), body); err != nil || ev != want {
			t.Errorf("%+v %v", ev, err)
		}
	}
	for _, body := range []string{"", "[]", "null", "{}", "x", `{"object_kind":"Bad kind"}`, `{"object_kind":"pipeline"}`, `{"object_kind":"pipeline","object_attributes":{"id":"31"},"project":{"id":1}}`,
		`{"object_kind":"pipeline","object_attributes":{"id":-31},"project":{"id":1}}`, `{"object_kind":"build","project_id":2}`, `{"object_kind":"build","pipeline_id":2}`, `{"object_kind":"pipeline","object_attributes":{"id":31},"project":{"id":1},"project_id":"x"}`, `{"object_kind":"build","project_id":99999999999999999999,"pipeline_id":1}`} {
		if ev, err := take(GitLab, secret, signed(secret, "m-1", at, body), body); !errors.Is(err, ErrMessage) || ev.ID != "m-1" || ev.Run != "" {
			t.Errorf("%s: %+v %v", body, ev, err)
		}
	}
}

// AT-002: each part of a message is under the signature.
func TestFalseMessages(t *testing.T) {
	secret, at := NewMessageSecret(), "1800000000"
	good := func() http.Header { return signed(secret, "m-1", at, pipelineMessage) }
	for name, change := range map[string]func(http.Header){
		"no ID":              func(h http.Header) { h.Del("Webhook-Id") },
		"no time":            func(h http.Header) { h.Del("Webhook-Timestamp") },
		"no signature":       func(h http.Header) { h.Del("Webhook-Signature") },
		"another ID":         func(h http.Header) { h.Set("Webhook-Id", "m-2") },
		"another time":       func(h http.Header) { h.Set("Webhook-Timestamp", "1800000001") },
		"two IDs":            func(h http.Header) { h.Add("Webhook-Id", "m-1") },
		"two signatures":     func(h http.Header) { h.Add("Webhook-Signature", h.Get("Webhook-Signature")) },
		"another version":    func(h http.Header) { h.Set("Webhook-Signature", "v2"+h.Get("Webhook-Signature")[2:]) },
		"no version":         func(h http.Header) { h.Set("Webhook-Signature", h.Get("Webhook-Signature")[3:]) },
		"an empty signature": func(h http.Header) { h.Set("Webhook-Signature", "v1,") },
		"half a signature":   func(h http.Header) { h.Set("Webhook-Signature", h.Get("Webhook-Signature")[:20]) },
		"another secret": func(h http.Header) {
			h.Set("Webhook-Signature", signed(NewMessageSecret(), "m-1", at, pipelineMessage).Get("Webhook-Signature"))
		},
		"only the old secret": func(h http.Header) { h.Del("Webhook-Signature"); h.Set("X-Gitlab-Token", secret.Reveal()) },
	} {
		h := good()
		change(h)
		if ev, err := take(GitLab, secret, h, pipelineMessage); !errors.Is(err, ErrSignature) || ev != (Event{}) {
			t.Error(name, ev, err)
		}
	}
	if _, err := take(GitLab, secret, good(), pipelineMessage+" "); !errors.Is(err, ErrSignature) {
		t.Error("another body:", err)
	}
	if _, err := take(GitHub, secret, good(), pipelineMessage); !errors.Is(err, ErrSignature) {
		t.Error("another CI system:", err)
	}
	for _, bad := range []Token{hide(""), hide("whsec_"), hide("whsec_AAAA"), hide("whsec_" + strings.Repeat("!", 44))} {
		if _, err := take(GitLab, bad, signed(bad, "m-1", at, pipelineMessage), pipelineMessage); !errors.Is(err, ErrSignature) {
			t.Error("a secret that is not one:", err)
		}
	}
	// With a dot in the ID, the same signature would fit another ID and time.
	for _, r := range [][2]string{{"m.1", at}, {"", at}, {strings.Repeat("m", 101), at}, {"m\n1", at}, {"m-1", "0" + at}, {"m-1", "+" + at}, {"m-1", at + ".0"}, {"m-1", ""}, {"m-1", "-1"}, {"m-1", strings.Repeat("9", 30)}} {
		if _, err := take(GitLab, secret, signed(secret, r[0], r[1], pipelineMessage), pipelineMessage); !errors.Is(err, ErrSignature) {
			t.Errorf("%q: %v", r, err)
		}
	}
}

func TestTimeOfAMessage(t *testing.T) {
	secret := NewMessageSecret()
	for d, ok := range map[int64]bool{-300: true, 300: true, -301: false, 301: false, -1e9: false, 9e10: false} {
		at := fmt.Sprint(messageNow.Unix() + d)
		if _, err := take(GitLab, secret, signed(secret, "m-1", at, pipelineMessage), pipelineMessage); (err == nil) != ok || !ok && !errors.Is(err, ErrOld) {
			t.Error(d, err)
		}
	}
}
