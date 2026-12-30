package connector

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MessageAge is how far the time of a message can be from the time of UCG. A repeated message is
// known by its ID, which UCG must remember for longer than twice this.
const MessageAge = 5 * time.Minute

// The errors of a message. ErrMessage means that the CI system did sign it.
var (
	ErrSignature = errors.New("the message has no good signature for this connection")
	ErrOld       = errors.New("the time of the message is more than 5 minutes away from the time of UCG")
	ErrMessage   = errors.New("UCG does not understand this message")
)

const secretStart = "whsec_" // so GitLab wants it

// NewMessageSecret returns a secret with which a CI system can sign its messages.
func NewMessageSecret() Token {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	return hide(secretStart + base64.StdEncoding.EncodeToString(b))
}

var (
	messageID   = regexp.MustCompile(`\A[A-Za-z0-9_-]{1,100}\z`) // no dot, which separates the parts that are signed
	messageTime = regexp.MustCompile(`\A[1-9][0-9]{0,11}\z`)
	messageKind = regexp.MustCompile(`\A[a-z_]{1,40}\z`)
)

// IsMessageID reports whether a message can have this ID.
func IsMessageID(id string) bool { return messageID.MatchString(id) }

// Envelope is what stands around a message. Nothing in it is true before Event checks the signature.
type Envelope struct {
	id, time, signature string
	sent                time.Time
}

// Open reads the envelope of a message without its body, so that UCG reads no body in vain.
func Open(k Kind, h http.Header, now time.Time) (e Envelope, err error) {
	if k != GitLab {
		return e, ErrSignature
	}
	for name, to := range map[string]*string{"Webhook-Id": &e.id, "Webhook-Timestamp": &e.time, "Webhook-Signature": &e.signature} {
		if len(h[name]) != 1 {
			return e, ErrSignature
		}
		*to = h[name][0]
	}
	if !messageID.MatchString(e.id) || !messageTime.MatchString(e.time) || !strings.HasPrefix(e.signature, "v1,") {
		return e, ErrSignature
	}
	seconds, err := strconv.ParseInt(e.time, 10, 64)
	if err != nil {
		return e, ErrSignature
	}
	e.sent = time.Unix(seconds, 0).UTC()
	if d := now.Sub(e.sent); d > MessageAge || d < -MessageAge {
		return e, ErrOld
	}
	return e, nil
}

// Event checks the signature of a message and then reads it. With ErrMessage, the event has an ID and a time.
func (e Envelope) Event(secret Token, body []byte) (Event, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(secret.Reveal(), secretStart))
	if err != nil || len(key) != 32 {
		return Event{}, ErrSignature
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(e.id + "." + e.time + "."))
	mac.Write(body)
	got, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(e.signature, "v1,"))
	if err != nil || !hmac.Equal(got, mac.Sum(nil)) {
		return Event{}, ErrSignature
	}
	ev := Event{ID: e.id, Time: e.sent, Kind: "unknown"}
	var m struct {
		Kind       string `json:"object_kind"`
		ProjectID  int64  `json:"project_id"`  // of a job
		PipelineID int64  `json:"pipeline_id"` // of a job
		Project    struct {
			ID int64 `json:"id"`
		} `json:"project"`
		Attributes struct {
			ID int64 `json:"id"`
		} `json:"object_attributes"`
	}
	// Other kinds have other types in the same places, so first only the kind.
	var k struct {
		Kind string `json:"object_kind"`
	}
	if json.Unmarshal(body, &k) != nil || !messageKind.MatchString(k.Kind) {
		return ev, ErrMessage
	}
	if ev.Kind = k.Kind; k.Kind != "pipeline" && k.Kind != "build" {
		return ev, nil
	}
	if json.Unmarshal(body, &m) != nil {
		return ev, ErrMessage
	}
	project, run := m.Project.ID, m.Attributes.ID
	if k.Kind == "build" {
		project, run = m.ProjectID, m.PipelineID
	}
	if project <= 0 || run <= 0 {
		return ev, ErrMessage
	}
	ev.Repository, ev.Run = strconv.FormatInt(project, 10), strconv.FormatInt(run, 10)
	return ev, nil
}
