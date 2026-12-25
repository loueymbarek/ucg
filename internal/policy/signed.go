package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"guardian/internal/grant"
	"guardian/internal/ids"
)

const (
	payloadType   = "application/vnd.ucg.policy.v1+json"
	schemaVersion = 1

	// MaxLife is the longest time that a signed policy can be valid.
	MaxLife = 366 * 24 * time.Hour
	maxSkew = 5 * time.Minute // between the clocks of the signer and the server

	// Files are read before their signature is checked, so they have limits.
	maxFile  = 4 << 20
	maxDepth = 32
)

// content is what the signature covers.
type content struct {
	SchemaVersion int       `json:"schema_version"`
	Organisation  string    `json:"organisation"`
	SignedAt      time.Time `json:"signed_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Policy        string    `json:"policy"` // the exact text of policy.json
}

// pae is the text that is signed (DSSE). It includes the type, so a signature for
// a grant is never one for a policy.
func pae(payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

func seal(payload []byte, key ed25519.PrivateKey) []byte {
	b, _ := json.MarshalIndent(grant.Envelope{PayloadType: payloadType, Payload: payload, KeyID: grant.KeyID(key.Public().(ed25519.PublicKey)), Signature: ed25519.Sign(key, pae(payload))}, "", "  ")
	return append(b, '\n')
}

// Sign checks a policy document and signs it for one organisation.
func Sign(doc []byte, organisation string, key ed25519.PrivateKey, now time.Time, life time.Duration) ([]byte, error) {
	if _, err := Load(doc); err != nil {
		return nil, err
	}
	if !ids.ValidName(organisation) {
		return nil, fmt.Errorf("%q is not a valid name for an organisation", organisation)
	}
	if life <= 0 || life > MaxLife {
		return nil, errors.New("a policy must be valid for 1 to 366 days")
	}
	now = now.UTC().Truncate(time.Microsecond)
	payload, err := json.Marshal(content{schemaVersion, organisation, now, now.Add(life), string(doc)})
	if err != nil {
		return nil, err
	}
	return seal(payload, key), nil
}

// strict decodes one JSON value without unknown or repeated names, and within the limits.
func strict(b []byte, into any) error {
	if len(b) > maxFile {
		return errors.New("the document is too large")
	}
	if err := repeated(json.NewDecoder(bytes.NewReader(b)), maxDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the document")
	}
	return nil
}

// IsSigned reports whether a file looks like one that Sign made. It does not check the signature.
func IsSigned(file []byte) bool {
	var e grant.Envelope
	return strict(file, &e) == nil && e.PayloadType == payloadType
}

// Verify returns the policy in a signed file, when it was signed with this key
// for this organisation. It may have expired: see Expired.
func Verify(file []byte, organisation string, pub ed25519.PublicKey, now time.Time) (*Rules, error) {
	var e grant.Envelope
	if err := strict(file, &e); err != nil {
		return nil, fmt.Errorf("the policy is not a signed file: %w", err)
	}
	if e.PayloadType != payloadType || len(pub) != ed25519.PublicKeySize || e.KeyID != grant.KeyID(pub) || !ed25519.Verify(pub, pae(e.Payload), e.Signature) {
		return nil, errors.New("the signature of the policy is not valid for the policy key of this organisation")
	}
	var c content
	if err := strict(e.Payload, &c); err != nil {
		return nil, fmt.Errorf("the signed policy: %w", err)
	}
	switch {
	case c.SchemaVersion != schemaVersion:
		return nil, errors.New("the signed policy has an unknown format")
	case organisation == "" || c.Organisation != organisation:
		return nil, errors.New("the policy was signed for another organisation")
	case c.SignedAt.IsZero() || !c.ExpiresAt.After(c.SignedAt) || c.ExpiresAt.Sub(c.SignedAt) > MaxLife:
		return nil, errors.New("the policy has no allowed time limit")
	case !c.SignedAt.Equal(c.SignedAt.Truncate(time.Microsecond)) || !c.ExpiresAt.Equal(c.ExpiresAt.Truncate(time.Microsecond)):
		return nil, errors.New("the times of the policy are more exact than the database can keep")
	case c.SignedAt.After(now.Add(maxSkew)):
		return nil, errors.New("the policy was signed in the future; check the clocks")
	}
	r, err := Load([]byte(c.Policy))
	if err != nil {
		return nil, err
	}
	r.Content = fmt.Sprintf("%x", sha256.Sum256(append([]byte(e.KeyID+"\n"), e.Payload...)))
	r.Signer, r.SignedAt, r.Expires = e.KeyID, c.SignedAt.UTC(), c.ExpiresAt.UTC()
	return r, nil
}

// Expired reports whether the policy may not be used at this time. A policy that
// was not signed has no end date, and so it is always expired.
func (r *Rules) Expired(now time.Time) bool { return !now.Before(r.Expires) }

// Denied is the decision of an expired policy.
func (r *Rules) Denied() Decision {
	return Decision{Version: r.version, ReasonCodes: []string{"POLICY_EXPIRED"}, Reasons: []string{"the policy has expired; the administrator of UCG must sign it again"}}
}
