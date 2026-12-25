// Package grant defines the one-time deployment grant and its signature.
//
// A grant allows one gateway to perform one operation, with one exact artifact,
// in one environment, once. The signature covers the raw payload bytes with DSSE
// pre-authentication encoding, so nothing is re-serialised before verification.
package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/ids"
)

const (
	PayloadType     = "application/vnd.ucg.grant.v1+json"
	SchemaVersion   = 1
	OperationDeploy = "deploy"

	// MaxLifetime and MaxSkew are hard limits, whatever the server signs.
	MaxLifetime = 10 * time.Minute
	MaxSkew     = 60 * time.Second
)

// Grant is the signed content.
type Grant struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"grant_id"`
	Nonce         string `json:"nonce"`

	Organisation  string `json:"organisation"`
	Project       string `json:"project"`
	RequestID     string `json:"request_id"`
	PipelineKeyID string `json:"pipeline_key_id"`
	RunID         string `json:"run_id,omitempty"`
	Commit        string `json:"commit,omitempty"`

	Artifact    string            `json:"artifact"`
	Digest      string            `json:"artifact_digest"`
	Environment string            `json:"environment"`
	Operation   string            `json:"operation"`
	Params      map[string]string `json:"params,omitempty"`

	GatewayID    string `json:"gateway_id"`
	GatewayEpoch string `json:"gateway_epoch"`

	PolicyVersion string `json:"policy_version"`
	Level         int    `json:"assurance_level"`

	IssuedAt  time.Time `json:"issued_at"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Envelope carries a signed grant.
type Envelope struct {
	PayloadType string `json:"payload_type"`
	Payload     []byte `json:"payload"`
	KeyID       string `json:"key_id"`
	Signature   []byte `json:"signature"`
}

// KeyID derives a stable identifier from a public key.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

func pae(payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(PayloadType), PayloadType, len(payload), payload)
}

// Sign seals a grant.
func Sign(g Grant, key ed25519.PrivateKey) (Envelope, error) {
	payload, err := json.Marshal(g)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		PayloadType: PayloadType,
		Payload:     payload,
		KeyID:       KeyID(key.Public().(ed25519.PublicKey)),
		Signature:   ed25519.Sign(key, pae(payload)),
	}, nil
}

// Expected is what a gateway knows about itself. It never comes from the grant.
type Expected struct {
	Keys         map[string]ed25519.PublicKey
	Organisation string
	GatewayID    string
	Epoch        string
}

var (
	ErrSignature = errors.New("grant signature is not valid")
	ErrGateway   = errors.New("grant is addressed to another gateway")
	ErrEpoch     = errors.New("grant belongs to an earlier ledger epoch")
	ErrExpired   = errors.New("grant is expired or not yet valid")
	ErrContent   = errors.New("grant content is not valid")
)

// Verify checks everything about a grant except whether it was used before.
// The content is only read after the signature has been accepted.
func Verify(e Envelope, want Expected, now time.Time) (Grant, error) {
	var g Grant
	pub, ok := want.Keys[e.KeyID]
	if !ok || e.PayloadType != PayloadType || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, pae(e.Payload), e.Signature) {
		return g, ErrSignature
	}
	dec := json.NewDecoder(bytes.NewReader(e.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return Grant{}, fmt.Errorf("%w: %v", ErrContent, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Grant{}, fmt.Errorf("%w: data after the grant", ErrContent)
	}
	if g.SchemaVersion != SchemaVersion || g.Operation != OperationDeploy ||
		g.ID == "" || g.Nonce == "" || g.RequestID == "" || g.PolicyVersion == "" ||
		!ids.ValidName(g.Project) || !ids.ValidName(g.Environment) {
		return g, fmt.Errorf("%w: a required field is missing or unsupported", ErrContent)
	}
	if want.Organisation == "" || g.Organisation != want.Organisation {
		return g, fmt.Errorf("%w: other organisation", ErrContent)
	}
	if want.GatewayID == "" || g.GatewayID != want.GatewayID {
		return g, ErrGateway
	}
	if want.Epoch == "" || g.GatewayEpoch != want.Epoch {
		return g, ErrEpoch
	}
	ref, err := artifact.Parse(g.Artifact)
	if err != nil || ref.Digest != g.Digest {
		return g, fmt.Errorf("%w: artifact and digest do not match", ErrContent)
	}
	if g.ExpiresAt.Sub(g.NotBefore) > MaxLifetime || !g.ExpiresAt.After(g.NotBefore) {
		return g, fmt.Errorf("%w: lifetime is not allowed", ErrContent)
	}
	if now.Before(g.NotBefore.Add(-MaxSkew)) || !now.Before(g.ExpiresAt.Add(MaxSkew)) {
		return g, ErrExpired
	}
	return g, nil
}
