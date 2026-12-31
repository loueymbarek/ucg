// Package policyfile reads and signs policies. The server decides with them, in
// package policy, and each gateway checks its grants against them. So this package
// is small and has no other libraries (ADR-0029).
package policyfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"guardian/internal/grant"
	"guardian/internal/ids"
	"guardian/internal/unique"
)

const (
	payloadType   = "application/vnd.ucg.policy.v1+json"
	schemaVersion = 1

	// MaxLife is the longest time that a signed policy can be valid.
	MaxLife = 366 * 24 * time.Hour
	maxSkew = 5 * time.Minute // between the clocks of the signer and the server

	normalWait  = 60 // minutes for the approvals
	longestWait = 24 * 60

	// Files are read before their signature is checked, so they have limits.
	maxFile  = 4 << 20
	maxDepth = 32
)

// Environment is one deployment target and its rules.
type Environment struct {
	Gateway  string   `json:"gateway"`
	Projects []string `json:"projects"`
	MinLevel int      `json:"min_level"`
	Mode     string   `json:"mode"`             // observe, warn, canary or enforce
	Canary   []string `json:"canary,omitempty"` // the projects that canary mode blocks already

	Approvals       int `json:"approvals"`                  // how many people must approve a release, at most 2
	ApprovalMinutes int `json:"approval_minutes,omitempty"` // how long a release waits for them; Load fills it in

	Checks map[string]RequiredCheck `json:"checks,omitempty"` // what a release needs evidence for
}

// Enforces reports whether a level that is too low blocks this project, and whether its
// releases wait for approvals. Every mode that is not known does both.
func (e Environment) Enforces(project string) bool {
	switch e.Mode {
	case "observe", "warn":
		return false
	case "canary":
		return slices.Contains(e.Canary, project)
	}
	return true
}

// Policy is the policy of one organisation.
type Policy struct {
	Environments map[string]Environment `json:"environments"`
	CISystems    map[string]CISystem    `json:"ci_systems,omitempty"`
	Pipelines    map[string]Pipeline    `json:"pipelines,omitempty"`
	EvidenceKeys map[string]EvidenceKey `json:"evidence_keys,omitempty"`

	// How long UCG keeps what it knows about a connection after somebody removed it. The token goes at once.
	KeepConnectionsDays *int `json:"keep_removed_connections_days,omitempty"`

	// Set by Verify.
	File     []byte    `json:"-"` // the signed file
	Text     string    `json:"-"` // policy.json, exactly as it was signed
	Content  string    `json:"-"` // hash of the key and of what was signed
	Signer   string    `json:"-"` // ID of the key
	SignedAt time.Time `json:"-"`
	Expires  time.Time `json:"-"`

	version string
}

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
	r, err := Load(doc)
	if err != nil {
		return nil, err
	}
	if !ids.ValidName(organisation) {
		return nil, fmt.Errorf("%q is not a valid name for an organisation", organisation)
	}
	if err := r.audiences(organisation); err != nil {
		return nil, err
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
	if err := unique.Check(b, maxDepth); err != nil {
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

// Text returns policy.json from a signed file. It does not check the signature.
func Text(file []byte) (string, error) {
	var e grant.Envelope
	var c content
	if err := strict(file, &e); err != nil || e.PayloadType != payloadType {
		return "", errors.Join(errors.New("this is not a signed policy"), err)
	}
	if err := strict(e.Payload, &c); err != nil {
		return "", fmt.Errorf("the signed policy: %w", err)
	}
	return c.Policy, nil
}

// Verify returns the policy in a signed file, when it was signed with this key
// for this organisation. It may have expired: see Expired.
func Verify(file []byte, organisation string, pub ed25519.PublicKey, now time.Time) (*Policy, error) {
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
	if err := r.audiences(organisation); err != nil {
		return nil, err
	}
	r.File, r.Text = file, c.Policy
	r.Content = fmt.Sprintf("%x", sha256.Sum256(append([]byte(e.KeyID+"\n"), e.Payload...)))
	r.Signer, r.SignedAt, r.Expires = e.KeyID, c.SignedAt.UTC(), c.ExpiresAt.UTC()
	return r, nil
}

// Expired reports whether the policy may not be used at this time. A policy that
// was not signed has no end date, and so it is always expired.
func (r *Policy) Expired(now time.Time) bool { return !now.Before(r.Expires) }

// Rego is the text of the rules. They are here because they are part of the version.
//
//go:embed release.rego
var Rego string

// Version names the rules and the settings together. The length keeps text from
// moving between the two.
func Version(rules string, doc []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\n%s", len(rules), rules)
	h.Write(doc)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Permits says why the policy does not allow a deployment, or returns nil. It is
// written apart from the Rego rules on purpose, and a test compares the two.
func (r *Policy) Permits(project, environment, gateway string, level int) error {
	e, there := r.Environments[environment]
	switch {
	case !there:
		return errors.New("the policy does not have this environment")
	case e.Gateway != gateway:
		return errors.New("the policy gives this environment to another gateway")
	case !slices.Contains(e.Projects, project):
		return errors.New("the policy does not allow this project in this environment")
	case level < e.MinLevel && e.Enforces(project):
		return fmt.Errorf("the policy needs level L%d in this environment, and the grant has L%d", e.MinLevel, level)
	}
	return nil
}

// Load parses and checks a policy document. Unknown fields are errors, so a
// typing mistake can never silently weaken a rule.
func Load(doc []byte) (*Policy, error) {
	var r Policy
	if err := strict(doc, &r); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if len(r.Environments) == 0 {
		return nil, fmt.Errorf("policy: no environments")
	}
	for name, e := range r.Environments {
		switch {
		case !ids.ValidName(name):
			return nil, fmt.Errorf("policy: invalid environment name %q", name)
		case !ids.ValidName(e.Gateway):
			return nil, fmt.Errorf("policy: environment %s needs a valid gateway", name)
		case e.MinLevel < 1 || e.MinLevel > 4:
			return nil, fmt.Errorf("policy: environment %s: min_level must be 1 to 4", name)
		case !slices.Contains([]string{"observe", "warn", "canary", "enforce"}, e.Mode):
			return nil, fmt.Errorf("policy: environment %s: mode must be observe, warn, canary or enforce", name)
		case (e.Mode == "canary") != (len(e.Canary) > 0) || e.Mode != "canary" && e.Canary != nil:
			return nil, fmt.Errorf("policy: environment %s: canary mode needs the list \"canary\" with the projects to block, and no other mode has it", name)
		case e.Approvals < 0 || e.Approvals > 2:
			return nil, fmt.Errorf("policy: environment %s: approvals must be 0, 1 or 2", name)
		case e.ApprovalMinutes < 0 || e.ApprovalMinutes > longestWait || e.ApprovalMinutes > 0 && e.Approvals == 0:
			return nil, fmt.Errorf("policy: environment %s: approval_minutes must be 1 to %d, and needs approvals", name, longestWait)
		}
		for i, p := range e.Canary {
			if !slices.Contains(e.Projects, p) || slices.Contains(e.Canary[:i], p) {
				return nil, fmt.Errorf("policy: environment %s: canary: %q is there twice, or is not one of the projects", name, p)
			}
		}
		for _, p := range e.Projects {
			if !ids.ValidName(p) {
				return nil, fmt.Errorf("policy: environment %s: invalid project name %q", name, p)
			}
		}
		if e.Approvals > 0 && e.ApprovalMinutes == 0 {
			e.ApprovalMinutes = normalWait
			r.Environments[name] = e
		}
	}
	if err := r.checkPipelines(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := r.checkEvidenceKeys(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := r.checkChecks(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if d := r.KeepConnectionsDays; d != nil && (*d < 1 || *d > 3650) {
		return nil, errors.New("policy: keep_removed_connections_days must be 1 to 3650")
	}
	r.version = Version(Rego, doc)
	return &r, nil
}

// KeepConnections is how long UCG keeps a removed connection, without its token.
func (r *Policy) KeepConnections() time.Duration {
	days := 90
	if r.KeepConnectionsDays != nil {
		days = *r.KeepConnectionsDays
	}
	return time.Duration(days) * 24 * time.Hour
}

// Version names the exact rules and document that were loaded.
func (r *Policy) Version() string { return r.version }
