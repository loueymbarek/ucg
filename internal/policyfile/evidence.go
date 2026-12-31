package policyfile

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"guardian/internal/ids"
)

const maxEvidenceKeys = 50

// Who holds the private part of an evidence key.
const (
	SignerIndependent = "independent" // a system that the build job cannot use
	SignerBuildJob    = "build_job"   // the job itself, so an attacker in the job can sign, too
)

// EvidenceKey is a public key whose signed evidence is believed (FR-138).
type EvidenceKey struct {
	PublicKey string   `json:"public_key"` // PEM: Ed25519, or ECDSA P-256 as cosign makes it
	Signer    string   `json:"signer"`
	Projects  []string `json:"projects"`
	Checks    []string `json:"checks"` // the names of the checks that it may sign

	// Set by Load.
	Key crypto.PublicKey `json:"-"`
	ID  string           `json:"-"` // SHA-256 of the key
}

// ParseEvidenceKey reads one public key of a kind that UCG can check.
func ParseEvidenceKey(text string) (key crypto.PublicKey, id string, err error) {
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, "", errors.New("it is not one public key in PEM format")
	}
	if key, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return nil, "", errors.New("the public key cannot be read")
	}
	switch k := key.(type) {
	case ed25519.PublicKey:
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, "", errors.New("an ECDSA key must use P-256")
		}
	default:
		return nil, "", errors.New("the key must be Ed25519 or ECDSA P-256")
	}
	der, err := x509.MarshalPKIXPublicKey(key) // the same key always has the same ID
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(der)
	return key, hex.EncodeToString(sum[:]), nil
}

func (r *Policy) checkEvidenceKeys() error {
	if len(r.EvidenceKeys) > maxEvidenceKeys {
		return fmt.Errorf("there are more than %d evidence keys", maxEvidenceKeys)
	}
	used := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(r.EvidenceKeys)) {
		k := r.EvidenceKeys[name]
		var err error
		k.Key, k.ID, err = ParseEvidenceKey(k.PublicKey)
		switch {
		case !ids.ValidName(name):
			return fmt.Errorf("invalid name of an evidence key %q", name)
		case err != nil:
			return fmt.Errorf("evidence key %s: %w", name, err)
		case used[k.ID] != "":
			return fmt.Errorf("evidence keys %s and %s are the same key", used[k.ID], name)
		case k.Signer != SignerIndependent && k.Signer != SignerBuildJob:
			return fmt.Errorf("evidence key %s: signer must be %s or %s", name, SignerIndependent, SignerBuildJob)
		case !names(k.Projects):
			return fmt.Errorf("evidence key %s: projects are missing, invalid or repeated", name)
		case !names(k.Checks):
			return fmt.Errorf("evidence key %s: checks are missing, invalid or repeated", name)
		}
		used[k.ID] = name
		r.EvidenceKeys[name] = k
	}
	return nil
}

// names reports whether a list has valid names, each once, and at least one.
func names(list []string) bool {
	for i, n := range list {
		if !ids.ValidName(n) || slices.Contains(list[:i], n) {
			return false
		}
	}
	return len(list) > 0
}
