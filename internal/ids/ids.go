// Package ids creates random identifiers and checks the names used across UCG.
package ids

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
)

// New returns prefix followed by 128 random bits in hexadecimal.
func New(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("ids: no secure randomness: " + err.Error())
	}
	return prefix + hex.EncodeToString(b)
}

var name = regexp.MustCompile(`\A[a-z0-9][a-z0-9-]{0,62}\z`)

// ValidName reports whether s can name a project, environment, gateway or organisation.
func ValidName(s string) bool { return name.MatchString(s) }
