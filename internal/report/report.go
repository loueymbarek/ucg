// Package report reads the files that scanners write: results in SARIF, and lists of parts (SBOM) in
// CycloneDX and SPDX. It keeps only the few facts that UCG needs. A file that is wrong is refused, and one
// that says it is not complete is marked.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"guardian/internal/policyfile"
	"guardian/internal/unique"
)

const (
	// MaxFile is how large a report can be.
	MaxFile = 64 << 20

	maxDepth = 100
	maxText  = 500
)

// ErrFormat means that UCG cannot read a report, or that it says something impossible.
var ErrFormat = errors.New("the report is not valid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, args...)...)
}

// Tool is what wrote a report, when the report says it.
type Tool struct{ Name, Version string }

func read(b []byte, into any) error {
	if len(b) > MaxFile {
		return invalid("it is larger than %d MiB", MaxFile>>20)
	}
	b = bytes.TrimPrefix(b, []byte("\ufeff")) // some tools of Windows write it
	if err := unique.Check(b, maxDepth); err != nil {
		return invalid("%v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(into); err != nil {
		return invalid("%v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalid("there is something after the end")
	}
	return nil
}

func at(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Unix() <= 0 {
		return t, invalid("a time is not valid")
	}
	return t, nil
}

// unseen finds letters that have no form of their own: two names can look the same with them.
func unseen(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// clean takes a text that people will see. An empty one is allowed.
func clean(s string) error {
	if s != "" && (!policyfile.Plain(s, maxText) || strings.ContainsFunc(s, unseen)) {
		return invalid("a name or version is longer than %d characters, or has characters that nobody can see", maxText)
	}
	return nil
}
