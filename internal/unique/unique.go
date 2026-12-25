// Package unique finds JSON that people and programs can read in two ways.
package unique

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Check refuses a document in which an object has the same name twice, or that
// is deeper than depth. It reads only the first value.
func Check(b []byte, depth int) error { return check(json.NewDecoder(bytes.NewReader(b)), depth) }

// check refuses an object that has the same name twice. Go would silently use
// the last one, and a person who reads the file may believe the first. Letter
// case is ignored, as Go does.
func check(dec *json.Decoder, depth int) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	open, inside := t.(json.Delim)
	if inside && depth == 0 {
		return errors.New("the document is too deep")
	}
	names := map[string]bool{}
	for (open == '{' || open == '[') && dec.More() {
		if open == '{' {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := t.(string)
			if names[fold(name)] {
				return fmt.Errorf("%q is there twice", name)
			}
			names[fold(name)] = true
		}
		if err := check(dec, depth-1); err != nil {
			return err
		}
	}
	if open == '{' || open == '[' {
		_, err = dec.Token() // the end
	}
	return err
}

// fold gives names that Go treats as the same field the same text.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
			least = min(least, n)
		}
		return least
	}, s)
}
