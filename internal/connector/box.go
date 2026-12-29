package connector

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

// ErrSealed means that a token cannot be opened: the key, the organisation, the
// connection or the address is another one, or the data was changed.
var ErrSealed = errors.New("the token of this connection cannot be opened; an owner must enter a new one")

// Place is where a sealed token belongs. It opens nowhere else.
type Place struct {
	Organisation, Connection string
	Kind                     Kind
	Address                  string // where the token goes
}

func (p Place) text() []byte {
	return fmt.Appendf(nil, "UCG connection token v1\n%q\n%q\n%q\n%q", p.Organisation, p.Connection, p.Kind, p.Address)
}

// Box encrypts the tokens of one organisation.
type Box struct{ aead cipher.AEAD }

// NewBox returns a box for a key of 32 bytes.
func NewBox(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("the key for tokens must have 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return &Box{aead}, err
}

// Seal encrypts a token for one place.
func (b *Box) Seal(p Place, t Token) []byte {
	return b.aead.Seal(nil, nil, []byte(t.Reveal()), p.text())
}

// Open returns the token of a place.
func (b *Box) Open(p Place, sealed []byte) (Token, error) {
	text, err := b.aead.Open(nil, nil, sealed, p.text())
	if err != nil {
		return Token{}, ErrSealed
	}
	return hide(string(text)), nil
}

// Token is a secret of a CI system. Printing it, or putting it in JSON, does not show it. It is
// a function because fmt prints the text in a private field of another type, without calling Format.
type Token struct{ secret func() string }

func hide(s string) Token { return Token{func() string { return s }} }

const hidden = "[hidden token]"

// NewToken checks the form of a token. The error never repeats it.
func NewToken(s string) (Token, error) {
	if len(s) < 16 || len(s) > 4096 {
		return Token{}, errors.New("a token has 16 to 4096 characters")
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c > '~' {
			return Token{}, errors.New("a token has only visible ASCII characters and no spaces")
		}
	}
	return hide(s), nil
}

// Reveal returns the secret, for the request to the CI system and nothing else.
func (t Token) Reveal() string {
	if t.secret == nil {
		return ""
	}
	return t.secret()
}

// Format hides the token from every verb of fmt.
func (t Token) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(hidden)) }

// MarshalText hides the token in JSON and in logs.
func (t Token) MarshalText() ([]byte, error) { return []byte(hidden), nil }
