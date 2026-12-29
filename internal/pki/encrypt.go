package pki

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// An encrypted key is a PEM block with: version (1 byte), salt, nonce, and the
// PKCS#8 key under AES-256-GCM. PBKDF2 makes the AES key from the passphrase.
const (
	encryptedType    = "UCG ENCRYPTED PRIVATE KEY"
	tokenKeyType     = "UCG ENCRYPTED TOKEN KEY" // 32 random bytes instead of a PKCS#8 key
	encryptedVersion = 1                         // names the methods and numbers here; a file cannot choose weaker ones
	iterations       = 600_000
	saltSize         = 16

	minPassphrase = 16
	maxPassphrase = 1024
)

// ErrNotEncrypted means that a signing key is in a file without encryption.
var ErrNotEncrypted = errors.New("is not encrypted; encrypt it as docs/keys.md says, with ucg-server encrypt -key <file>, and for the server's key also -passphrase-file <passphrase_file of server.json>")

func sealer(passphrase, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, iterations, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// CheckPassphrase refuses a passphrase that is too easy to guess, or too long.
func CheckPassphrase(p []byte) error {
	if len(p) < minPassphrase || len(p) > maxPassphrase || bytes.ContainsAny(p, "\r\n\x00") {
		return fmt.Errorf("a passphrase is one line of %d to %d characters", minPassphrase, maxPassphrase)
	}
	return nil
}

// Encrypt returns a file with the key, for ReadPrivate and LoadCA.
func Encrypt(key ed25519.PrivateKey, passphrase []byte) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return encrypt(encryptedType, der, passphrase)
}

// NewTokenKey makes a key for the tokens of connections, and returns its file for ReadTokenKey.
func NewTokenKey(passphrase []byte) ([]byte, error) {
	key := make([]byte, 32)
	rand.Read(key) // never fails
	return encrypt(tokenKeyType, key, passphrase)
}

// encrypt includes the kind of the key, so one kind is never opened as another.
func encrypt(kind string, secret, passphrase []byte) ([]byte, error) {
	if err := CheckPassphrase(passphrase); err != nil {
		return nil, err
	}
	out := make([]byte, 1+saltSize)
	out[0] = encryptedVersion
	rand.Read(out[1:]) // never fails
	a, err := sealer(passphrase, out[1:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	head := append([]byte(kind), out...)
	out = a.Seal(append(out, nonce...), nonce, secret, head)
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: out}), nil
}

var errNotOneKey = errors.New("is not a PEM file with one key")

// onlyBlock returns the block of a PEM file with nothing before or after it, or
// nil. pem.Decode alone skips what it cannot read.
func onlyBlock(file []byte) *pem.Block {
	file = bytes.TrimSpace(file)
	if !bytes.HasPrefix(file, []byte("-----BEGIN ")) || bytes.Count(file, []byte("-----BEGIN ")) != 1 {
		return nil
	}
	b, rest := pem.Decode(file)
	if len(rest) > 0 {
		return nil
	}
	return b
}

// decrypt opens what Encrypt made. The errors begin with a verb.
func decrypt(file, passphrase []byte) (ed25519.PrivateKey, error) {
	der, err := open(encryptedType, file, passphrase)
	if err != nil {
		return nil, err
	}
	return parsePKCS8(der)
}

func open(kind string, file, passphrase []byte) ([]byte, error) {
	b := onlyBlock(file)
	switch {
	case b == nil:
		return nil, errNotOneKey
	case b.Type == "PRIVATE KEY":
		return nil, ErrNotEncrypted
	case b.Type != kind || len(b.Headers) > 0 || len(b.Bytes) < 1+saltSize || b.Bytes[0] != encryptedVersion:
		return nil, errors.New("is not an encrypted key that this version knows")
	}
	head, sealed := b.Bytes[:1+saltSize], b.Bytes[1+saltSize:]
	a, err := sealer(passphrase, head[1:])
	if err != nil {
		return nil, err
	}
	if len(sealed) < a.NonceSize() {
		return nil, errors.New("is damaged")
	}
	der, err := a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], append([]byte(kind), head...))
	if err != nil {
		return nil, errors.New("cannot be opened: the passphrase is wrong, or the file is damaged")
	}
	return der, nil
}

// ReadTokenKey loads a file of NewTokenKey.
func ReadTokenKey(path string, passphrase []byte) ([]byte, error) {
	b, err := ReadSecret(path)
	if err != nil {
		return nil, err
	}
	key, err := open(tokenKeyType, b, passphrase)
	if err == nil && len(key) != 32 {
		err = errors.New("has a key of a wrong length")
	}
	if err != nil {
		return nil, fmt.Errorf("%s %w", path, err)
	}
	return key, nil
}

// ReadPassphrase reads a passphrase from the first and only line of a file.
func ReadPassphrase(path string) ([]byte, error) {
	b, err := readPassphraseFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r"))
	if err := CheckPassphrase(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

func readPassphraseFile(path string) ([]byte, error) {
	// systemd shares a credential with the service through the group permissions.
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" && path == filepath.Clean(path) && filepath.Dir(path) == filepath.Clean(dir) {
		if st, err := os.Lstat(path); err != nil {
			return nil, err
		} else if st.Mode().IsRegular() && st.Mode().Perm()&^0o440 == 0 {
			return os.ReadFile(path)
		}
	}
	return ReadSecret(path)
}
