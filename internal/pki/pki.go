// Package pki creates the private certificates and signing keys of an installation.
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"guardian/internal/ids"
)

// CA signs the certificates of one installation.
type CA struct {
	Cert *x509.Certificate
	key  ed25519.PrivateKey
	PEM  []byte
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// NewCA creates a private certificate authority valid for ten years.
func NewCA(name string) (*CA, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, pub, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// LoadCA reads a certificate authority that NewCA made, with its encrypted key.
func LoadCA(certPEM, keyFile, passphrase []byte) (*CA, error) {
	c, _ := pem.Decode(certPEM)
	if c == nil {
		return nil, errors.New("the CA certificate is not a PEM file")
	}
	cert, err := x509.ParseCertificate(c.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := decrypt(keyFile, passphrase)
	if err != nil {
		return nil, fmt.Errorf("the CA key %w", err)
	}
	if !cert.IsCA || !key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		return nil, errors.New("the CA key does not belong to the CA certificate")
	}
	return &CA{cert, key, certPEM}, nil
}

// EncryptedKey returns the CA key. It should be kept offline.
func (c *CA) EncryptedKey(passphrase []byte) ([]byte, error) { return Encrypt(c.key, passphrase) }

func (c *CA) issue(t *x509.Certificate) (certPEM, keyPEM []byte, err error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	t.SerialNumber = serial()
	t.NotBefore, t.NotAfter = time.Now().Add(-5*time.Minute), time.Now().AddDate(1, 0, 0)
	t.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, t, c.Cert, pub, c.key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = PrivatePEM(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, err
}

// Server issues a server certificate for the given names and addresses.
func (c *CA) Server(hosts ...string) (certPEM, keyPEM []byte, err error) {
	t := &x509.Certificate{Subject: pkix.Name{CommonName: "ucg-server"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, h)
		}
	}
	return c.issue(t)
}

func gatewayURI(organisation, id string) *url.URL {
	return &url.URL{Scheme: "ucg", Host: "gateway", Path: "/" + organisation + "/" + id}
}

// Gateway issues the client certificate that is a gateway's identity: its name
// and its organisation.
func (c *CA) Gateway(organisation, id string) (certPEM, keyPEM []byte, err error) {
	if !ids.ValidName(organisation) || !ids.ValidName(id) {
		return nil, nil, errors.New("gateway and organisation use lower-case letters, digits and hyphens")
	}
	return c.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "ucg-gateway " + id, Organization: []string{organisation}}, URIs: []*url.URL{gatewayURI(organisation, id)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
}

// GatewayIdentity returns the organisation and name in the verified certificate
// of a gateway. Anything that Gateway would not issue is refused.
func GatewayIdentity(s *tls.ConnectionState) (organisation, id string, ok bool) {
	if s == nil || len(s.VerifiedChains) == 0 {
		return "", "", false
	}
	uris := s.VerifiedChains[0][0].URIs
	if len(uris) != 1 {
		return "", "", false
	}
	organisation, id, _ = strings.Cut(strings.TrimPrefix(uris[0].Path, "/"), "/")
	if !ids.ValidName(organisation) || !ids.ValidName(id) || uris[0].String() != gatewayURI(organisation, id).String() {
		return "", "", false
	}
	return organisation, id, true
}

// PrivatePEM encodes a private key as PKCS#8.
func PrivatePEM(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// PublicPEM encodes a public key.
func PublicPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ReadSecret reads a file that only its owner may access.
func ReadSecret(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users; run: chmod 600 %s", path, path)
	}
	return os.ReadFile(path)
}

// ReadPrivate loads an encrypted signing key. A key without encryption is refused.
func ReadPrivate(path string, passphrase []byte) (ed25519.PrivateKey, error) {
	return readKey(path, func(b []byte) (ed25519.PrivateKey, error) { return decrypt(b, passphrase) })
}

// EncryptFile returns the encrypted form of a key file of an earlier version. It
// was opened again before this returns.
func EncryptFile(plain, passphrase []byte) ([]byte, error) {
	key, err := parsePrivate(plain)
	if err != nil {
		return nil, err
	}
	b, err := Encrypt(key, passphrase)
	if err != nil {
		return nil, err
	}
	if again, err := decrypt(b, passphrase); err != nil || !again.Equal(key) {
		return nil, errors.Join(errors.New("cannot be read back after it was encrypted; nothing was changed"), err)
	}
	return b, nil
}

func readKey(path string, parse func([]byte) (ed25519.PrivateKey, error)) (ed25519.PrivateKey, error) {
	b, err := ReadSecret(path)
	if err != nil {
		return nil, err
	}
	key, err := parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s %w", path, err)
	}
	return key, nil
}

func parsePrivate(b []byte) (ed25519.PrivateKey, error) {
	blk := onlyBlock(b)
	if blk == nil {
		return nil, errNotOneKey
	}
	if blk.Type == encryptedType {
		return nil, errors.New("is encrypted already")
	}
	return parsePKCS8(blk.Bytes)
}

func parsePKCS8(der []byte) (ed25519.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("is not a private key")
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("is not an Ed25519 key")
	}
	return key, nil
}

// ReadPublic loads an Ed25519 public key.
func ReadPublic(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New(path + " is not a PEM file")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New(path + " is not an Ed25519 key")
	}
	return pub, nil
}

// Pool loads trusted CA certificates.
func Pool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New(path + " contains no certificate")
	}
	return p, nil
}
