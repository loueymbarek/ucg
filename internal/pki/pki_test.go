package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestGatewayIdentity(t *testing.T) {
	ca, err := NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	state := func(certPEM []byte) *tls.ConnectionState {
		b, _ := pem.Decode(certPEM)
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c, ca.Cert}}, PeerCertificates: []*x509.Certificate{c}}
	}
	good, _, err := ca.Gateway("org-a", "gw-1")
	if err != nil {
		t.Fatal(err)
	}
	if org, id, ok := GatewayIdentity(state(good)); !ok || org != "org-a" || id != "gw-1" {
		t.Fatal(org, id, ok)
	}
	unverified := state(good)
	unverified.VerifiedChains = nil
	for name, s := range map[string]*tls.ConnectionState{"no TLS": nil, "not verified": unverified} {
		if _, _, ok := GatewayIdentity(s); ok {
			t.Error("accepted:", name)
		}
	}
	for _, list := range [][]string{
		{}, {"ucg://gateway/gw-1"}, // before task 1.3
		{"ucg://gateway/org-a/gw-1", "ucg://gateway/org-b/gw-1"},
		{"ucg://gateway/org-a/gw-1/x"}, {"ucg://gateway//gw-1"}, {"ucg://gateway/org-a/"}, {"ucg://gateway/Org/gw-1"}, {"ucg://gateway/org-a%2Fgw-1"}, {"ucg://gateway/org%2Da/gw-1"},
		{"ucg://agent/org-a/gw-1"}, {"https://gateway/org-a/gw-1"}, {"ucg://x@gateway/org-a/gw-1"}, {"ucg://gateway/org-a/gw-1?x"}, {"ucg://gateway/org-a/gw-1#x"}, {"ucg:gateway/org-a/gw-1"},
	} {
		c := &x509.Certificate{Subject: pkix.Name{CommonName: "x"}}
		for _, s := range list {
			u, err := url.Parse(s)
			if err != nil {
				t.Fatal(err)
			}
			c.URIs = append(c.URIs, u)
		}
		p, _, err := ca.issue(c)
		if err != nil {
			t.Fatal(err)
		}
		if org, id, ok := GatewayIdentity(state(p)); ok {
			t.Error("accepted:", list, org, id)
		}
	}
	for _, bad := range [][2]string{{"", "g"}, {"o", ""}, {"o/x", "g"}, {"o", "../g"}} {
		if _, _, err := ca.Gateway(bad[0], bad[1]); err == nil {
			t.Error("certificate for", bad)
		}
	}
}

func TestLoadCA(t *testing.T) {
	a, err := NewCA("a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewCA("b")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := a.EncryptedKey([]byte(pass))
	other, _ := b.EncryptedKey([]byte(pass))
	c, err := LoadCA(a.PEM, key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	leaf, leafKey, err := c.Gateway("o", "g")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCA(a.PEM, other, []byte(pass)); err == nil {
		t.Error("key of another CA accepted")
	}
	if _, err := LoadCA(a.PEM, key, []byte(pass+"x")); err == nil {
		t.Error("wrong passphrase accepted")
	}
	if k, err := parsePrivate(leafKey); err != nil {
		t.Fatal(err)
	} else if leafKey, err = Encrypt(k, []byte(pass)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCA(leaf, leafKey, []byte(pass)); err == nil {
		t.Error("a gateway certificate was accepted as a CA")
	}
	if _, err := LoadCA(nil, key, []byte(pass)); err == nil {
		t.Error("no certificate accepted")
	}
}

// Every file that is not what it should be gives an error, and never an empty key.
func TestWrongFiles(t *testing.T) {
	ca, err := NewCA("a")
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(ec)
	other := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	der, _ = x509.MarshalPKIXPublicKey(&ec.PublicKey)
	otherPublic := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	garbage := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
	encrypted, _ := ca.EncryptedKey([]byte(pass))
	plain, _ := PrivatePEM(ca.key)
	public, _ := PublicPEM(ca.Cert.PublicKey.(ed25519.PublicKey))

	if b, err := EncryptFile(plain, []byte(pass)); err != nil || len(b) == 0 {
		t.Error(err)
	}
	for name, file := range map[string][]byte{"nothing": nil, "encrypted already": encrypted, "garbage": garbage, "other kind of key": other} {
		if b, err := EncryptFile(file, []byte(pass)); err == nil || b != nil {
			t.Error("EncryptFile accepted:", name)
		}
	}
	if b, err := EncryptFile(plain, []byte("short")); err == nil || b != nil {
		t.Error("EncryptFile accepted a short passphrase")
	}
	if _, err := LoadCA(garbage, encrypted, []byte(pass)); err == nil {
		t.Error("LoadCA accepted garbage")
	}
	if key, err := ReadPublic(write(t, "p", public, 0o644)); err != nil || !key.Equal(ca.Cert.PublicKey) {
		t.Error(err)
	}
	for name, file := range map[string][]byte{"nothing": nil, "garbage": garbage, "other kind of key": otherPublic} {
		if key, err := ReadPublic(write(t, "p", file, 0o644)); err == nil || key != nil {
			t.Error("ReadPublic accepted:", name)
		}
	}
	if _, err := Pool(write(t, "ca", ca.PEM, 0o644)); err != nil {
		t.Error(err)
	}
	if p, err := Pool(write(t, "ca", garbage, 0o644)); err == nil || p != nil {
		t.Error("Pool accepted a file without a certificate")
	}
	none := t.TempDir() + "/none"
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	for name, read := range map[string]func() error{
		"ReadPublic":  func() error { _, err := ReadPublic(none); return err },
		"Pool":        func() error { _, err := Pool(none); return err },
		"ReadSecret":  func() error { _, err := ReadSecret(none); return err },
		"ReadPrivate": func() error { _, err := ReadPrivate(none, []byte(pass)); return err },
		"passphrase":  func() error { _, err := ReadPassphrase(none); return err },
		"credential": func() error {
			t.Setenv("CREDENTIALS_DIRECTORY", filepath.Dir(none))
			_, err := ReadPassphrase(none)
			return err
		},
	} {
		if err := read(); !errors.Is(err, os.ErrNotExist) {
			t.Error(name, err)
		}
	}
}
