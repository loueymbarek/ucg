//go:build unix

package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"guardian/internal/unique"
)

// Vault says where the production credentials are, in HashiCorp Vault or OpenBao.
// The gateway signs in with its own certificate, so there is no password to keep.
type Vault struct {
	Address   string `json:"address"`              // https://vault.example.tn:8200
	CA        string `json:"ca"`                   // file with the CA of the vault
	Role      string `json:"role"`                 // of the certificate sign-in
	Path      string `json:"path"`                 // folder of the credentials
	Mount     string `json:"mount,omitempty"`      // key-value store, version 2; default "secret"
	AuthMount string `json:"auth_mount,omitempty"` // certificate sign-in; default "cert"
	Namespace string `json:"namespace,omitempty"`
}

const maxCredential = 1 << 20

// vaultPath accepts plain names between slashes. The names "." and ".." are refused below.
var vaultPath = regexp.MustCompile(`\A[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*\z`)

func (v *Vault) check() error {
	u, err := url.Parse(v.Address)
	if err != nil || u.Host == "" || v.Address != "https://"+u.Host {
		return errors.New("vault: address must be https://name:port, without a path")
	}
	if v.CA == "" {
		return errors.New("vault: ca is required")
	}
	for name, p := range map[string]string{"role": v.Role, "path": v.Path, "mount": v.mount(), "auth_mount": v.authMount(), "namespace": v.Namespace} {
		if name == "namespace" && p == "" {
			continue
		}
		ok := vaultPath.MatchString(p)
		for part := range strings.SplitSeq(p, "/") {
			ok = ok && part != "." && part != ".."
		}
		if !ok {
			return fmt.Errorf("vault: %s is missing or has characters that are not allowed", name)
		}
	}
	return nil
}

func or(s, otherwise string) string {
	if s == "" {
		return otherwise
	}
	return s
}

func (v *Vault) mount() string     { return or(v.Mount, "secret") }
func (v *Vault) authMount() string { return or(v.AuthMount, "cert") }

// VaultSecrets reads credentials from a vault. It keeps nothing between two deployments.
type VaultSecrets struct {
	Limit time.Duration // for sign-in and reading together, and again for giving the token back
	vault Vault
	http  *http.Client
}

// NewVault prepares the connection. It does not contact the vault.
func NewVault(cfg Config) (*VaultSecrets, error) {
	if cfg.Vault == nil {
		return nil, errors.New("gateway: there are no settings for a vault")
	}
	if err := cfg.Vault.check(); err != nil {
		return nil, err
	}
	c, err := secureClient(cfg.Vault.CA, cfg.Cert, cfg.Key)
	if err != nil {
		return nil, err
	}
	// One connection for each call. On a used connection, Go may send a read a second time.
	c.Transport.(*http.Transport).DisableKeepAlives = true
	return &VaultSecrets{Limit: 15 * time.Second, vault: *cfg.Vault, http: c}, nil
}

// Get signs in, reads one credential and gives the token back. Errors say which
// step failed and never repeat what the vault answered.
func (s *VaultSecrets) Get(ctx context.Context, name string) (secret []byte, err error) {
	whole := ctx
	ctx, cancel := context.WithTimeout(whole, s.Limit)
	defer cancel()

	var in struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	if err := s.call(ctx, "sign in", "POST", "auth/"+s.vault.authMount()+"/login", "", map[string]string{"name": s.vault.Role}, &in); err != nil {
		return nil, err
	}
	token := in.Auth.Token
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("vault: sign in: no usable token in the answer")
	}
	// A credential is used only when the token is gone. Its short life in the vault is the second protection.
	defer func() {
		last, cancel := context.WithTimeout(context.WithoutCancel(whole), s.Limit)
		defer cancel()
		if e := s.call(last, "give the token back", "POST", "auth/token/revoke-self", token, nil, nil); e != nil {
			secret, err = nil, errors.Join(err, e)
		}
	}()

	var out struct {
		Errors []any `json:"errors"`
		Data   struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := s.call(ctx, "read "+name, "GET", s.vault.mount()+"/data/"+s.vault.Path+"/"+name, token, nil, &out); err != nil {
		return nil, err
	}
	value, _ := out.Data.Data["value"].(string)
	if len(out.Errors) > 0 {
		return nil, fmt.Errorf("vault: read %s: the vault reports an error", name)
	}
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("vault: read %s: there is no text in the field \"value\"", name)
	}
	return []byte(value), nil
}

func (s *VaultSecrets) call(ctx context.Context, step, method, path, token string, body, into any) error {
	var send io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		send = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.vault.Address+"/v1/"+path, send)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if s.vault.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.vault.Namespace)
	}
	res, err := s.http.Do(req)
	if err != nil {
		return fmt.Errorf("vault: %s: %s", step, cause(err))
	}
	defer res.Body.Close()
	if into == nil && res.StatusCode == http.StatusNoContent {
		return nil
	}
	if into == nil || res.StatusCode != http.StatusOK {
		return fmt.Errorf("vault: %s: the vault answered %d%s", step, res.StatusCode, meaning[res.StatusCode])
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxCredential+1))
	if err != nil {
		return fmt.Errorf("vault: %s: the answer is not complete", step)
	}
	if len(b) > maxCredential {
		return fmt.Errorf("vault: %s: the answer is too large", step)
	}
	if unique.Check(b, 32) != nil || json.Unmarshal(b, into) != nil { // its error could repeat a part of the answer
		return fmt.Errorf("vault: %s: the answer is not what a vault sends", step)
	}
	return nil
}

// cause describes a failed connection. The text of other errors can repeat what
// the other side sent, so it is not used.
func cause(err error) string {
	var dial *net.OpError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.As(err, &cert):
		return "the certificate of the vault has expired, has another name, or is not from the CA in the settings"
	case errors.As(err, &dial) && dial.Op == "dial":
		return dial.Error()
	}
	return "the connection broke, or the answer is not what a vault sends"
}

var meaning = map[int]string{
	400: " (wrong request, or the role does not accept this certificate)",
	500: " (an error in the vault, or the certificate has expired)",
	403: " (not allowed)",
	404: " (nothing there, or it was deleted)",
	503: " (sealed, or in maintenance)",
}
