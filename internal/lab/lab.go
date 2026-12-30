//go:build unix

// Package lab builds a complete installation in a temporary directory: a real TLS
// server, a real gateway with its own certificate, and a fake production. It is
// used by the end-to-end tests and by the attack demonstration.
package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/connector"
	"guardian/internal/gateway"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
	"guardian/internal/server"
	"guardian/internal/signin"
	"guardian/internal/store"
	"guardian/internal/store/storetest"
)

// Policy of the lab: production accepts L1 so that the first step can be shown
// without OIDC. "vault" needs L2, which a plain pipeline key cannot reach.
const Policy = `{"environments":{
 "production":{"gateway":"gw-a","projects":["payments"],"min_level":1,"mode":"enforce"},
 "sensitive":{"gateway":"gw-a","projects":["payments"],"min_level":2,"mode":"enforce"},
 "trial":{"gateway":"gw-a","projects":["payments"],"min_level":2,"mode":"observe"},
 "other-site":{"gateway":"gw-b","projects":["payments"],"min_level":1,"mode":"enforce"}}}`

// Secret is the fake production credential.
const Secret = "lab-production-password"

// deploy proves that it had the credential, then copies the artifact to production.
const deployScript = `#!/bin/sh
set -eu
[ "$(cat "$UCG_CREDENTIAL_FILE")" = "lab-production-password" ]
echo "using $(cat "$UCG_CREDENTIAL_FILE")"
install -m 644 "$1" "$2/app"
echo "$3" >> "$2/log"
`

// Secrets counts how often the credential was read.
type Secrets struct{ Reads atomic.Int64 }

func (s *Secrets) Get(context.Context, string) ([]byte, error) {
	s.Reads.Add(1)
	return []byte(Secret), nil
}

// Lab is one installation with two organisations. Everything here is for lab-org,
// unless it says client-b.
type Lab struct {
	Dir        string
	Artifacts  string
	Production string
	Server     *server.Server
	Web        *httptest.Server
	Pool       *x509.CertPool
	CA         *pki.CA
	SignKey    ed25519.PrivateKey // of organisation lab-org
	SignKeyB   ed25519.PrivateKey // of organisation client-b
	Keys       server.KeyFile
	Key        string // pipeline key of project payments
	Config     gateway.Config
	Gateway    *gateway.Gateway
	Client     *gateway.Client
	Secrets    *Secrets
	Database   storetest.Database
	Policy     string                         // of both organisations. StartServer signs it when it is new
	Policies   map[string]string              // instead of Policy, one for each organisation
	PolicyKey  ed25519.PrivateKey             // signs the policies of both organisations
	Signed     map[string][]byte              // the signed policy of each organisation
	Now        func() time.Time               // of the server; nil is the real time
	Connector  server.Connect                 // of the server; nil is the real one
	signed     string                         // the policies that are in Signed
	SignIn     map[string]signin.Config       // of each organisation whose people can sign in
	Log        *slog.Logger                   // of the server
	TokenKeys  map[string][]byte              // for the connections of each organisation
	Engine     policy.Engine                  // instead of the policy, only for tests
	Stores     map[string]*store.Organisation // of the server that runs now
	db         *store.Postgres
}

// New builds a lab in dir.
func New(dir string) (l *Lab, err error) {
	l = &Lab{Dir: dir, Artifacts: filepath.Join(dir, "registry"), Production: filepath.Join(dir, "production"), Secrets: &Secrets{}, Policy: Policy}
	for _, d := range []string{l.Artifacts, l.Production, filepath.Join(dir, "server")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if l.Database, err = storetest.New(); err != nil {
		return nil, err
	}
	db := l.Database // an error clears l
	defer func() {
		if err != nil {
			db.Remove()
		}
	}()
	if err := store.Migrate(context.Background(), l.Database.Owner, storetest.ServerUser, "lab-org"); err != nil {
		return nil, err
	}
	if err := store.AddOrganisation(context.Background(), l.Database.Owner, "client-b"); err != nil {
		return nil, err
	}
	script := filepath.Join(dir, "deploy.sh")
	if err := os.WriteFile(script, []byte(deployScript), 0o700); err != nil {
		return nil, err
	}
	pub, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	l.SignKey = sign
	if _, l.SignKeyB, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if _, l.PolicyKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if l.CA, err = pki.NewCA("lab"); err != nil {
		return nil, err
	}
	l.Pool = x509.NewCertPool()
	l.Pool.AddCert(l.CA.Cert)
	l.Keys = server.KeyFile{Path: filepath.Join(dir, "server", "keys.json")}
	if l.Key, _, err = l.Keys.Create("lab-org", "payments", "lab", time.Hour); err != nil {
		return nil, err
	}
	if err := l.StartServer(); err != nil {
		return nil, err
	}
	l.Config = gateway.Config{ID: "gw-a", Organisation: "lab-org", StateDir: filepath.Join(dir, "gateway"), ArtifactDir: l.Artifacts, SecretDir: dir}
	for _, env := range []string{"production", "trial"} {
		l.Config.Commands = append(l.Config.Commands, gateway.Command{Project: "payments", Environment: env, Artifact: artifact.KindFile, Repository: "payments.tar",
			Argv: []string{script, "{artifact}", l.Production, "{digest} {param.replicas}"}, Params: map[string]string{"replicas": "[0-9]{1,2}"}, Credential: "production", TimeoutSeconds: 20})
	}
	if l.Gateway, err = gateway.New(l.Config, []ed25519.PublicKey{pub}, l.PolicyKey.Public().(ed25519.PublicKey), l.Secrets, nil); err != nil {
		return nil, err
	}
	l.Client, err = l.GatewayClient("lab-org", "gw-a")
	return l, err
}

// Rules signs a policy for an organisation and loads it.
func (l *Lab) Rules(organisation, doc string) (*policy.Rules, error) {
	file, err := policyfile.Sign([]byte(doc), organisation, l.PolicyKey, time.Now(), time.Hour)
	if err != nil {
		return nil, err
	}
	return policy.Verify(file, organisation, l.PolicyKey.Public().(ed25519.PublicKey), time.Now())
}

// wrap looks at every answer of the server, in tests.
var wrap func(http.Handler) http.Handler

// StartServer opens the database and listens. Calling it after StopServer
// restarts the server from what is in the database.
func (l *Lab) StartServer() (err error) {
	docs := l.Policies
	if docs == nil {
		docs = map[string]string{"lab-org": l.Policy, "client-b": l.Policy}
	}
	if now := docs["lab-org"] + docs["client-b"]; l.signed != now {
		l.signed, l.Signed = now, map[string][]byte{}
		for _, name := range []string{"lab-org", "client-b"} {
			if l.Signed[name], err = policyfile.Sign([]byte(docs[name]), name, l.PolicyKey, time.Now(), 24*time.Hour); err != nil {
				return err
			}
		}
	}
	if l.db, err = store.Open(context.Background(), l.Database.Server); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			l.db.Close()
		}
	}()
	organisations := map[string]server.Organisation{}
	l.Stores = map[string]*store.Organisation{}
	for name, key := range map[string]ed25519.PrivateKey{"lab-org": l.SignKey, "client-b": l.SignKeyB} {
		o := server.Organisation{Engine: l.Engine, SigningKey: key}
		if k := l.TokenKeys[name]; k != nil {
			if o.Tokens, err = connector.NewBox(k); err != nil {
				return err
			}
		}
		o.Rules, o.Problem = policy.Verify(l.Signed[name], name, l.PolicyKey.Public().(ed25519.PublicKey), time.Now())
		records, err := l.db.Organisation(context.Background(), name)
		if err == nil {
			o.Store, l.Stores[name] = records, records
		} else if !errors.Is(err, store.ErrCorrupt) {
			return err
		}
		if c, there := l.SignIn[name]; there {
			o.SignIn = &c
		}
		organisations[name] = o
	}
	cert, key, err := l.CA.Server("localhost", "127.0.0.1")
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return err
	}
	l.Web = httptest.NewUnstartedServer(nil)
	if l.Server, err = server.New(server.Config{Organisations: organisations, Keys: l.Keys, Now: l.Now, Log: l.Log, Connector: l.Connector, Address: "https://" + l.Web.Listener.Addr().String()}); err != nil {
		l.Web.Listener.Close()
		return err
	}
	l.Web.Config.Handler = l.Server
	if wrap != nil {
		l.Web.Config.Handler = wrap(l.Server)
	}
	l.Web.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: l.Pool}
	l.Web.StartTLS()
	if l.Client != nil {
		l.Client.Base = l.Web.URL
	}
	return nil
}

// StopServer stops listening and closes the database.
func (l *Lab) StopServer() { l.Web.Close(); l.db.Close() }

// Close stops everything.
func (l *Lab) Close() { l.Gateway.Close(); l.StopServer(); l.Database.Remove() }

// GatewayClient creates a client with a new certificate for a gateway identity.
func (l *Lab) GatewayClient(organisation, id string) (*gateway.Client, error) {
	cert, key, err := l.CA.Gateway(organisation, id)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &gateway.Client{Base: l.Web.URL, ID: id, HTTP: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: l.Pool, Certificates: []tls.Certificate{pair}}}}}, nil
}

// Build puts an artifact in the registry and returns its pinned reference.
func (l *Lab) Build(content string) (string, error) {
	p := filepath.Join(l.Artifacts, "payments.tar")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		return "", err
	}
	d, err := artifact.HashFile(p)
	return "file:payments.tar@" + d, err
}

// Deployed returns what runs in the fake production, and how many deployments happened.
func (l *Lab) Deployed() (string, int) {
	app, _ := os.ReadFile(filepath.Join(l.Production, "app"))
	log, _ := os.ReadFile(filepath.Join(l.Production, "log"))
	return string(app), strings.Count(string(log), "\n")
}

// Call sends a request as a pipeline would, with nothing but HTTPS and JSON.
func (l *Lab) Call(method, path, key string, body any, into any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(method, l.Web.URL+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: l.Pool}}}
	res, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil || into == nil {
		return res.StatusCode, err
	}
	return res.StatusCode, json.Unmarshal(out, into)
}

// Ask requests a release of an artifact.
func (l *Lab) Ask(env, art string, params map[string]string) (server.Release, int, error) {
	var r server.Release
	code, err := l.Call("POST", "/api/v1/release-requests", l.Key, server.ReleaseRequest{Project: "payments", Environment: env, Artifact: art, Commit: "4f2a9c1", RunID: "lab-1", Params: params}, &r)
	return r, code, err
}

// Status reads a release again.
func (l *Lab) Status(id string) (server.Release, error) {
	var r server.Release
	code, err := l.Call("GET", "/api/v1/release-requests/"+id, l.Key, nil, &r)
	if err == nil && code != 200 {
		err = fmt.Errorf("status code %d", code)
	}
	return r, err
}

// Release asks and lets the gateway work once.
func (l *Lab) Release(env, art string) (server.Release, error) {
	r, code, err := l.Ask(env, art, map[string]string{"replicas": "2"})
	if err != nil || code != 201 {
		return r, errors.Join(err, fmt.Errorf("status code %d", code))
	}
	if err := l.Gateway.Once(context.Background(), l.Client); err != nil {
		return r, err
	}
	return l.Status(r.ID)
}
