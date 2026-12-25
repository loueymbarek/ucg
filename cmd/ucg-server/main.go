//go:build unix

// Command ucg-server receives release requests and signs grants.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"guardian/internal/ids"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/server"
	"guardian/internal/store"
)

const usage = `ucg-server init -dir <dir> [-host names] [-gateway id] [-organisation name]
                [-database address]
                                       create keys, certificates and settings
ucg-server migrate -config <file> -owner <address>
                                       prepare or upgrade the database, as its owner
ucg-server organisation add -owner <address> -name <n>
ucg-server organisation list -owner <address>
ucg-server run -config <file>          run the server
ucg-server key create -config <file> -project <p> -name <n> [-days 30]
ucg-server key revoke -config <file> -id <id>
`

const defaultDatabase = "postgres:///ucg?host=/var/run/postgresql&user=ucg_server"

type config struct {
	Organisation string `json:"organisation"`
	Listen       string `json:"listen"`
	Cert         string `json:"cert"`
	Key          string `json:"key"`
	ClientCA     string `json:"client_ca"`
	SigningKey   string `json:"signing_key"`
	Policy       string `json:"policy"`
	StateDir     string `json:"state_dir"`
	Database     string `json:"database"` // address of a PostgreSQL database
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "ucg-server:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) >= 1 && args[0] == "init":
		return initialise(args[1:])
	case len(args) >= 1 && args[0] == "migrate":
		return migrate(args[1:])
	case len(args) >= 2 && args[0] == "organisation" && (args[1] == "add" || args[1] == "list"):
		return organisation(args[1], args[2:])
	case len(args) >= 1 && args[0] == "run":
		return serve(args[1:])
	case len(args) >= 2 && args[0] == "key" && (args[1] == "create" || args[1] == "revoke"):
		return key(args[1], args[2:])
	}
	fmt.Fprint(os.Stderr, usage)
	return flag.ErrHelp
}

func load(path string) (config, error) {
	var c config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return c, fmt.Errorf("%s: data after the configuration", path)
	}
	if c.Database == "" {
		return c, fmt.Errorf("%s: \"database\" is missing. It is the address of a PostgreSQL database, for example %s", path, defaultDatabase)
	}
	base := filepath.Dir(path)
	for _, p := range []*string{&c.Cert, &c.Key, &c.ClientCA, &c.SigningKey, &c.Policy, &c.StateDir} {
		if *p == "" {
			return c, fmt.Errorf("%s: a path is missing", path)
		}
		if !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	return c, nil
}

func keyFile(c config) server.KeyFile {
	return server.KeyFile{Path: filepath.Join(c.StateDir, "pipeline-keys.json")}
}

func key(action string, args []string) error {
	fs := flag.NewFlagSet("key "+action, flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	project := fs.String("project", "", "project")
	name := fs.String("name", "", "name of the pipeline")
	days := fs.Int("days", 30, "days until the key expires")
	id := fs.String("id", "", "key to revoke")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	if action == "revoke" {
		return keyFile(c).Revoke(*id)
	}
	token, k, err := keyFile(c).Create(*project, *name, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "key %s for project %s, valid until %s. It is shown once; store it as a masked CI variable named UCG_KEY.\n", k.ID, k.Project, k.Expires.Format(time.DateOnly))
	fmt.Println(token)
	return nil
}

const ownerHelp = "address of the database with the user that owns it; the server never uses it"

func migrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	owner := fs.String("owner", "", ownerHelp)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	if *owner == "" {
		return errors.New("-owner is required")
	}
	user, err := store.User(c.Database)
	if err != nil {
		return err
	}
	if err := store.Migrate(context.Background(), *owner, user, c.Organisation); err != nil {
		return err
	}
	fmt.Printf("The database is ready for organisation %s. The server uses the database user %s.\n", c.Organisation, user)
	return nil
}

func organisation(action string, args []string) error {
	fs := flag.NewFlagSet("organisation "+action, flag.ContinueOnError)
	owner := fs.String("owner", "", ownerHelp)
	name := fs.String("name", "", "name of the new organisation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *owner == "" {
		return errors.New("-owner is required")
	}
	if action == "add" {
		return store.AddOrganisation(context.Background(), *owner, *name)
	}
	list, err := store.Organisations(context.Background(), *owner)
	for _, n := range list {
		fmt.Println(n)
	}
	return err
}

func serve(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	doc, err := os.ReadFile(c.Policy)
	if err != nil {
		return err
	}
	rules, err := policy.Load(doc)
	if err != nil {
		return err
	}
	sign, err := pki.ReadPrivate(c.SigningKey)
	if err != nil {
		return err
	}
	if _, err := pki.ReadSecret(c.Key); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return err
	}
	pool, err := pki.Pool(c.ClientCA)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	old := filepath.Join(c.StateDir, "audit.jsonl")
	if _, err := os.Lstat(old); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s has releases of an earlier version, and they are not imported. Keep the file as evidence: move it to another folder, then start again", old)
	}
	db, err := store.Open(context.Background(), c.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	records, err := db.Organisation(context.Background(), c.Organisation)
	if err != nil {
		return err
	}
	s, err := server.New(server.Config{Organisation: c.Organisation, Rules: rules, Keys: keyFile(c), SigningKey: sign, Store: records, Log: slog.Default()})
	if err != nil {
		return err
	}
	h := &http.Server{Addr: c.Listen, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- h.ListenAndServeTLS("", "") }()
	slog.Info("server started", "address", c.Listen)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return h.Shutdown(end)
	}
}

func initialise(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", "data", "new directory for the installation")
	hosts := fs.String("host", "localhost,127.0.0.1", "names and addresses of the server, separated by commas")
	gw := fs.String("gateway", "gateway-1", "gateway identity")
	org := fs.String("organisation", "my-organisation", "organisation")
	listen := fs.String("listen", "127.0.0.1:8443", "address to listen on")
	database := fs.String("database", defaultDatabase, "address of the PostgreSQL database, with the server's own user")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !ids.ValidName(*gw) || !ids.ValidName(*org) {
		return errors.New("gateway and organisation use lower-case letters, digits and hyphens")
	}
	if err := os.Mkdir(*dir, 0o700); err != nil {
		return err // never overwrite an installation
	}
	ca, err := pki.NewCA("UCG " + *org)
	if err != nil {
		return err
	}
	names := strings.Split(*hosts, ",")
	sCert, sKey, err := ca.Server(names...)
	if err != nil {
		return err
	}
	gCert, gKey, err := ca.Gateway(*gw)
	if err != nil {
		return err
	}
	caKey, err := ca.KeyPEM()
	if err != nil {
		return err
	}
	pub, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signPEM, err := pki.PrivatePEM(sign)
	if err != nil {
		return err
	}
	pubPEM, err := pki.PublicPEM(pub)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	js := func(v any) []byte {
		b, _ := json.MarshalIndent(v, "", "  ")
		return append(bytes.ReplaceAll(b, []byte(`\u0026`), []byte("&")), '\n') // for people who edit the file
	}
	files := []struct {
		name string
		data []byte
	}{
		{"offline/ca.key", caKey},
		{"server/ca.crt", ca.PEM}, {"server/server.crt", sCert}, {"server/server.key", sKey}, {"server/grant-signing.key", signPEM},
		{"server/server.json", js(config{*org, *listen, "server.crt", "server.key", "ca.crt", "grant-signing.key", "policy.json", "state", *database})},
		{"server/policy.json", js(policy.Rules{Environments: map[string]policy.Environment{"production": {Gateway: *gw, Projects: []string{}, MinLevel: 2, Mode: "enforce"}}})},
		{"gateway/ca.crt", ca.PEM}, {"gateway/gateway.crt", gCert}, {"gateway/gateway.key", gKey}, {"gateway/grant-signing.pub", pubPEM},
		{"gateway/gateway.json", js(map[string]any{"id": *gw, "organisation": *org, "server": "https://" + names[0] + ":" + port, "ca": "ca.crt", "cert": "gateway.crt", "key": "gateway.key",
			"grant_keys": []string{"grant-signing.pub"}, "state_dir": "state", "artifact_dir": "artifacts", "secret_dir": "secrets", "commands": []any{}})},
	}
	for _, f := range files {
		p := filepath.Join(*dir, f.name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, f.data, 0o600); err != nil {
			return err
		}
	}
	fmt.Printf(`Created %[1]s:
  offline/   the CA key. Move it to a safe place away from both machines.
  server/    everything the server needs
  gateway/   everything the gateway needs. Move it to its own machine or user.
Next: list your projects in server/policy.json and register a deployment command in gateway/gateway.json.
`, *dir)
	return nil
}
