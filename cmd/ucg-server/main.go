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
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"guardian/internal/ids"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
	"guardian/internal/server"
	"guardian/internal/signin"
	"guardian/internal/store"
)

const usage = `ucg-server init -dir <dir> [-host names] [-gateway id] [-organisation name]
                [-database address]
                                       create keys, certificates and settings
ucg-server migrate -config <file> -owner <address>
                                       prepare or upgrade the database, as its owner
ucg-server organisation add -owner <address> -name <n>
ucg-server organisation list -owner <address>
ucg-server organisation init -config <file> -name <n> -gateway <id> -ca-key <file> -out <dir>
                [-server https://...]  create the files of an organisation and of its gateway
ucg-server policy key -out <dir>       create a policy key, away from the server
ucg-server policy sign -policy <file> -key <file> -organisation <n> -out <file> [-days 90]
                                       check a policy, show it and sign it
ucg-server policy sign -again <file> [-old-key <file>] -key <file> -organisation <n> -out <file>
                                       go back to a policy of "policy show -out"
ucg-server policy history -config <file> [-organisation <o>]
                                       show every policy that was used
ucg-server policy show -config <file> [-organisation <o>] -version <v> [-out <file>]
                                       show a used policy, or write its signed file to go back
ucg-server run -config <file>          run the server
ucg-server encrypt -key <file>         encrypt a signing key of an earlier version
ucg-server connection key -config <file> [-organisation <o>]
                                       make the key that encrypts the tokens of connections
ucg-server key create -config <file> [-organisation <o>] -project <p> -name <n> [-days 30]
ucg-server key revoke -config <file> -id <id>
ucg-server member add -config <file> [-organisation <o>] -owner <ID> [-approves <environments>] [-account <issuer>=<claim>:<value>]
                                       make a person a tenant owner; stop the server first
ucg-server audit timeline -config <file> [-organisation <o>] -id <release>
                                       show who asked for a release and what happened
ucg-server audit verify -config <file> [-organisation <o>]
                                       check all records of an organisation
`

const defaultDatabase = "postgres:///ucg?host=/var/run/postgresql&user=ucg_server"

type config struct {
	Organisations   []string `json:"organisations"`
	OrganisationDir string   `json:"organisation_dir"` // one folder for each: policy.signed.json, policy-signing.pub, grant-signing.key, and sign-in.json when people sign in
	Listen          string   `json:"listen"`
	Address         string   `json:"public_address"` // https://..., needed when people sign in
	Cert            string   `json:"cert"`
	Key             string   `json:"key"`
	ClientCA        string   `json:"client_ca"`
	StateDir        string   `json:"state_dir"`
	PassphraseFile  string   `json:"passphrase_file"` // opens each grant-signing.key; keep it away from backups of the keys
	Database        string   `json:"database"`        // address of a PostgreSQL database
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
	case len(args) >= 2 && args[0] == "policy" && args[1] == "key":
		return policyKey(args[2:])
	case len(args) >= 2 && args[0] == "policy" && args[1] == "sign":
		return policySign(args[2:])
	case len(args) >= 2 && args[0] == "policy" && (args[1] == "history" || args[1] == "show"):
		return policyRecord(args[1], args[2:])
	case len(args) >= 1 && args[0] == "encrypt":
		return encrypt(args[1:])
	case len(args) >= 1 && args[0] == "init":
		return initialise(args[1:])
	case len(args) >= 1 && args[0] == "migrate":
		return migrate(args[1:])
	case len(args) >= 2 && args[0] == "organisation" && (args[1] == "add" || args[1] == "list"):
		return organisation(args[1], args[2:])
	case len(args) >= 2 && args[0] == "organisation" && args[1] == "init":
		return organisationInit(args[2:])
	case len(args) >= 1 && args[0] == "run":
		return serve(args[1:])
	case len(args) >= 2 && args[0] == "key" && (args[1] == "create" || args[1] == "revoke"):
		return key(args[1], args[2:])
	case len(args) >= 2 && args[0] == "connection" && args[1] == "key":
		return connectionKey(args[2:])
	case len(args) >= 2 && args[0] == "member" && args[1] == "add":
		return memberAdd(args[2:])
	case len(args) >= 2 && args[0] == "audit" && (args[1] == "timeline" || args[1] == "verify"):
		return audit(args[1], args[2:])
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
	if len(c.Organisations) == 0 {
		return c, fmt.Errorf("%s: \"organisations\" is empty", path)
	}
	for i, o := range c.Organisations {
		if !ids.ValidName(o) || slices.Contains(c.Organisations[:i], o) {
			return c, fmt.Errorf("%s: organisation %q is not valid or is there twice", path, o)
		}
	}
	if c.PassphraseFile == "" {
		return c, fmt.Errorf("%s: \"passphrase_file\" is missing. It is the file with the passphrase of the signing keys on the server; see docs/keys.md", path)
	}
	base := filepath.Dir(path)
	for _, p := range []*string{&c.Cert, &c.Key, &c.ClientCA, &c.OrganisationDir, &c.StateDir, &c.PassphraseFile} {
		if *p == "" {
			return c, fmt.Errorf("%s: a path is missing", path)
		}
		if !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	return c, nil
}

// keyFile has another name than before task 1.3. The older program ignores the
// organisation of a key, and would accept the keys of every client as its own.
func keyFile(c config) server.KeyFile {
	return server.KeyFile{Path: filepath.Join(c.StateDir, "organisation-keys.json")}
}

// choose fills in the only organisation, or checks the given one.
func choose(c config, org *string) error {
	if *org == "" && len(c.Organisations) == 1 {
		*org = c.Organisations[0]
	}
	if !slices.Contains(c.Organisations, *org) {
		return fmt.Errorf("-organisation must be one of: %s", strings.Join(c.Organisations, ", "))
	}
	return nil
}

func audit(action string, args []string) error {
	fs := flag.NewFlagSet("audit "+action, flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	org := fs.String("organisation", "", "organisation; not needed when the server has only one")
	id := fs.String("id", "", "release, rel_...")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	if err := choose(c, org); err != nil {
		return err
	}
	if (action == "timeline") != (*id != "") {
		return errors.New("-id is needed for a timeline, and only there")
	}
	chain, list, err := store.Audit(context.Background(), c.Database, *org, *id)
	if err != nil {
		return err
	}
	if action == "timeline" {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "TIME\tWHO\tWHAT\tTARGET\tDETAIL")
		for _, e := range list {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Time.Format(time.RFC3339), printable(e.Actor), e.Action, printable(e.Target), printable(e.Detail))
		}
		return w.Flush()
	}
	fmt.Printf("%s: %d events, no damage found. Last hash: %s\nCompare them with an earlier note kept outside this database.\n", *org, chain.Events, chain.Head)
	return nil
}

// printable makes text of a pipeline harmless for a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, s)
}

func key(action string, args []string) error {
	fs := flag.NewFlagSet("key "+action, flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	org := fs.String("organisation", "", "organisation; not needed when the server has only one")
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
	if err := choose(c, org); err != nil {
		return err
	}
	token, k, err := keyFile(c).Create(*org, *project, *name, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "key %s for organisation %s, project %s, valid until %s. It is shown once; store it as a masked CI variable named UCG_KEY.\n", k.ID, k.Organisation, k.Project, k.Expires.Format(time.DateOnly))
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
	if err := store.Migrate(context.Background(), *owner, user, c.Organisations[0]); err != nil {
		return err
	}
	fmt.Printf("The database is ready. The server uses the database user %s.\n", user)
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

func readOrganisation(dir, name string, pass []byte) (o server.Organisation, err error) {
	if o.SigningKey, err = pki.ReadPrivate(filepath.Join(dir, "grant-signing.key"), pass); err != nil {
		return o, err
	}
	o.Rules, o.Problem = readPolicy(dir, name)
	o.SignIn, o.SignInProblem = signin.Read(dir)
	// Without this key the releases still work.
	if o.Tokens, err = readTokenKey(dir, pass); errors.Is(err, os.ErrNotExist) {
		slog.Info("there is no key for the tokens of connections; make one with ucg-server connection key", "organisation", name)
	} else if err != nil {
		slog.Error("the key for the tokens of connections cannot be used, so nobody can add a connection", "organisation", name, "error", err)
	}
	return o, nil
}

// readPolicy returns the signed policy of an organisation. An error stops only
// this organisation.
func readPolicy(dir, name string) (*policy.Rules, error) {
	pub, err := pki.ReadPublic(filepath.Join(dir, "policy-signing.pub"))
	if err != nil {
		return nil, err
	}
	file, err := os.ReadFile(filepath.Join(dir, "policy.signed.json"))
	if err != nil {
		return nil, fmt.Errorf("the policy must be signed with ucg-server policy sign: %w", err)
	}
	return policy.Verify(file, name, pub, time.Now())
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
	pass, err := pki.ReadPassphrase(c.PassphraseFile)
	if err != nil {
		return err
	}
	organisations := map[string]server.Organisation{}
	for _, name := range c.Organisations {
		o, err := readOrganisation(filepath.Join(c.OrganisationDir, name), name, pass)
		if err != nil {
			return fmt.Errorf("organisation %s: %w", name, err)
		}
		organisations[name] = o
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
	for name, o := range organisations {
		records, err := db.Organisation(context.Background(), name)
		if errors.Is(err, store.ErrCorrupt) {
			slog.Error(server.Refused, "organisation", name, "error", err)
			continue
		}
		if err != nil {
			return err
		}
		o.Store = records
		organisations[name] = o
	}
	s, err := server.New(server.Config{Organisations: organisations, Keys: keyFile(c), Address: c.Address, Log: slog.Default()})
	if err != nil {
		return err
	}
	if s.Usable() == 0 {
		return errors.New("no organisation has usable records and a valid policy; the reasons are above")
	}
	h := &http.Server{Addr: c.Listen, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s.RecordKeys(ctx)
	go s.WatchKeys(ctx, 5*time.Second)
	go s.Sync(ctx)
	go func() {
		for {
			s.CheckPolicies()
			s.DeleteOldConnections(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(6 * time.Hour):
			}
		}
	}()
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

func initialise(args []string) (err error) {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", "data", "new directory for the installation")
	hosts := fs.String("host", "localhost,127.0.0.1", "names and addresses of the server, separated by commas")
	gw := fs.String("gateway", "gateway-1", "gateway identity")
	org := fs.String("organisation", "my-organisation", "organisation")
	listen := fs.String("listen", "127.0.0.1:8443", "address to listen on")
	database := fs.String("database", defaultDatabase, "address of the PostgreSQL database, with the server's own user")
	passFile := fs.String("passphrase-file", "", passphraseHelp)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !ids.ValidName(*gw) || !ids.ValidName(*org) {
		return errors.New("gateway and organisation use lower-case letters, digits and hyphens")
	}
	if _, err := os.Lstat(*dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s exists already", *dir) // before asking for a passphrase
	}
	pass, err := passphrase(*passFile, "the CA key and the policy key, which stay offline", true)
	if err != nil {
		return err
	}
	serverPass := []byte(rand.Text() + rand.Text())
	if err := os.Mkdir(*dir, 0o700); err != nil {
		return err // never overwrite an installation
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(*dir)) // made just now, by this command
		}
	}()
	ca, err := pki.NewCA("UCG " + *org)
	if err != nil {
		return err
	}
	names := strings.Split(*hosts, ",")
	sCert, sKey, err := ca.Server(names...)
	if err != nil {
		return err
	}
	caKey, err := ca.EncryptedKey(pass)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	orgFiles, gwFiles, policyFiles, err := organisationFiles(ca, *org, *gw, "https://"+names[0]+":"+port, pass, serverPass)
	if err != nil {
		return err
	}
	if err := writeFiles(filepath.Join(*dir, "offline"), []file{{"ca.key", caKey}}); err != nil {
		return err
	}
	if err := writeFiles(filepath.Join(*dir, "offline", *org), policyFiles); err != nil {
		return err
	}
	if err := writeFiles(filepath.Join(*dir, "server"), []file{
		{"ca.crt", ca.PEM}, {"server.crt", sCert}, {"server.key", sKey},
		{"server.json", js(config{Organisations: []string{*org}, OrganisationDir: "organisations", Listen: *listen, Cert: "server.crt", Key: "server.key", ClientCA: "ca.crt", StateDir: "state", PassphraseFile: "../server-passphrase/passphrase", Database: *database})},
	}); err != nil {
		return err
	}
	if err := writeFiles(filepath.Join(*dir, "server-passphrase"), []file{{"passphrase", append(serverPass, '\n')}}); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(*dir, "server", "organisations"), 0o700); err != nil {
		return err
	}
	if err := writeFiles(filepath.Join(*dir, "server", "organisations", *org), orgFiles); err != nil {
		return err
	}
	if err := writeFiles(filepath.Join(*dir, "gateway"), gwFiles); err != nil {
		return err
	}
	fmt.Printf(`Created %[1]s:
  offline/   the CA key, the policy and its key. Move it to a safe place away from both machines.
  server/    everything the server needs, except:
  server-passphrase/   the passphrase of the server's signing key. Keep it out of the backups of server/, and
             put its new place in "passphrase_file" in server.json (docs/keys.md).
  gateway/   everything the gateway needs. Move it to its own machine or user.
Next:
  1. List your projects in offline/%[2]s/policy.json and sign it:
     ucg-server policy sign -policy %[1]s/offline/%[2]s/policy.json -key %[1]s/offline/%[2]s/policy-signing.key \
       -organisation %[2]s -out %[1]s/server/organisations/%[2]s/policy.signed.json
  2. Register a deployment command in gateway/gateway.json.
`, *dir, *org)
	return nil
}

type file struct {
	name string
	data []byte
}

func js(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return append(bytes.ReplaceAll(b, []byte(`\u0026`), []byte("&")), '\n') // for people who edit the file
}

// writeFiles makes a new folder with these files, or leaves nothing. It never
// overwrites a folder.
func writeFiles(dir string, files []file) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			return errors.Join(err, os.RemoveAll(dir))
		}
	}
	return nil
}

// organisationFiles makes a signing key and a gateway identity, and the files that
// the server, the gateway and the administrator need for one organisation. pass is
// for the key that stays offline, serverPass for the one on the server.
func organisationFiles(ca *pki.CA, org, gw, address string, pass, serverPass []byte) (serverFiles, gatewayFiles, policyFiles []file, err error) {
	cert, key, err := ca.Gateway(org, gw)
	if err != nil {
		return nil, nil, nil, err
	}
	pub, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	signPEM, err := pki.Encrypt(sign, serverPass)
	if err != nil {
		return nil, nil, nil, err
	}
	tokenKey, err := pki.NewTokenKey(serverPass)
	if err != nil {
		return nil, nil, nil, err
	}
	pubPEM, err := pki.PublicPEM(pub)
	if err != nil {
		return nil, nil, nil, err
	}
	if policyFiles, err = policyKeyFiles(pass); err != nil {
		return nil, nil, nil, err
	}
	policyFiles = append(policyFiles, file{"policy.json", js(policyfile.Policy{Environments: map[string]policy.Environment{"production": {Gateway: gw, Projects: []string{}, MinLevel: 2, Mode: "enforce"}}})})
	serverFiles = []file{
		{"grant-signing.key", signPEM},
		{tokenKeyFile, tokenKey},
		policyFiles[1], // only the public key
	}
	gatewayFiles = []file{
		{"ca.crt", ca.PEM}, {"gateway.crt", cert}, {"gateway.key", key}, {"grant-signing.pub", pubPEM}, policyFiles[1],
		{"gateway.json", js(map[string]any{"id": gw, "organisation": org, "server": address, "ca": "ca.crt", "cert": "gateway.crt", "key": "gateway.key",
			"grant_keys": []string{"grant-signing.pub"}, "policy_key": "policy-signing.pub", "state_dir": "state", "artifact_dir": "artifacts", "secret_dir": "secrets", "commands": []any{}})},
	}
	return serverFiles, gatewayFiles, policyFiles, nil
}

func organisationInit(args []string) error {
	fs := flag.NewFlagSet("organisation init", flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	name := fs.String("name", "", "name of the organisation")
	gw := fs.String("gateway", "gateway-1", "gateway identity")
	caKey := fs.String("ca-key", "", "the CA key, which is kept offline")
	out := fs.String("out", "", "new folder for the gateway")
	address := fs.String("server", "", "address of the server for the gateway, https://...")
	passFile := fs.String("passphrase-file", "", passphraseHelp)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	if *caKey == "" || *out == "" || !strings.HasPrefix(*address, "https://") {
		return errors.New("-ca-key, -out and -server https://... are required")
	}
	key, err := pki.ReadSecret(*caKey)
	if err != nil {
		return err
	}
	cert, err := os.ReadFile(c.ClientCA)
	if err != nil {
		return err
	}
	serverPass, err := pki.ReadPassphrase(c.PassphraseFile)
	if err != nil {
		return err
	}
	pass, err := passphrase(*passFile, "the CA key; the new policy key gets it too", false)
	if err != nil {
		return err
	}
	ca, err := pki.LoadCA(cert, key, pass)
	if err != nil {
		return err
	}
	orgFiles, gwFiles, policyFiles, err := organisationFiles(ca, *name, *gw, *address, pass, serverPass)
	if err != nil {
		return err
	}
	dir := filepath.Join(c.OrganisationDir, *name)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s exists already", dir)
	}
	if err := os.MkdirAll(c.OrganisationDir, 0o700); err != nil {
		return err
	}
	if err := writeFiles(*out, gwFiles); err != nil {
		return err
	}
	if err := writeFiles(dir, orgFiles); err != nil {
		return errors.Join(err, os.RemoveAll(*out)) // made just now, by this command
	}
	offline := filepath.Join(filepath.Dir(*caKey), *name)
	if err := writeFiles(offline, policyFiles); err != nil {
		return errors.Join(err, os.RemoveAll(*out), os.RemoveAll(dir))
	}
	fmt.Printf(`Created %[1]s for the server, %[2]s for the gateway, and %[5]s with the policy and its key. Next:
  1. Move the gateway folder to the gateway's own machine or user.
  2. Register a deployment command in gateway.json. List the projects in %[5]s/policy.json and sign it with
     "ucg-server policy sign", with -out %[1]s/policy.signed.json.
  3. Run "ucg-server organisation add", if the database does not have %[3]s yet.
  4. Add "%[3]s" to "organisations" in %[4]s and restart the server.
Put the CA key and the policy key in their safe place.
`, dir, *out, *name, *path, offline)
	return nil
}
