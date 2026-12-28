//go:build unix

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"guardian/internal/citoken"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
)

// policyKeyFiles makes a key that signs policies: first the private file, then the public one.
func policyKeyFiles(pass []byte) ([]file, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	keyPEM, err := pki.Encrypt(key, pass)
	if err != nil {
		return nil, err
	}
	pubPEM, err := pki.PublicPEM(pub)
	return []file{{"policy-signing.key", keyPEM}, {"policy-signing.pub", pubPEM}}, err
}

func policyKey(args []string) error {
	fs := flag.NewFlagSet("policy key", flag.ContinueOnError)
	out := fs.String("out", "", "new folder, away from the server")
	passFile := fs.String("passphrase-file", "", passphraseHelp)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	pass, err := passphrase(*passFile, "the new policy key", true)
	if err != nil {
		return err
	}
	files, err := policyKeyFiles(pass)
	if err != nil {
		return err
	}
	if err := writeFiles(*out, files); err != nil {
		return err
	}
	fmt.Printf("Created %s. Keep policy-signing.key there. Copy only policy-signing.pub: to the folder of the organisation on the server, and to its gateways.\n", *out)
	return nil
}

func policySign(args []string) error {
	fs := flag.NewFlagSet("policy sign", flag.ContinueOnError)
	in := fs.String("policy", "", "policy.json")
	keyPath := fs.String("key", "", "policy-signing.key")
	org := fs.String("organisation", "", "organisation that the policy is for")
	out := fs.String("out", "", "signed file for the server; an older signed policy is replaced")
	passFile := fs.String("passphrase-file", "", passphraseHelp)
	days := fs.Int("days", 90, "days until the policy expires, at most 366")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *keyPath == "" || *org == "" || *out == "" {
		return errors.New("-policy, -key, -organisation and -out are required")
	}
	if *days < 1 || *days > 366 {
		return errors.New("-days must be 1 to 366")
	}
	doc, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	pass, err := passphrase(*passFile, *keyPath, false)
	if err != nil {
		return err
	}
	key, err := pki.ReadPrivate(*keyPath, pass)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(*out); err == nil && !policyfile.IsSigned(old) {
		return fmt.Errorf("%s exists and is not a signed policy; nothing was written", *out)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	signed, err := policyfile.Sign(doc, *org, key, time.Now(), time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	r, err := policy.Verify(signed, *org, key.Public().(ed25519.PublicKey), time.Now())
	if err != nil {
		return err
	}
	for name, set := range r.CISystems {
		if _, err := citoken.New(set, time.Now); err != nil {
			return fmt.Errorf("policy: CI system %s: %w", name, err)
		}
	}
	if err := replace(*out, signed, nil); err != nil {
		return err
	}
	fmt.Printf("Signed for %s, valid until %s:\n", *org, r.Expires.Format(time.DateOnly))
	for _, name := range slices.Sorted(maps.Keys(r.Environments)) {
		e, projects, mode := r.Environments[name], "NOBODY", ""
		if len(e.Projects) > 0 {
			projects = strings.Join(e.Projects, ", ")
		}
		if e.Mode == "observe" {
			mode = ". OBSERVE MODE: a lower level is also allowed"
		}
		fmt.Println(printable(fmt.Sprintf("  %s: %s may deploy through %s with level L%d or higher%s", name, projects, e.Gateway, e.MinLevel, mode)))
	}
	for _, name := range slices.Sorted(maps.Keys(r.Pipelines)) {
		p := r.Pipelines[name]
		fmt.Println(printable(fmt.Sprintf("  pipeline %s: proves who it is (L2) for %s, with %s: project %s, branch %s, pipeline file %s", name, strings.Join(p.Projects, ", "), r.CISystems[p.CISystem].Issuer, p.From.Project, p.From.Branch, p.From.PipelineFile)))
	}
	for _, w := range r.Warnings() {
		fmt.Println(printable("WARNING: weaker than recommended for production: " + w))
	}
	fmt.Println("Restart the server to use it.")
	return nil
}

// replace writes a file completely or not at all. When root runs it, the file gets
// this owner, or stays with the one it has.
func replace(path string, data []byte, owner *syscall.Stat_t) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if st, err := os.Lstat(path); err == nil && owner == nil {
		owner, _ = st.Sys().(*syscall.Stat_t)
	}
	if owner != nil && os.Geteuid() == 0 {
		if err := tmp.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
			return errors.Join(err, tmp.Close())
		}
	}
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
