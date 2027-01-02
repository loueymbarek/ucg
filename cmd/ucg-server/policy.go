//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"guardian/internal/citoken"
	"guardian/internal/pki"
	"guardian/internal/policy"
	"guardian/internal/policyfile"
	"guardian/internal/store"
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
	again := fs.String("again", "", "instead of -policy: a file of \"policy show -out\", to go back to that policy")
	oldKey := fs.String("old-key", "", "with -again: the policy-signing.pub that signed it, if the policy key was replaced")
	keyPath := fs.String("key", "", "policy-signing.key")
	org := fs.String("organisation", "", "organisation that the policy is for")
	out := fs.String("out", "", "signed file for the server; an older signed policy is replaced")
	passFile := fs.String("passphrase-file", "", passphraseHelp)
	days := fs.Int("days", 90, "days until the policy expires, at most 366")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *org == "" || *out == "" || *in+*again == "" {
		return errors.New("-policy or -again, -key, -organisation and -out are required")
	}
	if *in != "" && *again != "" {
		return errors.New("use only one of -policy and -again")
	}
	if *oldKey != "" && *again == "" {
		return errors.New("-old-key belongs to -again")
	}
	if *days < 1 || *days > 366 {
		return errors.New("-days must be 1 to 366")
	}
	doc, err := os.ReadFile(*in + *again) // one of them is empty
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
	by := key.Public().(ed25519.PublicKey)
	if *oldKey != "" {
		if by, err = pki.ReadPublic(*oldKey); err != nil {
			return err
		}
	}
	if old, err := os.ReadFile(*out); err == nil && !policyfile.IsSigned(old) {
		return fmt.Errorf("%s exists and is not a signed policy; nothing was written", *out)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	switch isSigned := policyfile.IsSigned(doc); {
	case *again != "":
		// The file comes from the server. So the administrator says what it is, not the
		// file itself, and it is only used when a policy key signed it before.
		old, err := policyfile.Verify(doc, *org, by, time.Now())
		if err != nil {
			return fmt.Errorf("the old policy: %w. If the policy key was replaced, add -old-key with the old policy-signing.pub", err)
		}
		fmt.Printf("Going back to the policy that was signed on %s.\n", old.SignedAt.Format(time.RFC3339))
		doc = []byte(old.Text)
	case isSigned:
		return fmt.Errorf("%s is a signed policy; to go back to it, use -again and not -policy", *in)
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
		switch e.Mode {
		case "observe":
			mode = ". OBSERVE MODE: a lower level is also allowed, approvals are not needed, and only UCG shows it"
		case "warn":
			mode = ". WARN MODE: a lower level is also allowed and approvals are not needed, with a warning"
		case "canary":
			mode = ". CANARY MODE: a lower level or a missing approval blocks only " + strings.Join(e.Canary, ", ")
		}
		people := "without any approval"
		if e.Approvals > 0 {
			people = fmt.Sprintf("after %d approval(s) within %d minutes, and always 2 when UCG does not know who started the run", e.Approvals, e.ApprovalMinutes)
		}
		fmt.Println(printable(fmt.Sprintf("  %s: %s may deploy through %s with level L%d or higher, %s%s", name, projects, e.Gateway, e.MinLevel, people, mode)))
		for _, check := range slices.Sorted(maps.Keys(e.Checks)) {
			c := e.Checks[check]
			version, except := "", ""
			if len(c.Versions) > 0 {
				version = " " + strings.Join(c.Versions, " or ")
			}
			if len(c.NotFor) > 0 {
				except = ", but not for " + strings.Join(c.NotFor, ", ")
			}
			if c.Cosign() {
				fmt.Println(printable(fmt.Sprintf("    needs %s: a Cosign signature of the %s%s", check, strings.TrimPrefix(c.Kind, "cosign_"), except)))
				continue
			}
			fmt.Println(printable(fmt.Sprintf("    needs the check %s by %s%s, at most %d hours old%s", check, c.Tool, version, c.MaxAge, except)))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.CISystems)) {
		set := r.CISystems[name]
		c, more := set.Claims, ""
		for _, claim := range slices.Sorted(maps.Keys(set.Require)) {
			more += fmt.Sprintf(", only when %s is %q", claim, set.Require[claim])
		}
		if len(set.Keys) > 0 {
			more += fmt.Sprintf(", with keys from this policy (sha256 %.16x)", sha256.Sum256(set.Keys))
		}
		if set.CA != "" {
			more += fmt.Sprintf(", with a private CA (sha256 %.16x)", sha256.Sum256([]byte(set.CA)))
		}
		fmt.Println(printable(fmt.Sprintf("  CI system %s: believes %s for %s, with the claims project=%s branch=%s pipeline_file=%s run=%s commit=%s starter=%s%s", name, set.Issuer, set.Audience, c.Project, c.Branch, c.PipelineFile, c.Run, c.Commit, c.Starter, more)))
	}
	for _, name := range slices.Sorted(maps.Keys(r.Pipelines)) {
		p := r.Pipelines[name]
		fmt.Println(printable(fmt.Sprintf("  pipeline %s: proves who it is (up to L%d) for %s, with %s: project %s, branch %s, pipeline file %s", name, r.CISystems[p.CISystem].Reaches(), strings.Join(p.Projects, ", "), r.CISystems[p.CISystem].Issuer, p.From.Project, p.From.Branch, p.From.PipelineFile)))
	}
	for _, name := range slices.Sorted(maps.Keys(r.EvidenceKeys)) {
		k, who := r.EvidenceKeys[name], "independent of the build job"
		if k.Signer == policyfile.SignerBuildJob {
			who = "held by the build job, so its evidence is marked as self-attested"
		}
		fmt.Println(printable(fmt.Sprintf("  evidence key %s (sha256 %.16s): may sign %s for %s; %s", name, k.ID, strings.Join(k.Checks, ", "), strings.Join(k.Projects, ", "), who)))
	}
	for _, w := range r.Warnings() {
		fmt.Println(printable("WARNING: weaker than recommended for production: " + w))
	}
	fmt.Println("Restart the server to use it.")
	return nil
}

// policyRecord shows the policies in the audit record. It changes nothing: to go
// back, the administrator signs an old policy again.
func policyRecord(action string, args []string) error {
	fs := flag.NewFlagSet("policy "+action, flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	org := fs.String("organisation", "", "organisation; not needed when the server has only one")
	version, out := "", ""
	if action == "show" {
		fs.StringVar(&version, "version", "", "version from \"policy history\", sha256:...")
		fs.StringVar(&out, "out", "", "new file for the signed policy; without it, the text is shown")
	}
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
	if action == "show" && version == "" {
		return errors.New("-version is required")
	}
	list, err := store.Policies(context.Background(), c.Database, *org)
	if err != nil {
		return err
	}
	if action == "history" {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "USED FROM\tVERSION\tSIGNED\tVALID UNTIL\tKEY\tNOTE")
		for i, p := range list {
			var notes []string
			if i == len(list)-1 {
				notes = append(notes, "newest")
			}
			if len(p.File) == 0 {
				notes = append(notes, "an older version of UCG did not keep the file")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", p.From.Format(time.RFC3339), printable(p.Version), p.SignedAt.UTC().Format(time.RFC3339), p.Expires.UTC().Format(time.RFC3339), printable(p.Signer), strings.Join(notes, "; "))
		}
		return w.Flush()
	}
	at := -1
	for i, p := range list { // the same version can be there again, signed later
		if p.Version == version && (at < 0 || len(p.File) > 0) {
			at = i
		}
	}
	if at < 0 {
		return errors.New("no policy with this version was used; see \"policy history\"")
	}
	text, err := policyfile.Text(list[at].File)
	if err != nil {
		return fmt.Errorf("the record has no file; versions of UCG before the policy history did not keep it: %w", err)
	}
	if out == "" {
		fmt.Fprintln(os.Stderr, "This text comes from the server. Its signature was not checked: only \"policy sign -again\" does that.")
		for line := range strings.Lines(text) {
			fmt.Println(printable(strings.ReplaceAll(strings.TrimRight(line, "\r\n"), "\t", "  "))) // the server could write anything there
		}
		return nil
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(list[at].File)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	fmt.Printf("Wrote %s. The server does not accept it as it is. To go back, sign it again where the policy key is: ucg-server policy sign -again %s ...\n", out, filepath.Base(out))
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
