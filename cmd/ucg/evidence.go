package main

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/evidence"
)

// signEvidence writes the result of a check as signed evidence. It needs no server.
func signEvidence(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("ucg evidence sign", flag.ContinueOnError)
	fs.SetOutput(errw)
	keyFile := fs.String("key", "", "file with the private evidence key (PEM, PKCS #8)")
	check := fs.String("check", "", "name of the check, as in the policy")
	tool := fs.String("tool", "", "name of the tool")
	version := fs.String("tool-version", "", "version of the tool")
	status := fs.String("status", "", "passed, failed, skipped or incomplete")
	art := fs.String("artifact", "", "the file that was checked, with digest: file:<name>@sha256:... or <image>@sha256:...")
	commit := fs.String("commit", firstEnv(commitVariables...), "source revision")
	runID := fs.String("run", firstEnv(runVariables...), "pipeline run")
	report := fs.String("report", "", "file with the complete result; only its digest is signed")
	to := fs.String("out", "evidence.json", "new file for the signed evidence")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	err := func() error {
		if fs.NArg() > 0 {
			return errors.New("there must be no extra arguments")
		}
		key, err := privateKey(*keyFile)
		if err != nil {
			return err
		}
		ref, err := artifact.Parse(*art)
		if err != nil {
			return err
		}
		r := evidence.Result{Check: *check, Tool: evidence.Tool{Name: *tool, Version: *version}, Commit: *commit, Run: *runID, Status: *status, Finished: time.Now().Truncate(time.Second)}
		if *report != "" {
			d, err := artifact.HashFile(*report)
			if err != nil {
				return err
			}
			r.Report = &evidence.Report{SHA256: strings.TrimPrefix(d, "sha256:")}
		}
		s, err := evidence.Statement(r, []string{ref.Digest})
		if err != nil {
			return err
		}
		b, err := evidence.Seal(s, key)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // never the key or a report
		if err != nil {
			return err
		}
		_, err = f.Write(append(b, '\n'))
		return errors.Join(err, f.Close())
	}()
	if err != nil {
		fmt.Fprintln(errw, "ucg:", err)
		return exitUsage
	}
	fmt.Fprintf(out, "signed: %s %s, in %s\n", *check, *status, *to)
	return 0
}

// privateKey never repeats what is in the file.
func privateKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(b); block != nil && block.Type == "PRIVATE KEY" {
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				return s, nil
			}
		}
	}
	return nil, errors.New(path + " is not a private key in PEM format (PKCS #8)")
}

func sendEvidence(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("ucg evidence send", flag.ContinueOnError)
	fs.SetOutput(errw)
	server := fs.String("server", os.Getenv("UCG_SERVER"), "server address, or UCG_SERVER")
	ca := fs.String("ca", os.Getenv("UCG_CA"), "file with the server's CA certificate, or UCG_CA")
	project := fs.String("project", "", "project")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(errw, "ucg: name one file with signed evidence")
		return exitUsage
	}
	file, err := os.ReadFile(fs.Arg(0))
	var body []byte
	if err == nil {
		body, err = json.Marshal(map[string]any{"project": *project, "evidence": json.RawMessage(file)})
	}
	if err != nil {
		fmt.Fprintf(errw, "ucg: cannot read signed evidence from %s: %v\n", fs.Arg(0), err)
		return exitUsage
	}
	c, _, ok := connect(*server, *ca, "/api/v1/evidence", errw)
	if !ok {
		return exitUsage
	}
	var kept struct {
		ID   string `json:"id"`
		Self bool   `json:"self_attested"`
	}
	// The same evidence is saved once, so it can be sent again.
	for try := 1; ; try++ {
		err = c.call("POST", "", body, &kept, func() bool { return kept.ID != "" })
		if err == nil || try == 4 || !temporary(err) {
			break
		}
		time.Sleep(time.Duration(try) * pause)
	}
	if err != nil {
		return explain(err, errw)
	}
	fmt.Fprintf(out, "evidence %s was saved\n", kept.ID)
	if kept.Self {
		fmt.Fprintln(errw, "note: only the build job signed it, so UCG marks it as self-attested")
	}
	return 0
}
