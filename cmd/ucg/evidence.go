package main

import (
	"cmp"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/evidence"
	"guardian/internal/report"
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
	whole := fs.String("report", "", "file with the complete result; only its digest is signed")
	scan := fs.String("sarif", "", "file with the results in SARIF: gives the tool, the status and -report")
	failFrom := fs.String("fail-from", "note", "with -sarif, the lowest level that makes the check fail: note, warning or error")
	sbom := fs.String("sbom", "", "file with the list of parts in CycloneDX or SPDX: gives the tool, the status and -report")
	declared := fs.String("declared", "", "with -sbom, file with the list of parts that the project declares: every other part makes the check fail")
	var allow []string
	fs.Func("allow", "with -declared, a part that may be there without being declared, like pkg:golang/stdlib; can be there more than once", func(s string) error {
		allow = append(allow, s)
		return nil
	})
	listTo := fs.String("parts-out", "", "with -sbom, new file for the signed list itself")
	to := fs.String("out", "evidence.json", "new file for the signed evidence")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	note := ""
	err := func() (err error) {
		if fs.NArg() > 0 {
			return errors.New("there must be no extra arguments")
		}
		if (*scan != "" || *sbom != "") && (*status != "" || *whole != "" || *scan != "" && *sbom != "") {
			return errors.New("-sarif and -sbom give the status and the report, so use one of them alone")
		}
		if *listTo != "" && (*sbom == "" || *listTo == *to) {
			return errors.New("-parts-out needs -sbom, and another file than -out")
		}
		empty := ""
		fs.Visit(func(f *flag.Flag) { // an empty variable of the pipeline must not switch a comparison off
			if slices.Contains([]string{"sarif", "sbom", "declared", "parts-out"}, f.Name) && f.Value.String() == "" {
				empty = f.Name
			}
		})
		if empty != "" {
			return fmt.Errorf("-%s is there, and it names no file", empty)
		}
		if *declared != "" && *sbom == "" || len(allow) > 0 && *declared == "" {
			return errors.New("-declared needs -sbom, and -allow needs -declared")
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
		if *whole != "" {
			d, err := artifact.HashFile(*whole)
			if err != nil {
				return err
			}
			r.Report = &evidence.Report{SHA256: strings.TrimPrefix(d, "sha256:")}
		}
		var list []byte
		if *scan != "" {
			if note, err = fromSARIF(&r, *scan, *failFrom); err != nil {
				return err
			}
		}
		if *sbom != "" {
			var found report.SBOM
			if found, list, note, err = fromSBOM(&r, *sbom, ref.Digest, *listTo != ""); err != nil {
				return err
			}
			if *declared != "" {
				more, err := compare(&r, found, *declared, allow)
				if err != nil {
					return err
				}
				note += "\n" + more
			}
		}
		*status = r.Status
		s, err := evidence.Statement(r, []string{ref.Digest})
		if err != nil {
			return err
		}
		b, err := evidence.Seal(s, key)
		if err != nil {
			return err
		}
		if list != nil {
			if list, err = evidence.Seal(list, key); err == nil {
				err = writeNew(*listTo, list)
			}
			if err != nil {
				return err
			}
		}
		if err := writeNew(*to, b); err != nil {
			if list != nil {
				os.Remove(*listTo) // it is from now, and nobody may use half of the answer
			}
			return err
		}
		return nil
	}()
	if err != nil {
		fmt.Fprintln(errw, "ucg:", err)
		return exitUsage
	}
	fmt.Fprintf(out, "signed: %s %s, in %s\n", *check, *status, *to)
	if note != "" {
		fmt.Fprintln(out, note)
	}
	return 0
}

func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // never the key or a report
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

func readReport(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, report.MaxFile+1))
}

// reported reads a report, and notes its digest and what it says about its tool and time. What was
// said on the command line stays: some tools write a wrong version.
func reported(r *evidence.Result, path string, read func([]byte) (report.Tool, time.Time, error)) error {
	b, err := readReport(path)
	if err != nil {
		return err
	}
	tool, at, err := read(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	r.Tool = evidence.Tool{Name: cmp.Or(r.Tool.Name, tool.Name), Version: cmp.Or(r.Tool.Version, tool.Version)}
	if !at.IsZero() {
		r.Finished = at
	}
	r.Report = &evidence.Report{SHA256: fmt.Sprintf("%x", sha256.Sum256(b))}
	return nil
}

func fromSARIF(r *evidence.Result, path, failFrom string) (note string, err error) {
	var s report.Scan
	signed := r.Finished
	err = reported(r, path, func(b []byte) (_ report.Tool, _ time.Time, err error) {
		s, err = report.SARIF(b)
		return s.Tool, s.Finished, err
	})
	r.Findings = &evidence.Findings{Findings: s.Findings, FailFrom: failFrom}
	switch {
	case s.Findings.From(failFrom) > 0:
		r.Status = "failed"
		if r.Finished = s.Newest; s.Newest.IsZero() { // a failure must not look older than it is
			r.Finished = signed
		}
	case s.Incomplete != "":
		r.Status = "incomplete"
	default:
		r.Status = "passed"
	}
	f := s.Findings
	note = fmt.Sprintf("found: %d errors, %d warnings, %d notes; %d suppressed", f.Error, f.Warning, f.Note, f.Suppressed)
	if s.Incomplete != "" {
		note += "; not complete: " + s.Incomplete
	}
	return note, err
}

// fromSBOM also returns the list itself, when somebody wants it.
func fromSBOM(r *evidence.Result, path, digest string, whole bool) (s report.SBOM, list []byte, note string, err error) {
	err = reported(r, path, func(b []byte) (_ report.Tool, _ time.Time, err error) {
		s, err = report.ReadSBOM(b)
		return s.Tool, s.Created, err
	})
	r.Parts, r.Status = &s.Parts, "passed"
	if s.Incomplete != "" {
		r.Status = "incomplete"
	}
	if err == nil && whole {
		list, err = evidence.ListStatement(s, []string{digest}, time.Now())
	}
	note = fmt.Sprintf("%s with %d parts; %d without a version, %d without a purl", s.Format, s.Count, s.NoVersion, s.NoID)
	if s.Incomplete != "" {
		note += "; not complete: " + s.Incomplete
	}
	return s, list, note, err
}

// compare decides with the declared list, too. It returns what people want to know.
func compare(r *evidence.Result, found report.SBOM, path string, allow []string) (note string, err error) {
	signed := time.Now().Truncate(time.Second)
	b, err := readReport(path)
	if err != nil {
		return "", err
	}
	declared, err := report.ReadSBOM(b)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	c, d, err := report.Compare(found, declared, allow)
	if err != nil {
		return "", err
	}
	r.Dependencies = &evidence.Dependencies{Comparison: c, SHA256: fmt.Sprintf("%x", sha256.Sum256(b))}
	if !declared.Created.IsZero() && declared.Created.Before(r.Finished) {
		r.Finished = declared.Created // the older list decides how old the result is
	}
	switch {
	case c.Bad():
		r.Status, r.Finished = "failed", signed // a failure must not look older than it is
	case c.Incomplete != "":
		r.Status = "incomplete"
	}
	note = fmt.Sprintf("declared: %d; %d unexpected, %d in another version, %d unknown, %d not found", c.Declared, c.Unexpected, c.OtherVersion, c.Unknown, c.NotFound)
	if c.Incomplete != "" {
		note += "; not complete: " + c.Incomplete
	}
	for _, x := range []struct {
		name string
		list []report.Part
	}{{"unexpected", d.Unexpected}, {"another version", d.OtherVersion}, {"unknown", d.Unknown}} {
		for i, p := range x.list {
			if i == 20 {
				note += fmt.Sprintf("\n  %s: and %d more", x.name, len(x.list)-i)
				break
			}
			note += fmt.Sprintf("\n  %s: %s", x.name, cmp.Or(p.PURL, strings.TrimSpace(p.Name+" "+p.Version)))
		}
	}
	return note, nil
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
