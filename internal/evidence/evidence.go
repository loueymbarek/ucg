// Package evidence reads and checks signed evidence: what a scanner or another tool says about
// a file. The format is the open one of in-toto (a statement in a DSSE envelope), so any tool can
// make it. Which keys are believed is in the signed policy (ADR-0040).
package evidence

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"guardian/internal/ids"
	"guardian/internal/policyfile"
	"guardian/internal/report"
	"guardian/internal/unique"
)

const (
	payloadType = "application/vnd.in-toto+json"
	statementV1 = "https://in-toto.io/Statement/v1"
	statementV0 = "https://in-toto.io/Statement/v0.1" // cosign still writes it

	// CheckResult is the type of the results of security checks.
	CheckResult = "urn:ucg:check-result:v1"

	// SignedImage is the type that Cosign 3 writes when it signs an image, and SignedFile the name of UCG for
	// the signature of a file, which has no statement.
	SignedImage = "https://sigstore.dev/cosign/sign/v1"
	SignedFile  = "urn:ucg:cosign-file-signature:v1"

	// The types of lists of parts (SBOM) that other tools sign, too. A version can follow.
	cycloneDX = "https://cyclonedx.org/bom"
	spdx      = "https://spdx.dev/Document"

	// MaxPayload is how long a signed statement can be, and MaxFile the envelope around it.
	MaxPayload = 1 << 20
	MaxFile    = 3 << 19
	maxResult  = 16 << 10 // for what can decide about a release: gateways get it with the grants

	maxSignatures = 4 // each is tried with every key of the project
	maxSubjects   = 20
	maxDepth      = 32
	maxSkew       = 5 * time.Minute // between the clocks of the tool and the server
)

var (
	// ErrFormat means that nobody can read this evidence, or that it says something impossible.
	ErrFormat = errors.New("the evidence is not valid")
	// ErrUntrusted means that no key of the policy signed it for this project and check.
	ErrUntrusted = errors.New("no evidence key in the policy signed this for the project and the check")
)

// Statuses of a check that ran, or should have.
var statuses = []string{"passed", "failed", "skipped", "incomplete"}

// Why evidence does not fully count for a release (FR-062, FR-068).
const (
	NotRead      = "TYPE_NOT_READ"  // UCG knows only that it is signed
	KeyGone      = "KEY_NOT_VALID"  // the policy does not believe the key any more
	SelfAttested = "SELF_ATTESTED"  // only the build job signed it, so an attacker in the job can invent it
	NoCommit     = "COMMIT_UNKNOWN" // of the evidence or of the release
	OtherCommit  = "OTHER_COMMIT"
	NoRun        = "RUN_UNKNOWN"
	OtherRun     = "OTHER_RUN"
	PartsMissing = "PARTS_INCOMPLETE" // a list of parts that says it is not complete, or is empty
)

// Tool is what made a result.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Report says where the complete result is.
type Report struct {
	URI    string `json:"uri,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Findings is how many problems a scanner found, and from which level on they make the check fail.
type Findings struct {
	report.Findings
	FailFrom string `json:"fail_from"`
}

// Dependencies compares the parts in a file with the parts that its project declares (FR-081).
type Dependencies struct {
	report.Comparison
	SHA256 string `json:"declared_sha256"` // of the declared list
}

// Result is what a tool says about a check: the predicate of CheckResult.
type Result struct {
	Check    string    `json:"check"`
	Tool     Tool      `json:"tool"`
	Commit   string    `json:"commit,omitempty"`
	Run      string    `json:"run,omitempty"`
	Status   string    `json:"status"`
	Finished time.Time `json:"finished"`
	Report   *Report   `json:"report,omitempty"`

	Findings *Findings     `json:"findings,omitempty"`
	Parts    *report.Parts `json:"parts,omitempty"`

	Dependencies *Dependencies `json:"dependencies,omitempty"`
}

// Signer is a key of the policy whose signature was good.
type Signer struct {
	Name string `json:"name"`
	Key  string `json:"key_sha256"`
}

// Evidence is what is known after the check. Everything after SelfAttested is for
// results of checks; a list of parts has some of it.
type Evidence struct {
	Type         string     `json:"type"`
	Digests      []string   `json:"digests"`
	Signers      []Signer   `json:"signers"`
	SelfAttested bool       `json:"self_attested"` // when it arrived
	Check        string     `json:"check,omitempty"`
	Tool         *Tool      `json:"tool,omitempty"`
	Commit       string     `json:"commit,omitempty"`
	Run          string     `json:"run,omitempty"`
	Status       string     `json:"status,omitempty"`
	Finished     *time.Time `json:"finished,omitempty"`
	Report       *Report    `json:"report,omitempty"`

	Findings *Findings     `json:"findings,omitempty"`
	Parts    *report.Parts `json:"parts,omitempty"` // also of a signed list of parts itself

	Dependencies *Dependencies `json:"dependencies,omitempty"`

	Content  string `json:"-"` // hash of the signed text and of who signed it
	Envelope []byte `json:"-"` // with the good signatures only
}

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

type signature struct {
	KeyID string `json:"keyid,omitempty"` // a hint that nobody signed; UCG does not use it
	Sig   string `json:"sig"`
}

type subject struct {
	Name   string            `json:"name,omitempty"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string          `json:"_type"`
	Subject       []subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate,omitempty"`
}

// pae is the text that is signed (DSSE). It includes the type.
func pae(payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, args...)...)
}

// one decodes a single JSON value in which no name is there twice.
func one(b []byte, into any, known bool) error {
	if err := unique.Check(b, maxDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if known {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("there is something after the end")
	}
	return nil
}

// decode reads both kinds of base64, as DSSE asks.
func decode(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func verify(key crypto.PublicKey, text, sig []byte) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, text, sig)
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(text)
		return ecdsa.VerifyASN1(k, sum[:], sig)
	}
	return false
}

// Read checks evidence for a project: an in-toto statement in a DSSE envelope, or a Sigstore bundle
// with one of these or with the signature of a file. Nothing in a statement is read before a signature
// of a key that the policy believes was found.
func Read(raw []byte, p *policyfile.Policy, project string, now time.Time) (Evidence, error) {
	if len(raw) > MaxFile {
		return Evidence{}, invalid("it is too large")
	}
	var b bundle
	if err := one(raw, &b, false); err != nil {
		return Evidence{}, invalid("%v", err)
	}
	env, err := b.open()
	if err != nil {
		return Evidence{}, err
	}
	if b.File != nil {
		return b.File.read(p, project)
	}
	payload, err := decode(env.Payload)
	switch {
	case env.PayloadType != payloadType:
		return Evidence{}, invalid("payloadType must be %s", payloadType)
	case err != nil:
		return Evidence{}, invalid("the payload is not base64")
	case len(payload) > MaxPayload:
		return Evidence{}, invalid("the statement is too large")
	case len(env.Signatures) > maxSignatures:
		return Evidence{}, invalid("it has more than %d signatures", maxSignatures)
	}
	text, found := pae(payload), map[string]string{} // name of the key, and its signature
	for _, s := range env.Signatures {
		sig, err := decode(s.Sig)
		if err != nil {
			return Evidence{}, invalid("a signature is not base64")
		}
		for name, k := range p.EvidenceKeys {
			if found[name] == "" && slices.Contains(k.Projects, project) && verify(k.Key, text, sig) {
				found[name] = base64.StdEncoding.EncodeToString(sig)
			}
		}
	}
	if len(found) == 0 {
		return Evidence{}, ErrUntrusted
	}
	e, err := content(payload, now)
	if err != nil {
		return Evidence{}, err
	}
	if e.Type == SignedImage {
		maps.DeleteFunc(found, func(name, _ string) bool { return !p.Signs(p.EvidenceKeys[name], project, policyfile.CosignImage) })
		if len(found) == 0 {
			return Evidence{}, ErrUntrusted
		}
	}
	if e.Check == "" && e.Type != SignedImage { // a key for Cosign signatures says nothing else
		maps.DeleteFunc(found, func(name, _ string) bool { return p.SignsAnything(p.EvidenceKeys[name], project) })
		if len(found) == 0 {
			return Evidence{}, ErrUntrusted
		}
	}
	if e.Check != "" {
		maps.DeleteFunc(found, func(name, _ string) bool { return !p.SignsResults(p.EvidenceKeys[name], project, e.Check) })
		if len(found) == 0 {
			return Evidence{}, fmt.Errorf("%w: %q", ErrUntrusted, e.Check)
		}
	}
	kept := envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	kept.Signatures = e.signedBy(p, found, text)
	e.Envelope, err = json.Marshal(kept)
	return e, err
}

// signedBy notes whose signatures count, and returns these.
func (e *Evidence) signedBy(p *policyfile.Policy, found map[string]string, text []byte) (kept []signature) {
	independent := func(name, _ string) bool { return p.EvidenceKeys[name].Signer == policyfile.SignerIndependent }
	for name := range found {
		if independent(name, "") {
			// The job cannot make an old result look new by adding its own signature.
			maps.DeleteFunc(found, func(n, s string) bool { return !independent(n, s) })
			break
		}
	}
	h := sha256.New()
	h.Write(text)
	e.SelfAttested = true
	for _, name := range slices.Sorted(maps.Keys(found)) {
		k := p.EvidenceKeys[name]
		e.Signers = append(e.Signers, Signer{name, k.ID})
		e.SelfAttested = e.SelfAttested && k.Signer != policyfile.SignerIndependent
		kept = append(kept, signature{KeyID: k.ID, Sig: found[name]})
		fmt.Fprintf(h, "\n%s %s", name, k.ID)
	}
	e.Content = hex.EncodeToString(h.Sum(nil))
	return kept
}

var (
	digestForm = regexp.MustCompile(`\A[a-f0-9]{64}\z`)
	wordForm   = regexp.MustCompile(`\A[A-Za-z0-9._:/#-]{1,200}\z`) // as in a release request
)

// content reads a statement that a trusted key signed.
func content(payload []byte, now time.Time) (e Evidence, err error) {
	var s statement
	if err := one(payload, &s, false); err != nil {
		return e, invalid("the statement: %v", err)
	}
	switch {
	case s.Type != statementV1 && s.Type != statementV0:
		return e, invalid("it is not an in-toto statement of version 1 or 0.1")
	case !policyfile.Plain(s.PredicateType, 300):
		return e, invalid("it has no predicateType")
	case s.PredicateType == SignedFile:
		return e, invalid("a statement is not the signature of a file")
	case len(s.Subject) > maxSubjects:
		return e, invalid("it is about more than %d files", maxSubjects)
	}
	for _, sub := range s.Subject {
		d, there := sub.Digest["sha256"]
		if !there { // for example the commit; it is not a file that can be released
			continue
		}
		if !digestForm.MatchString(d) {
			return e, invalid("a sha256 digest is not 64 characters of 0-9 and a-f")
		}
		if d = "sha256:" + d; !slices.Contains(e.Digests, d) {
			e.Digests = append(e.Digests, d)
		}
	}
	if len(e.Digests) == 0 {
		return e, invalid("it names no file by its sha256 digest")
	}
	e.Type = s.PredicateType
	if kind := listType(e.Type); kind != "" {
		return e, e.list(kind, s.Predicate, now)
	}
	if e.Type != CheckResult && e.Type != SignedImage {
		return e, nil
	}
	if len(payload) > maxResult {
		return e, invalid("a check result or a signature can have %d bytes at most", maxResult)
	}
	if e.Type == SignedImage {
		return e, nil
	}
	var r Result
	if err := one(s.Predicate, &r, true); err != nil {
		return e, invalid("the result: %v", err)
	}
	if err := r.valid(); err != nil {
		return e, err
	}
	if r.Finished.After(now.Add(maxSkew)) {
		return e, invalid("the check finished in the future; look at the clocks")
	}
	finished := r.Finished.UTC().Truncate(time.Microsecond)
	e.Check, e.Tool, e.Commit, e.Run, e.Status, e.Finished, e.Report = r.Check, &r.Tool, r.Commit, r.Run, r.Status, &finished, r.Report
	e.Findings, e.Parts, e.Dependencies = r.Findings, r.Parts, r.Dependencies
	return e, nil
}

// listType says which kind of list of parts a type is: its format, or nothing.
func listType(t string) string {
	for start, format := range map[string]string{cycloneDX: "CycloneDX ", spdx: "SPDX "} {
		if t == start || strings.HasPrefix(t, start+"/v") {
			return format
		}
	}
	return ""
}

func (e *Evidence) list(format string, predicate []byte, now time.Time) error {
	s, err := report.ReadSBOM(predicate)
	switch {
	case err != nil:
		return invalid("the list of parts: %v", err)
	case !strings.HasPrefix(s.Format, format):
		return invalid("the list of parts is %s, and its type says %s", s.Format, strings.TrimSpace(format))
	case s.Created.After(now.Add(maxSkew)):
		return invalid("the list of parts was made in the future; look at the clocks")
	}
	e.Parts = &s.Parts
	if s.Tool.Name != "" {
		e.Tool = &Tool{s.Tool.Name, s.Tool.Version}
	}
	if !s.Created.IsZero() {
		made := s.Created.UTC().Truncate(time.Microsecond)
		e.Finished = &made
	}
	return nil
}

func (r Result) valid() error {
	if f := r.Findings; f != nil {
		switch {
		case !slices.Contains(report.Levels, f.FailFrom):
			return invalid("fail_from must be %s", strings.Join(report.Levels, ", "))
		case min(f.Error, f.Warning, f.Note, f.Suppressed) < 0 || max(f.Error, f.Warning, f.Note, f.Suppressed) > math.MaxInt32:
			return invalid("the number of findings is not possible")
		case r.Status == "passed" && f.From(f.FailFrom) > 0:
			return invalid("it says passed, and it has findings that make it fail")
		}
	}
	if p := r.Parts; p != nil {
		switch {
		case !policyfile.Plain(p.Format, 100) || p.Incomplete != "" && !policyfile.Plain(p.Incomplete, 200):
			return invalid("the text about the list of parts is not valid")
		case min(p.Count, p.NoVersion, p.NoID) < 0 || max(p.NoVersion, p.NoID) > p.Count || p.Count > math.MaxInt32:
			return invalid("the number of parts is not possible")
		case r.Status == "passed" && (p.Count == 0 || p.Incomplete != ""):
			return invalid("it says passed, and the list of parts is not complete")
		}
	}
	if d := r.Dependencies; d != nil {
		switch {
		case r.Parts == nil:
			return invalid("it compares a list of parts that is not there")
		case min(d.Declared, d.Unexpected, d.OtherVersion, d.Unknown, d.NotFound) < 0 || d.Declared > math.MaxInt32 || d.NotFound > d.Declared ||
			max(d.Unexpected, d.OtherVersion, d.Unknown) > r.Parts.Count+1 || d.Unexpected+d.OtherVersion+d.Unknown > r.Parts.Count+1: // and the program itself
			return invalid("the number of dependencies is not possible")
		case len(d.Allowed) > report.MaxAllowed || slices.ContainsFunc(d.Allowed, func(s string) bool { return !policyfile.Plain(s, 500) }) || d.Incomplete != "" && !policyfile.Plain(d.Incomplete, 200):
			return invalid("the text about the dependencies is not valid")
		case !digestForm.MatchString(d.SHA256):
			return invalid("the sha256 of the declared list is not valid")
		case r.Report != nil && r.Report.SHA256 == d.SHA256:
			return invalid("the list of the file and the declared list are the same file")
		case r.Status == "passed" && (d.Bad() || d.Unknown > 0 || d.Declared == 0 || d.Incomplete != ""):
			return invalid("it says passed, and the dependencies do not fit")
		}
	}
	switch {
	case !ids.ValidName(r.Check):
		return invalid("the name of the check must have lower-case letters, digits and hyphens")
	case !policyfile.Plain(r.Tool.Name, 100) || !policyfile.Plain(r.Tool.Version, 100):
		return invalid("it needs the name and the version of the tool")
	case r.Commit != "" && !wordForm.MatchString(r.Commit) || r.Run != "" && !wordForm.MatchString(r.Run):
		return invalid("commit or run has characters that are not allowed")
	case !slices.Contains(statuses, r.Status):
		return invalid("status must be %s", strings.Join(statuses, ", "))
	case r.Finished.Unix() <= 0: // also a year that cannot be written down again
		return invalid("it does not say when the check finished")
	case r.Report != nil && r.Report.URI != "" && (!policyfile.HTTPS(r.Report.URI) || !policyfile.Plain(r.Report.URI, 500)):
		return invalid("the address of the report must be https://")
	case r.Report != nil && r.Report.SHA256 != "" && !digestForm.MatchString(r.Report.SHA256):
		return invalid("the sha256 of the report is not valid")
	}
	return nil
}

// Problems says why this evidence does not fully count for a release of this project, commit and
// run, by the policy of now. The caller looked it up by the digest of the file.
func (e Evidence) Problems(p *policyfile.Policy, project, commit, run string) (list []string) {
	trusted, independent := false, false
	for _, s := range e.Signers {
		k := p.EvidenceKeys[s.Name]
		if k.ID != s.Key || !slices.Contains(k.Projects, project) || e.Check != "" && !p.SignsResults(k, project, e.Check) || e.signature() != "" && !p.Signs(k, project, e.signature()) ||
			e.Check == "" && e.signature() == "" && p.SignsAnything(k, project) {
			continue
		}
		trusted, independent = true, independent || k.Signer == policyfile.SignerIndependent
	}
	if !trusted {
		list = append(list, KeyGone)
	} else if !independent || e.SelfAttested { // what arrived without an independent signature stays so
		list = append(list, SelfAttested)
	}
	if e.signature() != "" { // it names no commit and no run
		return list
	}
	if e.Check == "" && e.Parts != nil { // it names no commit and no run
		if e.Parts.Incomplete != "" {
			list = append(list, PartsMissing)
		}
		return list
	}
	if e.Check == "" {
		return append(list, NotRead)
	}
	same := func(a, b, unknown, other string) {
		if a == "" || b == "" {
			list = append(list, unknown)
		} else if a != b {
			list = append(list, other)
		}
	}
	same(e.Commit, commit, NoCommit, OtherCommit)
	same(e.Run, run, NoRun, OtherRun)
	return list
}

// Statement writes a result about files, ready to sign.
func Statement(r Result, digests []string) ([]byte, error) {
	r.Finished = r.Finished.UTC()
	if err := r.valid(); err != nil {
		return nil, err
	}
	predicate, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return about(CheckResult, predicate, digests, r.Finished)
}

// ListStatement writes a list of parts of files, ready to sign.
func ListStatement(s report.SBOM, digests []string, now time.Time) ([]byte, error) {
	predicate, err := s.CycloneDX()
	if err != nil {
		return nil, err
	}
	return about(cycloneDX, predicate, digests, now)
}

func about(kind string, predicate []byte, digests []string, now time.Time) ([]byte, error) {
	s := statement{Type: statementV1, PredicateType: kind, Predicate: predicate}
	for _, d := range digests {
		s.Subject = append(s.Subject, subject{Digest: map[string]string{"sha256": strings.TrimPrefix(d, "sha256:")}})
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxPayload {
		return nil, invalid("the statement is larger than %d MiB", MaxPayload>>20)
	}
	_, err = content(b, now) // never write what Read refuses
	return b, err
}

// Seal signs a statement with each of these keys.
func Seal(payload []byte, keys ...crypto.Signer) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("there is no key")
	}
	env, text := envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(payload)}, pae(payload)
	for _, k := range keys {
		var sig []byte
		var err error
		if private, ok := k.(ed25519.PrivateKey); ok {
			sig = ed25519.Sign(private, text)
		} else {
			sum := sha256.Sum256(text)
			sig, err = k.Sign(rand.Reader, sum[:], crypto.SHA256)
		}
		if err != nil {
			return nil, err
		}
		if e, ok := k.Public().(*ecdsa.PublicKey); ok && e.Curve.Params().BitSize != 256 || !verify(k.Public(), text, sig) {
			return nil, errors.New("the key must be Ed25519 or ECDSA P-256")
		}
		env.Signatures = append(env.Signatures, signature{Sig: base64.StdEncoding.EncodeToString(sig)})
	}
	return json.Marshal(env)
}
