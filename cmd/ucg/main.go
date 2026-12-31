// Command ucg asks for releases from any pipeline that can run a program.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/ids"
	"guardian/internal/pki"
)

// Exit codes, documented in the specification.
const (
	exitDeployed    = 0
	exitUsage       = 2
	exitDenied      = 10
	exitWaiting     = 11
	exitFailed      = 12
	exitUnknown     = 13
	exitUnavailable = 20
)

const usage = `ucg asks UCG for a release.

  ucg digest <file>            print the sha256 digest of a file
  ucg release request [flags]  ask for a release and wait for the result
  ucg evidence sign [flags]    sign the result of a check of a file
  ucg evidence send [flags] <file>
                               send signed evidence to UCG

UCG_TOKEN is the identity token of the CI system, for level L2. Without one, UCG_KEY is the
registered key, for level L1. Never put them on the command line.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	switch {
	case len(args) == 2 && args[0] == "digest":
		d, err := artifact.HashFile(args[1])
		if err != nil {
			fmt.Fprintln(errw, "ucg:", err)
			return exitUsage
		}
		fmt.Fprintln(out, d)
		return 0
	case len(args) >= 2 && args[0] == "release" && args[1] == "request":
		return request(args[2:], out, errw)
	case len(args) >= 2 && args[0] == "evidence" && args[1] == "sign":
		return signEvidence(args[2:], out, errw)
	case len(args) >= 2 && args[0] == "evidence" && args[1] == "send":
		return sendEvidence(args[2:], out, errw)
	}
	fmt.Fprint(errw, usage)
	return exitUsage
}

// Where common CI systems say the commit and the run.
var (
	commitVariables = []string{"CI_COMMIT_SHA", "GITHUB_SHA", "GIT_COMMIT", "BUILD_SOURCEVERSION", "CIRCLE_SHA1", "BITBUCKET_COMMIT"}
	runVariables    = []string{"CI_PIPELINE_ID", "GITHUB_RUN_ID", "BUILD_TAG", "BUILD_BUILDID", "CIRCLE_WORKFLOW_ID", "BITBUCKET_BUILD_NUMBER"}
)

var pause = time.Second // after the first try, and longer after the next ones; shorter in tests

type params map[string]string

func (p params) String() string { return "" }
func (p params) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return errors.New("use name=value")
	}
	if _, twice := p[k]; twice {
		return errors.New("parameter given twice")
	}
	p[k] = v
	return nil
}

// firstEnv finds the commit or run number in the variables of common CI systems.
func firstEnv(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

type release struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Reason string `json:"reason"`
	Level  int    `json:"assurance_level"`
	Ticket string `json:"read_token"` // reads the result, also after the identity token ended
	Cross  struct {
		Detail string `json:"detail"`
	} `json:"cross_check"`
	Decision struct {
		Reasons   []string `json:"reasons"`
		WouldDeny bool     `json:"would_deny"`
		Mode      string   `json:"mode"`
		Approvals int      `json:"approvals"`
		MinLevel  int      `json:"min_level"`
	} `json:"decision"`
}

func request(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("ucg release request", flag.ContinueOnError)
	fs.SetOutput(errw)
	p := params{}
	server := fs.String("server", os.Getenv("UCG_SERVER"), "server address, or UCG_SERVER")
	ca := fs.String("ca", os.Getenv("UCG_CA"), "file with the server's CA certificate, or UCG_CA")
	project := fs.String("project", "", "project")
	environment := fs.String("environment", "", "environment")
	art := fs.String("artifact", "", "artifact with digest: file:<name>@sha256:... or <image>@sha256:...")
	commit := fs.String("commit", firstEnv(commitVariables...), "source revision")
	runID := fs.String("run", "", "pipeline run; the default comes from the CI system or the identity token")
	wait := fs.Bool("wait", true, "wait for the result")
	limit := fs.Duration("timeout", 15*time.Minute, "how long to wait")
	fs.Var(p, "param", "deployment parameter name=value (can be repeated)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	c, token, ok := connect(*server, *ca, "/api/v1/release-requests", errw)
	if !ok {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errw, "ucg: there must be no extra arguments")
		return exitUsage
	}
	if !token && *runID == "" { // a token says it, maybe written in another way
		*runID = firstEnv(runVariables...)
	}
	if _, err := artifact.Parse(*art); err != nil {
		fmt.Fprintln(errw, "ucg:", err)
		return exitUsage
	}
	body, err := json.Marshal(map[string]any{"project": *project, "environment": *environment, "artifact": *art, "commit": *commit, "run_id": *runID, "params": p})
	if err != nil {
		fmt.Fprintln(errw, "ucg:", err)
		return exitUsage
	}

	// The idempotency key makes a repeated send safe.
	var rel release
	for try := 1; ; try++ {
		rel, err = c.send("POST", "", body)
		if err == nil || try == 4 || !temporary(err) {
			break
		}
		time.Sleep(time.Duration(try) * pause)
	}
	if err != nil && c.unsure {
		fmt.Fprintln(errw, "ucg: the request was sent, but the answer is not known. It may still be deployed; check before you ask again:", err)
		return exitUnknown
	}
	if err != nil {
		return explain(err, errw)
	}
	need := ""
	// In observe mode only UCG shows the problem.
	if d := rel.Decision; d.Mode != "" && d.Mode != "observe" {
		need = fmt.Sprintf(" (needed: L%d, mode: %s)", d.MinLevel, d.Mode)
	}
	fmt.Fprintf(out, "release %s: %s, assurance level L%d%s\n", rel.ID, rel.Status, rel.Level, need)
	if rel.Cross.Detail != "" && rel.Decision.MinLevel > 2 {
		fmt.Fprintf(errw, "no level L3: %s\n", rel.Cross.Detail)
	}
	if rel.Decision.WouldDeny && need != "" {
		fmt.Fprintf(errw, "WARNING: enforce mode would block this release: %s\n", strings.Join(rel.Decision.Reasons, "; "))
	}

	if rel.Ticket != "" {
		c.key = rel.Ticket
	}
	end := time.Now().Add(*limit)
	waited := false // for people, until now
	for {
		switch rel.Status {
		case "succeeded":
			fmt.Fprintln(out, "deployed")
			return exitDeployed
		case "denied":
			fmt.Fprintln(errw, "denied:", strings.Join(rel.Decision.Reasons, "; "))
			return exitDenied
		case "rejected":
			fmt.Fprintln(errw, "denied:", harmless(rel.Reason))
			return exitDenied
		case "failed":
			fmt.Fprintln(errw, "not deployed:", harmless(rel.Reason))
			return exitFailed
		case "unknown":
			fmt.Fprintln(errw, "result unknown:", harmless(rel.Reason))
			return exitUnknown
		case "expired":
			fmt.Fprintln(errw, "not deployed:", harmless(rel.Reason))
			if waited {
				return exitWaiting
			}
			return exitUnavailable
		}
		if waits := rel.Status == "waiting_approval"; waits && !waited {
			fmt.Fprintf(out, "waiting for approval: release %s needs %d approval(s) in UCG\n", rel.ID, rel.Decision.Approvals)
			waited = true
		} else if !waits && waited {
			fmt.Fprintln(out, "approved")
			waited = false
		}
		if !*wait {
			return 0
		}
		if time.Now().After(end) {
			fmt.Fprintf(errw, "stopped waiting while the release was %s; it can still finish. Release: %s\n", rel.Status, rel.ID)
			if waited {
				return exitWaiting
			}
			return exitUnknown
		}
		time.Sleep(time.Second)
		next, err := c.send("GET", "/"+rel.ID, nil)
		if err == nil {
			rel = next
		} else if !temporary(err) {
			// The release was accepted before, so this answer says nothing about it.
			fmt.Fprintf(errw, "ucg: cannot read the result any more: %v. The release was %s and may still be deployed; check it. Release: %s\n", err, rel.Status, rel.ID)
			return exitUnknown
		}
	}
}

// connect prepares the calls to one address of the server. token says that UCG_TOKEN is used.
func connect(server, ca, path string, errw io.Writer) (c *client, token, ok bool) {
	key, identity := strings.TrimSpace(os.Getenv("UCG_KEY")), strings.TrimSpace(os.Getenv("UCG_TOKEN"))
	if key != "" && identity != "" {
		fmt.Fprintln(errw, "ucg: set UCG_TOKEN or UCG_KEY, not both")
		return nil, false, false
	}
	if key+identity == "" || !strings.HasPrefix(server, "https://") {
		fmt.Fprintln(errw, "ucg: UCG_TOKEN or UCG_KEY, and an https:// server address are required")
		return nil, false, false
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS13}
	if ca != "" {
		pool, err := pki.Pool(ca)
		if err != nil {
			fmt.Fprintln(errw, "ucg:", err)
			return nil, false, false
		}
		conf.RootCAs = pool
	}
	return &client{base: strings.TrimRight(server, "/") + path, key: key + identity, idem: ids.New(""),
		http: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: conf},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, identity != "", true
}

type client struct {
	base, key, idem string
	http            *http.Client
	unsure          bool // a request was sent and the server may have recorded it
}

type apiError struct {
	Status        int
	Code, Message string
}

func (e *apiError) Error() string { return e.Message }

func (c *client) send(method, path string, body []byte) (rel release, err error) {
	err = c.call(method, path, body, &rel, func() bool { return rel.ID != "" })
	return rel, err
}

// call reads an answer into a value. known says whether it is one of UCG.
func (c *client) call(method, path string, body []byte, into any, known func() bool) error {
	req, err := http.NewRequest(method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	if method == "POST" {
		req.Header.Set("Idempotency-Key", c.idem)
	}
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }}))
	res, err := c.http.Do(req)
	if method == "POST" && err != nil && sent.Load() {
		c.unsure = true
	}
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		c.unsure = c.unsure || method == "POST"
		return err
	}
	if res.StatusCode/100 != 2 {
		var e struct{ Error apiError }
		if json.Unmarshal(b, &e) != nil || e.Error.Code == "" {
			e.Error = apiError{Code: "HTTP", Message: "the server answered " + res.Status}
		}
		e.Error.Status = res.StatusCode
		// An answer that is not from UCG, such as a proxy's 504, says nothing about the request.
		if method == "POST" && res.StatusCode >= 500 && (e.Error.Code == "HTTP" || e.Error.Code == "OUTCOME_UNKNOWN") {
			c.unsure = true
		}
		return &e.Error
	}
	if err := json.Unmarshal(b, into); err != nil || !known() {
		c.unsure = c.unsure || method == "POST"
		return errors.New("the answer is not from UCG")
	}
	return nil
}

func temporary(err error) bool {
	var e *apiError
	return !errors.As(err, &e) || e.Status >= 500 || e.Status == 429
}

func explain(err error, w io.Writer) int {
	var e *apiError
	if errors.As(err, &e) {
		e.Message = harmless(e.Message)
	}
	switch {
	case !errors.As(err, &e), e.Status >= 500, e.Status == 429:
		fmt.Fprintln(w, "UCG is not available:", err)
		return exitUnavailable
	case e.Status == 401, e.Status == 403:
		fmt.Fprintln(w, "denied:", e.Message)
		return exitDenied
	}
	fmt.Fprintln(w, "request refused:", e.Message)
	return exitUsage
}

// harmless breaks "##vso[" and "##[", which some CI systems run as commands also in the middle of a line.
func harmless(s string) string {
	for strings.Contains(s, "##") {
		s = strings.ReplaceAll(s, "##", "# #")
	}
	return s
}
