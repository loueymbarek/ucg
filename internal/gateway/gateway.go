//go:build unix

// Package gateway performs approved deployments. It is the only component that
// reads production credentials, and it checks every grant itself.
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/evidence"
	"guardian/internal/grant"
	"guardian/internal/ledger"
	"guardian/internal/pki"
	"guardian/internal/policyfile"
)

// Secrets returns a production credential.
type Secrets interface {
	Get(ctx context.Context, name string) ([]byte, error)
}

// DirSecrets reads credentials from files. It is meant for tests: use VaultSecrets.
type DirSecrets struct{ Dir string }

func (d DirSecrets) Get(_ context.Context, name string) ([]byte, error) {
	return pki.ReadSecret(filepath.Join(d.Dir, name))
}

// Gateway checks and executes grants, one at a time.
type Gateway struct {
	cfg     Config
	keys    map[string]ed25519.PublicKey
	policy  ed25519.PublicKey // checks the policies of the organisation
	ledger  *ledger.Ledger
	secrets Secrets
	log     *slog.Logger
	now     func() time.Time
	mu      sync.Mutex
	checked bool // the server has confirmed the ledger position
}

// New opens the ledger and prepares the gateway. keys are for grants, and
// policyKey is for policies.
func New(cfg Config, keys []ed25519.PublicKey, policyKey ed25519.PublicKey, secrets Secrets, log *slog.Logger) (*Gateway, error) {
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("gateway: at least one grant key is required")
	}
	if len(policyKey) != ed25519.PublicKeySize {
		return nil, errors.New("gateway: the key for policies is required")
	}
	if slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(policyKey) }) {
		return nil, errors.New("gateway: policies and grants need different keys, because the server has the one for grants")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	l, err := ledger.Open(LedgerPath(cfg))
	if err != nil {
		return nil, err
	}
	if !l.KnowsPolicy() {
		log.Warn("no earlier policy is known, so the first valid one is accepted. This is normal only for a new gateway or the first start after an upgrade; otherwise sign the policy again")
	}
	g := &Gateway{cfg: cfg, keys: map[string]ed25519.PublicKey{}, policy: policyKey, ledger: l, secrets: secrets, log: log, now: time.Now}
	for _, k := range keys {
		g.keys[grant.KeyID(k)] = k
	}
	// Remove copies left by a crash. They may include a credential.
	if err := os.RemoveAll(g.staging()); err != nil {
		l.Close()
		return nil, err
	}
	switch {
	case secrets != nil:
	case cfg.Vault != nil:
		v, err := NewVault(cfg)
		if err != nil {
			l.Close()
			return nil, err
		}
		g.secrets = v
	default:
		if slices.ContainsFunc(cfg.Commands, func(m Command) bool { return m.Credential != "" }) {
			log.Warn("PRODUCTION PASSWORDS ARE IN FILES. This is for tests only: use a vault")
		}
		g.secrets = DirSecrets{cfg.SecretDir}
	}
	return g, nil
}

// LedgerPath is where a gateway keeps its ledger.
func LedgerPath(cfg Config) string { return filepath.Join(cfg.StateDir, "ledger.jsonl") }

func (g *Gateway) staging() string { return filepath.Join(g.cfg.StateDir, "staging") }

// Ledger gives access to the record of used grants.
func (g *Gateway) Ledger() *ledger.Ledger { return g.ledger }

// Close releases the ledger.
func (g *Gateway) Close() error { return g.ledger.Close() }

// Outcome is the end of one grant. A refused grant deployed nothing.
type Outcome struct {
	Grant   grant.Grant
	State   ledger.State
	Reason  string
	Refused error // set when the grant was not accepted; the ledger is unchanged
}

// Process checks a grant and, if everything is right, deploys once. policy is the
// signed policy that came with it, and proof the signed evidence.
//
// The order matters: verify, then reserve in the ledger, then fix the artifact,
// and only then read the credential.
func (g *Gateway) Process(ctx context.Context, e grant.Envelope, policy []byte, proof ...json.RawMessage) Outcome {
	g.mu.Lock()
	defer g.mu.Unlock()

	gr, err := grant.Verify(e, grant.Expected{Keys: g.keys, Organisation: g.cfg.Organisation, GatewayID: g.cfg.ID, Epoch: g.ledger.Epoch()}, g.now())
	if err != nil {
		return g.refuse(gr, err)
	}
	// Before the policy: a used grant has its outcome, which another refusal must not change.
	if g.ledger.Used(gr.ID, gr.RequestID) {
		return g.refuse(gr, ledger.ErrUsed)
	}
	env, err := g.permitted(gr, policy, proof)
	if err != nil {
		return g.refuse(gr, err)
	}
	cmd, ref, err := g.match(gr)
	if err != nil {
		return g.refuse(gr, err)
	}
	if err := g.ledger.Reserve(gr.ID, gr.RequestID, gr.Digest); err != nil {
		return g.refuse(gr, err)
	}
	if gr.Level < env.MinLevel {
		g.log.Warn("the level is lower than the policy needs, and only the mode allows it", "request", gr.RequestID, "level", gr.Level, "needed_level", env.MinLevel, "mode", env.Mode)
	}
	state, reason := g.deploy(ctx, gr, cmd, ref)
	if err := g.ledger.Finish(gr.ID, state, reason); err != nil {
		// The reservation is on disk, so the grant stays used. At the next start it becomes UNKNOWN.
		g.log.Error("cannot record the outcome", "grant", gr.ID, "error", err)
		state, reason = ledger.Unknown, "the gateway could not record the outcome; check the target"
	}
	g.log.Info("deployment finished", "request", gr.RequestID, "state", state, "reason", reason, "level", gr.Level, "needed_level", env.MinLevel, "mode", env.Mode)
	return Outcome{Grant: gr, State: state, Reason: reason}
}

func (g *Gateway) refuse(gr grant.Grant, err error) Outcome {
	g.log.Warn("grant refused", "grant", gr.ID, "request", gr.RequestID, "level", gr.Level, "reason", err)
	return Outcome{Grant: gr, Refused: err}
}

// permitted checks a grant against the policy, whatever the server decided. The
// server cannot sign a policy, so it cannot invent a permission. It returns the
// environment in the policy.
func (g *Gateway) permitted(gr grant.Grant, file []byte, proof []json.RawMessage) (env policyfile.Environment, err error) {
	if len(file) == 0 || string(file) == "null" {
		return env, errors.New("the server sent no policy; it may be older than this gateway")
	}
	p, err := policyfile.Verify(file, g.cfg.Organisation, g.policy, g.now())
	if err != nil {
		return env, err
	}
	if err := g.ledger.UsePolicy(p.SignedAt, p.Content); err != nil {
		return env, err
	}
	// The clocks may differ, as for the grant itself.
	if p.Expired(g.now().Add(-grant.MaxSkew)) {
		return env, errors.New("the policy has expired; sign it again")
	}
	if gr.PolicyVersion != p.Version() {
		return env, errors.New("the release was allowed under another policy version; ask for it again. If this stays, the server and the gateway are different versions of UCG")
	}
	// A server cannot raise the level of a key, or of a project without a pipeline in the policy.
	if err := p.Proves(gr.Project, gr.PipelineKeyID, gr.Level); err != nil {
		return env, err
	}
	env = p.Environments[gr.Environment]
	if err := p.Permits(gr.Project, gr.Environment, g.cfg.ID, gr.Level); err != nil {
		return env, err
	}
	return env, g.proved(p, env, gr, proof)
}

// proved checks the evidence for each required check again, from its signature on. A server can hide a newer bad
// result, but it cannot make a good one.
func (g *Gateway) proved(p *policyfile.Policy, env policyfile.Environment, gr grant.Grant, proof []json.RawMessage) error {
	list := []evidence.Evidence{}
	for _, raw := range proof {
		e, err := evidence.Read(raw, p, gr.Project, g.now().Add(grant.MaxSkew))
		if err != nil {
			g.log.Warn("evidence is not valid", "request", gr.RequestID, "reason", err)
			continue
		}
		list = append(list, e)
	}
	about := evidence.About{Project: gr.Project, Environment: gr.Environment, Digest: gr.Digest, Commit: gr.Commit, Run: gr.RunID}
	for _, check := range slices.Sorted(maps.Keys(env.Checks)) {
		// The clocks may differ, as for the grant itself.
		state, reason, _ := evidence.Judge(p, about, check, list, g.now().Add(-grant.MaxSkew))
		if evidence.Good(state) {
			continue
		}
		if env.Enforces(gr.Project) {
			return fmt.Errorf("the check %s is %s (%s)", check, state, reason)
		}
		g.log.Warn("a check is not verified, and only the mode allows it", "request", gr.RequestID, "check", check, "state", state, "reason", reason, "mode", env.Mode)
	}
	return nil
}

// match applies the gateway's own rules, whatever the server decided.
func (g *Gateway) match(gr grant.Grant) (*Command, artifact.Ref, error) {
	ref, err := artifact.Parse(gr.Artifact)
	if err != nil {
		return nil, ref, err
	}
	for i := range g.cfg.Commands {
		m := &g.cfg.Commands[i]
		if m.Project != gr.Project || m.Environment != gr.Environment {
			continue
		}
		if ref.Kind != m.Artifact || ref.Name != m.Repository {
			return nil, ref, errors.New("this artifact is not registered for this project")
		}
		return m, ref, m.checkParams(gr.Params)
	}
	return nil, ref, errors.New("no deployment is registered for this project and environment")
}

func (g *Gateway) deploy(ctx context.Context, gr grant.Grant, m *Command, ref artifact.Ref) (ledger.State, string) {
	if err := os.MkdirAll(g.staging(), 0o700); err != nil {
		return ledger.Failed, "cannot prepare the deployment"
	}
	dir, err := os.MkdirTemp(g.staging(), "d-")
	if err != nil {
		return ledger.Failed, "cannot prepare the deployment"
	}
	defer os.RemoveAll(dir)

	target := ref.String() // an image is pulled by digest, so the registry client checks it
	if ref.Kind == artifact.KindFile {
		if target, err = g.stage(dir, ref); err != nil {
			return ledger.Failed, err.Error()
		}
	}
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=" + dir}
	var secret []byte
	if m.Credential != "" {
		if secret, err = g.secrets.Get(ctx, m.Credential); err != nil {
			g.log.Error("cannot obtain the credential", "name", m.Credential, "error", err)
			return ledger.Failed, "the production credential is not available"
		}
		file := filepath.Join(dir, "credential")
		if err := os.WriteFile(file, secret, 0o600); err != nil {
			return ledger.Failed, "cannot prepare the credential"
		}
		env = append(env, "UCG_CREDENTIAL_FILE="+file)
	}
	return g.run(ctx, m, m.arguments(gr, target), dir, env, secret)
}

// stage copies the artifact to a private place while computing its digest. The
// copy is what gets deployed, so a later change of the original has no effect.
func (g *Gateway) stage(dir string, ref artifact.Ref) (string, error) {
	root, err := os.OpenRoot(g.cfg.ArtifactDir)
	if err != nil {
		return "", errors.New("the artifact directory is not available")
	}
	defer root.Close()
	src, err := root.Open(ref.Name)
	if err != nil {
		return "", errors.New("the artifact was not found")
	}
	defer src.Close()
	if st, err := src.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", errors.New("the artifact is not a regular file")
	}
	path := filepath.Join(dir, "artifact-"+filepath.Base(ref.Name))
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", errors.New("cannot copy the artifact")
	}
	got, err := artifact.CopyAndHash(dst, src)
	if err = errors.Join(err, dst.Close()); err != nil {
		return "", errors.New("cannot copy the artifact")
	}
	if got != ref.Digest {
		return "", fmt.Errorf("artifact swapped: approved %s, found %s", ref.Digest, got)
	}
	return path, nil
}

// arguments fills the placeholders in one pass, so a value is never expanded again.
func (m *Command) arguments(gr grant.Grant, target string) []string {
	pairs := []string{"{artifact}", target, "{digest}", gr.Digest, "{project}", gr.Project, "{environment}", gr.Environment}
	for k, v := range gr.Params {
		pairs = append(pairs, "{param."+k+"}", v)
	}
	r := strings.NewReplacer(pairs...)
	out := []string{m.Argv[0]}
	for _, a := range m.Argv[1:] {
		out = append(out, r.Replace(a))
	}
	return out
}

func (g *Gateway) run(ctx context.Context, m *Command, argv []string, dir string, env []string, secret []byte) (ledger.State, string) {
	ctx, cancel := context.WithTimeout(ctx, m.timeout())
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Dir, c.Env = dir, env
	out := &limited{max: 64 << 10}
	c.Stdout, c.Stderr = out, out
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 5 * time.Second

	if err := c.Start(); err != nil {
		return ledger.Failed, "the deployment command could not start"
	}
	err := c.Wait()
	// Output stays on the gateway. It may describe production.
	g.log.Info("deployment output", "output", out.redacted(secret))
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return ledger.Unknown, "the deployment was stopped before it finished; check the target"
	case err == nil:
		return ledger.Succeeded, ""
	case errors.As(err, &exit) && exit.Exited():
		return ledger.Failed, fmt.Sprintf("the deployment command ended with code %d", exit.ExitCode())
	default:
		return ledger.Unknown, "the deployment command ended abnormally; check the target"
	}
}

// limited keeps the first bytes of the output and drops the rest.
type limited struct {
	buf bytes.Buffer
	max int
	cut bool // something was dropped
}

func (l *limited) Write(p []byte) (int, error) {
	room := l.max - l.buf.Len()
	l.buf.Write(p[:min(room, len(p))])
	l.cut = l.cut || len(p) > room
	return len(p), nil
}

func (l *limited) redacted(secret []byte) string {
	b := l.buf.Bytes()
	s := bytes.TrimSpace(secret)
	if len(s) > 0 {
		b = bytes.ReplaceAll(b, s, []byte("[credential]"))
	}
	if !l.cut {
		return string(b)
	}
	// The end is missing, and the credential may have been there: also remove its beginning.
	for n := min(len(s), len(b)); n > 0; n-- {
		if bytes.HasSuffix(b, s[:n]) {
			b = b[:len(b)-n]
			break
		}
	}
	return string(b) + "[the rest of the output is not kept]"
}

var _ io.Writer = (*limited)(nil)
