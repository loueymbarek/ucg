//go:build unix

package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"guardian/internal/artifact"
	"guardian/internal/ids"
)

// Command is a deployment an administrator has registered. The list of commands
// is also the gateway's own list of allowed projects and environments (SEC-022).
type Command struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	// Artifact is the only kind accepted: "file" or "image".
	Artifact artifact.Kind `json:"artifact"`
	// Repository limits images to one name, for example registry.example.tn/payments.
	// For files it is the allowed path inside the artifact directory.
	Repository string `json:"repository"`
	// Argv is run directly, without a shell. Placeholders: {artifact} (local copy
	// of a file, or image reference), {digest}, {project}, {environment} and
	// {param.<name>}.
	Argv []string `json:"argv"`
	// Params lists the accepted parameters, each with a regular expression that
	// must match the whole value.
	Params map[string]string `json:"params,omitempty"`
	// Credential names the secret this command needs, or is empty.
	Credential     string `json:"credential,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`

	params map[string]*regexp.Regexp
}

// Config is the gateway's own configuration. Nothing in it comes from the server.
type Config struct {
	ID           string    `json:"id"`
	Organisation string    `json:"organisation"`
	Server       string    `json:"server"`
	CA           string    `json:"ca"`
	Cert         string    `json:"cert"`
	Key          string    `json:"key"`
	GrantKeys    []string  `json:"grant_keys"`
	PolicyKey    string    `json:"policy_key"` // the public key of the policies
	StateDir     string    `json:"state_dir"`
	ArtifactDir  string    `json:"artifact_dir,omitempty"`
	Vault        *Vault    `json:"vault,omitempty"`
	SecretDir    string    `json:"secret_dir,omitempty"` // password files, only for tests
	Commands     []Command `json:"commands"`
}

// LoadConfig reads a configuration file. Relative paths start at its directory.
func LoadConfig(path string) (Config, error) {
	var c Config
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
	base, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return c, err
	}
	paths := []*string{&c.CA, &c.Cert, &c.Key, &c.PolicyKey, &c.StateDir, &c.ArtifactDir, &c.SecretDir}
	if c.Vault != nil {
		paths = append(paths, &c.Vault.CA)
	}
	for _, p := range paths {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	for i, p := range c.GrantKeys {
		if !filepath.IsAbs(p) {
			c.GrantKeys[i] = filepath.Join(base, p)
		}
	}
	return c, c.Check()
}

var placeholder = regexp.MustCompile(`\{[^{}]*\}`)

// Check validates the configuration and prepares it for use.
func (c *Config) Check() error {
	if !ids.ValidName(c.ID) || !ids.ValidName(c.Organisation) || c.StateDir == "" {
		return errors.New("gateway: id, organisation and state_dir are required")
	}
	if c.Vault != nil {
		if c.SecretDir != "" {
			return errors.New("gateway: use vault or secret_dir, not both")
		}
		if err := c.Vault.check(); err != nil {
			return fmt.Errorf("gateway: %w", err)
		}
	}
	if len(c.Commands) == 0 {
		return errors.New("gateway: no deployment commands are registered")
	}
	seen := map[string]bool{}
	for i := range c.Commands {
		if err := c.Commands[i].check(c); err != nil {
			return fmt.Errorf("gateway: command %d: %w", i+1, err)
		}
		k := c.Commands[i].Project + "/" + c.Commands[i].Environment
		if seen[k] {
			return fmt.Errorf("gateway: two commands for %s", k)
		}
		seen[k] = true
	}
	return nil
}

func (m *Command) check(c *Config) error {
	if !ids.ValidName(m.Project) || !ids.ValidName(m.Environment) {
		return errors.New("project and environment are required")
	}
	if m.Repository == "" {
		return errors.New("repository is required, so that one project cannot deploy another project's artifact")
	}
	switch m.Artifact {
	case artifact.KindFile:
		if c.ArtifactDir == "" {
			return errors.New("file artifacts need artifact_dir")
		}
	case artifact.KindImage:
	default:
		return errors.New(`artifact must be "file" or "image"`)
	}
	if len(m.Argv) == 0 || !filepath.IsAbs(m.Argv[0]) || placeholder.MatchString(m.Argv[0]) {
		return errors.New("argv must start with the absolute path of a program")
	}
	if m.TimeoutSeconds < 1 || m.TimeoutSeconds > 3600 {
		return errors.New("timeout_seconds must be 1 to 3600")
	}
	if m.Credential != "" && (!ids.ValidName(m.Credential) || c.SecretDir == "" && c.Vault == nil) {
		return errors.New("credential needs a valid name, and vault or secret_dir")
	}
	m.params = map[string]*regexp.Regexp{}
	for name, expr := range m.Params {
		re, err := regexp.Compile(`\A(?:` + expr + `)\z`)
		if err != nil {
			return fmt.Errorf("parameter %s: %w", name, err)
		}
		m.params[name] = re
	}
	for _, a := range m.Argv[1:] {
		for _, p := range placeholder.FindAllString(a, -1) {
			switch p {
			case "{artifact}", "{digest}", "{project}", "{environment}":
				continue
			}
			name, ok := strings.CutPrefix(strings.Trim(p, "{}"), "param.")
			if !ok || m.params[name] == nil {
				return fmt.Errorf("unknown placeholder %s", p)
			}
		}
	}
	return nil
}

func (m *Command) timeout() time.Duration { return time.Duration(m.TimeoutSeconds) * time.Second }

// checkParams accepts exactly the registered parameters. A value may never start
// with "-", so it cannot be read as an option by the deployment program.
func (m *Command) checkParams(got map[string]string) error {
	for name := range got {
		if m.params[name] == nil {
			return fmt.Errorf("parameter %q is not registered", name)
		}
	}
	for name, re := range m.params {
		v, ok := got[name]
		if !ok {
			return fmt.Errorf("parameter %q is missing", name)
		}
		if strings.HasPrefix(v, "-") || strings.ContainsRune(v, 0) || !re.MatchString(v) {
			return fmt.Errorf("parameter %q has a value that is not allowed", name)
		}
	}
	return nil
}
