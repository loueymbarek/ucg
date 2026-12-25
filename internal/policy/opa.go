package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed release.rego
var releaseRego string

// evaluation is the longest time for one decision. A normal one needs far less
// than a millisecond.
const evaluation = time.Second

// allowed lists the only OPA functions that a policy can use. None of them
// reaches the network, the clock, random numbers or the server's settings, so the
// same facts always get the same decision.
var allowed = map[string]bool{
	"eq": true, "equal": true, "gte": true, "lt": true, "internal.member_2": true, "sprintf": true,
}

// version names the rules and the settings together. The length keeps text from
// moving between the two.
func version(text string, doc []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\n%s", len(text), text)
	h.Write(doc)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func compile(text string, data map[string]any, functions map[string]bool) (*rego.PreparedEvalQuery, error) {
	c := ast.CapabilitiesForThisVersion()
	c.Builtins = slices.DeleteFunc(c.Builtins, func(b *ast.Builtin) bool { return !functions[b.Name] })
	c.AllowNet = []string{} // an empty list means no host, but nil means every host
	q, err := rego.New(rego.Query("data.ucg.release.decision"), rego.Module("release.rego", text), rego.Data(data),
		rego.Capabilities(c), rego.Strict(true), rego.StrictBuiltinErrors(true)).PrepareForEval(context.Background())
	if err != nil {
		return nil, fmt.Errorf("policy: the rules do not load: %w", err)
	}
	return &q, nil
}

// prepare loads the rules with the environments as their data.
func (r *Rules) prepare(text string) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var data map[string]any
	if err := json.Unmarshal(b, &data); err != nil {
		return err
	}
	r.query, err = compile(text, data, allowed)
	r.limit = evaluation
	return err
}

// answer is what the rules must return, completely. Pointers show what is missing.
type answer struct {
	Allow     *bool `json:"allow"`
	WouldDeny *bool `json:"would_deny"`
	Reasons   *[]struct {
		Code string `json:"code"`
		Text string `json:"text"`
	} `json:"reasons"`
	Obligations *[]string `json:"obligations"`
}

// Decide asks OPA. With an error, the decision is always a denial. It does not
// stop when the caller goes away: a decision never depends on that.
func (r *Rules) Decide(ctx context.Context, in Input) (Decision, error) {
	d, err := r.ask(ctx, in)
	if err != nil {
		return Decision{Version: r.version, ReasonCodes: []string{"POLICY_ERROR"}, Reasons: []string{"the policy could not be evaluated; ask the administrator of UCG"}}, fmt.Errorf("policy: %w", err)
	}
	return d, nil
}

func (r *Rules) ask(ctx context.Context, in Input) (Decision, error) {
	if r.query == nil {
		return Decision{}, errors.New("no rules are loaded")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.limit)
	defer cancel()
	set, err := r.query.Eval(ctx, rego.EvalInput(map[string]any{"project": in.Project, "environment": in.Environment, "level": in.Level}))
	if err != nil {
		return Decision{}, err
	}
	if len(set) != 1 || len(set[0].Expressions) != 1 {
		return Decision{}, errors.New("the rules gave no decision")
	}
	b, err := json.Marshal(set[0].Expressions[0].Value)
	if err != nil {
		return Decision{}, err
	}
	var a answer
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Decision{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Decision{}, errors.New("data after the decision")
	}
	if a.Allow == nil || a.WouldDeny == nil || a.Reasons == nil || a.Obligations == nil {
		return Decision{}, errors.New("the decision is not complete")
	}
	// A reason is there exactly when something is wrong, and only observe mode allows then.
	if clean := *a.Allow && !*a.WouldDeny; clean != (len(*a.Reasons) == 0) || *a.WouldDeny && !*a.Allow {
		return Decision{}, errors.New("the decision contradicts itself")
	}
	// The server cannot fulfil any obligation yet. Allowing without it would be less safe.
	if len(*a.Obligations) != 0 {
		return Decision{}, fmt.Errorf("unknown obligation %q", *a.Obligations)
	}
	d := Decision{Allow: *a.Allow, WouldDeny: *a.WouldDeny, Version: r.version}
	for _, reason := range *a.Reasons {
		if reason.Code == "" || reason.Text == "" {
			return Decision{}, errors.New("a reason is not complete")
		}
		d.ReasonCodes, d.Reasons = append(d.ReasonCodes, reason.Code), append(d.Reasons, reason.Text)
	}
	return d, nil
}
