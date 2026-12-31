//go:build unix

package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"guardian/internal/grant"
	"guardian/internal/ledger"
	"guardian/internal/pki"
)

// Client talks to the server with the gateway's certificate. The gateway always
// connects outwards; nothing connects to it.
type Client struct {
	Base string // https://ucg.example.tn
	ID   string
	HTTP *http.Client
}

// NewClient builds a client from the configuration.
func NewClient(cfg Config) (*Client, error) {
	if !strings.HasPrefix(cfg.Server, "https://") {
		return nil, errors.New("gateway: server must start with https://")
	}
	c, err := secureClient(cfg.CA, cfg.Cert, cfg.Key)
	if err != nil {
		return nil, err
	}
	return &Client{Base: strings.TrimRight(cfg.Server, "/"), ID: cfg.ID, HTTP: c}, nil
}

// secureClient signs in with the gateway's certificate and trusts one CA. It
// follows no redirect and uses no proxy.
func secureClient(ca, crt, key string) (*http.Client, error) {
	pool, err := pki.Pool(ca)
	if err != nil {
		return nil, err
	}
	if _, err := pki.ReadSecret(key); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// ErrRollback means the server saw a newer ledger from this gateway before.
var ErrRollback = errors.New("this ledger is older than the one the server saw before; run: ucg-gateway new-epoch")

func (c *Client) do(req *http.Request, into any) error {
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error.Code == "LEDGER_ROLLBACK" {
			return ErrRollback
		}
		return &apiError{res.StatusCode, e.Error.Code, e.Error.Message}
	}
	return json.Unmarshal(b, into)
}

type apiError struct {
	status    int
	code, msg string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("server answered %d %s: %s", e.status, e.code, e.msg)
}

// CheckLedger compares the ledger with the last position the server saw.
func (c *Client) CheckLedger(ctx context.Context, l *ledger.Ledger) error {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Base+"/api/v1/gateways/"+c.ID+"/ledger", nil)
	if err != nil {
		return err
	}
	var last struct {
		Epoch, Head string
		Seq         uint64
	}
	if err := c.do(req, &last); err != nil {
		return err
	}
	if last.Epoch == l.Epoch() && !l.Contains(last.Seq, last.Head) {
		return ErrRollback
	}
	return nil
}

// Grants asks for the grants addressed to this gateway, and for the signed policy
// when there are any.
func (c *Client) Grants(ctx context.Context, l *ledger.Ledger) ([]grant.Envelope, []byte, error) {
	w, err := c.work(ctx, l)
	return w.Grants, w.Policy, err
}

// work is what the server wants from this gateway.
type work struct {
	Grants   []grant.Envelope             `json:"grants"`
	Policy   json.RawMessage              `json:"policy"`
	Evidence map[string][]json.RawMessage `json:"evidence"` // by ID of the grant
}

func (c *Client) work(ctx context.Context, l *ledger.Ledger) (out work, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Base+"/api/v1/gateways/"+c.ID+"/grants", nil)
	if err != nil {
		return out, err
	}
	seq, head := l.Position()
	req.Header.Set("UCG-Ledger-Epoch", l.Epoch())
	req.Header.Set("UCG-Ledger-Head", head)
	req.Header.Set("UCG-Ledger-Seq", strconv.FormatUint(seq, 10))
	err = c.do(req, &out)
	return out, err
}

// Report sends one outcome.
func (c *Client) Report(ctx context.Context, requestID, grantID string, s ledger.State, reason string) error {
	b, err := json.Marshal(map[string]string{"request_id": requestID, "grant_id": grantID, "state": string(s), "reason": reason})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.Base+"/api/v1/gateways/"+c.ID+"/results", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	var out map[string]string
	return c.do(req, &out)
}

// Once reports waiting outcomes, then collects and processes grants. If ctx ends
// during a deployment, that deployment is finished first.
func (g *Gateway) Once(ctx context.Context, c *Client) error {
	if !g.checked {
		if err := c.CheckLedger(ctx, g.ledger); err != nil {
			return err
		}
		g.checked = true
	}
	if err := g.report(ctx, c); err != nil {
		return err
	}
	todo, err := c.work(ctx, g.ledger)
	if err != nil {
		return err
	}
	work := context.WithoutCancel(ctx)
	for _, e := range todo.Grants {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var name struct {
			ID string `json:"grant_id"`
		}
		_ = json.Unmarshal(e.Payload, &name) // only to find its evidence; Process checks everything
		o := g.Process(work, e, todo.Policy, todo.Evidence[name.ID]...)
		// A replayed grant already has its outcome in the ledger, and a forged one has no
		// release: they are only recorded. Any other refusal ends the release, so that the pipeline does not wait for nothing.
		if o.Refused != nil && (errors.Is(o.Refused, ledger.ErrUsed) || o.Grant.ID == "") {
			if err := g.ReportRefusal(work, c, e, o); err != nil {
				return err
			}
		} else if o.Refused != nil {
			if err := c.Report(work, o.Grant.RequestID, o.Grant.ID, ledger.Failed, "refused by the gateway: "+o.Refused.Error()); err != nil {
				return err
			}
		}
	}
	return g.report(work, c)
}

// Refused is reported for a grant that must not change its release.
const Refused ledger.State = "REFUSED"

// ReportRefusal tells the server about a replayed grant, or one without a valid
// signature, for the audit record.
func (g *Gateway) ReportRefusal(ctx context.Context, c *Client, e grant.Envelope, o Outcome) error {
	reason := o.Refused.Error()
	if o.Grant.ID == "" {
		reason += fmt.Sprintf(" (content sha256:%x)", sha256.Sum256(e.Payload))
	}
	err := c.Report(ctx, o.Grant.RequestID, o.Grant.ID, Refused, reason)
	var api *apiError
	if errors.As(err, &api) && api.status < 500 {
		// For example a server that is older than this gateway. It must not stop deployments.
		g.log.Error("the server did not record a refused grant", "grant", o.Grant.ID, "reason", reason, "error", err)
		return nil
	}
	return err
}

func (g *Gateway) report(ctx context.Context, c *Client) error {
	for _, r := range g.ledger.Records() {
		if r.Reported || r.State == ledger.Reserved {
			continue
		}
		err := c.Report(ctx, r.RequestID, r.GrantID, r.State, r.Reason)
		var api *apiError
		if errors.As(err, &api) && (api.status == 404 || api.status == 409) {
			g.log.Error("the server did not accept an outcome", "request", r.RequestID, "state", r.State, "error", err)
			err = nil // final answer; asking again would not help
		}
		if err != nil {
			return err
		}
		if err := g.ledger.MarkReported(r.GrantID); err != nil {
			return err
		}
	}
	return nil
}

// Run repeats Once until ctx ends. It stops for good if the ledger was rolled back.
func (g *Gateway) Run(ctx context.Context, c *Client, every time.Duration) error {
	for {
		if err := g.Once(ctx, c); err != nil && ctx.Err() == nil {
			if errors.Is(err, ErrRollback) {
				return err
			}
			g.log.Warn("cannot reach the server or finish the work; trying again", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}
