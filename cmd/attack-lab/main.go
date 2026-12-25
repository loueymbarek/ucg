//go:build unix

// Command attack-lab runs one valid release and five attacks against a real
// server and gateway in a temporary directory. It ends with an error if any
// attack gets through.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"guardian/internal/grant"
	"guardian/internal/lab"
	"guardian/internal/ledger"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "\nATTACK LAB FAILED:", err)
		os.Exit(1)
	}
	fmt.Println("\nOne release deployed. Five attacks blocked.")
}

func run() error {
	dir, err := os.MkdirTemp("", "ucg-lab-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	l, err := lab.New(dir)
	if err != nil {
		return err
	}
	defer l.Close()
	ctx := context.Background()

	step := func(n int, title string) { fmt.Printf("\n%d. %s\n", n, title) }
	say := func(f string, a ...any) { fmt.Printf("   "+f+"\n", a...) }
	unchanged := func(count int, reads int64) error {
		app, n := l.Deployed()
		if app != "version 1" || n != count {
			return fmt.Errorf("production changed: %q after %d deployments", app, n)
		}
		if got := l.Secrets.Reads.Load(); got != reads {
			return fmt.Errorf("the credential was read %d times, expected %d", got, reads)
		}
		say("production still runs version 1; the production password was not read")
		return nil
	}

	step(1, "Normal release")
	good, err := l.Build("version 1")
	if err != nil {
		return err
	}
	req, code, err := l.Ask("production", good, map[string]string{"replicas": "2"})
	if err != nil || code != 201 {
		return errors.Join(err, fmt.Errorf("request refused: %d", code))
	}
	// Keep a copy of the signed grant, as an attacker on the gateway's network path might.
	stolen, _, err := l.Client.Grants(ctx, l.Gateway.Ledger())
	if err != nil || len(stolen) != 1 {
		return errors.Join(err, errors.New("no grant was issued"))
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		return err
	}
	rel, err := l.Status(req.ID)
	if err != nil || rel.Status != "succeeded" {
		return errors.Join(err, fmt.Errorf("release is %s: %s", rel.Status, rel.Reason))
	}
	say("the pipeline asked, the gateway deployed version 1")

	step(2, "Attack: swap the artifact after it was approved")
	if req, _, err = l.Ask("production", good, map[string]string{"replicas": "2"}); err != nil {
		return err
	}
	if _, err := l.Build("version 1 with a backdoor"); err != nil {
		return err
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		return err
	}
	if rel, err = l.Status(req.ID); err != nil || rel.Status != "failed" || !strings.HasPrefix(rel.Reason, "artifact swapped") {
		return errors.Join(err, fmt.Errorf("release is %s: %s", rel.Status, rel.Reason))
	}
	say("BLOCKED: %s", rel.Reason)
	if err := unchanged(1, 1); err != nil {
		return err
	}
	if _, err := l.Build("version 1"); err != nil {
		return err
	}

	step(3, "Attack: use the first grant again")
	o := l.Gateway.Process(ctx, stolen[0], l.Signed["lab-org"])
	if !errors.Is(o.Refused, ledger.ErrUsed) {
		return fmt.Errorf("replay gave %+v", o)
	}
	say("BLOCKED: %v", o.Refused)
	if err := unchanged(1, 1); err != nil {
		return err
	}

	step(4, "Attack: change the environment inside a signed grant")
	forged := stolen[0]
	forged.Payload = []byte(strings.Replace(string(forged.Payload), `"production"`, `"trial"`, 1))
	o = l.Gateway.Process(ctx, forged, l.Signed["lab-org"])
	if !errors.Is(o.Refused, grant.ErrSignature) {
		return fmt.Errorf("forgery gave %+v", o)
	}
	say("BLOCKED: %v", o.Refused)
	if err := unchanged(1, 1); err != nil {
		return err
	}

	step(5, "Attack: hide a command in a deployment parameter")
	if req, _, err = l.Ask("production", good, map[string]string{"replicas": "2; rm -rf /"}); err != nil {
		return err
	}
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		return err
	}
	if rel, err = l.Status(req.ID); err != nil || rel.Status != "failed" {
		return errors.Join(err, fmt.Errorf("release is %s", rel.Status))
	}
	say("BLOCKED: %s", rel.Reason)
	if err := unchanged(1, 1); err != nil {
		return err
	}

	step(6, "Attack: a pipeline tries to read the grants")
	var answer struct{ Error struct{ Message string } }
	code, err = l.Call("GET", "/api/v1/gateways/gw-a/grants", l.Key, nil, &answer)
	if err != nil || code != 403 {
		return errors.Join(err, fmt.Errorf("status code %d", code))
	}
	say("BLOCKED: %s", answer.Error.Message)
	return unchanged(1, 1)
}
