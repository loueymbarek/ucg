//go:build unix

// Command ucg-gateway runs the deployment gateway.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"guardian/internal/gateway"
	"guardian/internal/ledger"
	"guardian/internal/pki"
)

const usage = `ucg-gateway -config <file> run         collect and perform approved deployments
ucg-gateway -config <file> ledger      show the ledger (stop the gateway first)
ucg-gateway -config <file> new-epoch   start a new ledger; needed after restoring a backup
`

func main() {
	path := flag.String("config", "gateway.json", "configuration file")
	every := flag.Duration("every", 2*time.Second, "how often to ask for grants")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*path, flag.Arg(0), *every); err != nil {
		fmt.Fprintln(os.Stderr, "ucg-gateway:", err)
		os.Exit(1)
	}
}

func run(path, action string, every time.Duration) error {
	cfg, err := gateway.LoadConfig(path)
	if err != nil {
		return err
	}
	switch action {
	case "run":
		var keys []ed25519.PublicKey
		for _, p := range cfg.GrantKeys {
			k, err := pki.ReadPublic(p)
			if err != nil {
				return err
			}
			keys = append(keys, k)
		}
		if cfg.PolicyKey == "" {
			return errors.New(`"policy_key" is missing in the configuration: copy policy-signing.pub of the organisation to this folder, as docs/policy.md says`)
		}
		policyKey, err := pki.ReadPublic(cfg.PolicyKey)
		if err != nil {
			return err
		}
		// First, because it removes password files that a crash left.
		g, err := gateway.New(cfg, keys, policyKey, nil, slog.Default())
		if err != nil {
			return err
		}
		defer g.Close()
		client, err := gateway.NewClient(cfg)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		slog.Info("gateway started", "id", cfg.ID, "epoch", g.Ledger().Epoch())
		return g.Run(ctx, client, max(every, 100*time.Millisecond))
	case "ledger":
		l, err := ledger.Open(gateway.LedgerPath(cfg))
		if err != nil {
			return err
		}
		defer l.Close()
		fmt.Println("epoch", l.Epoch())
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "REQUEST\tSTATE\tREPORTED\tREASON")
		for _, r := range l.Records() {
			fmt.Fprintf(w, "%s\t%s\t%v\t%s\n", r.RequestID, r.State, r.Reported, r.Reason)
		}
		return w.Flush()
	case "new-epoch":
		epoch, old, damage, err := ledger.NewEpoch(gateway.LedgerPath(cfg))
		// Also after an error, because the next run may not see the damage any more.
		if damage != nil {
			fmt.Println("WARNING:", damage)
			fmt.Println("The gateway may accept an older policy that has not expired. If this is not a new gateway, sign the policy again.")
		}
		if epoch != "" {
			fmt.Printf("new epoch %s; every earlier grant is now refused\n", epoch)
		}
		if old != "" {
			fmt.Println("old ledger kept at", old)
		}
		return err
	}
	return fmt.Errorf("unknown action %q", action)
}
