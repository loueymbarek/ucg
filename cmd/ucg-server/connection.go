//go:build unix

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"guardian/internal/connector"
	"guardian/internal/pki"
)

const tokenKeyFile = "connection-tokens.key"

func readTokenKey(dir string, pass []byte) (*connector.Box, error) {
	key, err := pki.ReadTokenKey(filepath.Join(dir, tokenKeyFile), pass)
	if err != nil {
		return nil, err
	}
	return connector.NewBox(key)
}

// connectionKey makes the key for the tokens of connections. New installations have one.
func connectionKey(args []string) error {
	fs := flag.NewFlagSet("connection key", flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	org := fs.String("organisation", "", "organisation; not needed when the server has only one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	if err := choose(c, org); err != nil {
		return err
	}
	pass, err := pki.ReadPassphrase(c.PassphraseFile)
	if err != nil {
		return err
	}
	file, err := pki.NewTokenKey(pass)
	if err != nil {
		return err
	}
	name := filepath.Join(c.OrganisationDir, *org, tokenKeyFile)
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already. Without it, nobody can use the saved tokens. To change the key, move the file away first, then enter each token again", name)
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(file); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(name)) // made just now, by this command
	}
	fmt.Printf("Created %s. It must belong to the user of the server. Restart the server.\n", name)
	return nil
}
