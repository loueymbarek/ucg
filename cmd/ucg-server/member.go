//go:build unix

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"guardian/internal/roles"
	"guardian/internal/server"
	"guardian/internal/signin"
	"guardian/internal/store"
)

// memberAdd makes the first tenant owner, or a new one when nobody can sign in
// as an owner. Owners do everything else through the API.
func memberAdd(args []string) error {
	fs := flag.NewFlagSet("member add", flag.ContinueOnError)
	path := fs.String("config", "server.json", "configuration file")
	org := fs.String("organisation", "", "organisation; not needed when the server has only one")
	subject := fs.String("owner", "", "fixed ID of the person at the identity provider; the page after sign-in shows it")
	approves := fs.String("approves", "", "environments whose releases the person may approve, with commas between them")
	accounts := map[string]string{}
	fs.Func("account", "who the person is in a CI system, as issuer=claim:value, such as https://gitlab.example.com=user_id:42 (can be repeated)", func(s string) error {
		issuer, name, ok := strings.Cut(s, "=")
		if !ok {
			return errors.New("use issuer=claim:value")
		}
		if accounts[issuer] != "" {
			return errors.New("-account twice for the same issuer")
		}
		accounts[issuer] = name
		return nil
	})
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
	if !signin.ValidSubject(*subject) {
		return errors.New("-owner must be the ID of a person at the identity provider")
	}
	provider, err := signin.Read(filepath.Join(c.OrganisationDir, *org))
	if err != nil {
		return err
	}
	if provider == nil {
		return fmt.Errorf("organisation %s has no sign-in.json", *org)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, c.Database)
	if errors.Is(err, store.ErrLocked) {
		return fmt.Errorf("%w: stop the server first", err)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	records, err := db.Organisation(ctx, *org)
	if err != nil {
		return err
	}
	m := store.Member{Issuer: provider.Issuer, Subject: *subject, Grant: roles.Grant{Role: roles.TenantOwner, AllProjects: true, Accounts: accounts}}
	if *approves != "" {
		m.Approves = strings.Split(*approves, ",")
	}
	if err := records.SetMember(ctx, store.By{Computer: server.ComputerUser()}, m); err != nil {
		return err
	}
	fmt.Printf("%s is a tenant owner of %s", *subject, *org)
	if len(m.Approves) > 0 {
		fmt.Printf(", and may approve releases in %s", strings.Join(m.Approves, ", "))
	}
	fmt.Println(". Start the server again.")
	return nil
}
