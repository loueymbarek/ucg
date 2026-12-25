// Package storetest gives each test or demonstration its own empty database.
package storetest

import (
	"context"
	"errors"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/ids"
)

// Variable names the environment variable with the address of the test database server.
const Variable = "UCG_TEST_DATABASE"

// Database has the addresses of one empty database, for three users.
type Database struct {
	Admin  string // superuser: ignores row-level security, for damage on purpose
	Owner  string // changes the structure
	Server string // what ucg-server uses
	Remove func()
}

// ServerUser is the restricted user in Database.Server.
const ServerUser = "ucg_test_server"

// New creates an empty database.
func New() (Database, error) {
	admin := os.Getenv(Variable)
	if admin == "" {
		return Database{}, errors.New(Variable + " is not set. Use ./scripts/check.sh, or run: export " + Variable + "=$(./scripts/db.sh url)")
	}
	u, err := url.Parse(admin)
	if err != nil {
		return Database{}, errors.New(Variable + " is not a valid address")
	}
	// Users belong to the whole test server. Tests in other processes may create them now too.
	for _, user := range []string{"ucg_test_owner", ServerUser} {
		if err := Exec(admin, "do $$ begin create role "+user+" login; exception when duplicate_object or unique_violation then null; end $$"); err != nil {
			return Database{}, err
		}
	}
	name := ids.New("ucg_tmp_")
	if err := Exec(admin, "create database "+name+" owner ucg_test_owner"); err != nil {
		return Database{}, err
	}
	u.Path = "/" + name
	as := func(user string) string {
		v, q := *u, u.Query()
		if user != "" {
			q.Set("user", user)
		}
		v.RawQuery = q.Encode()
		return v.String()
	}
	return Database{Admin: as(""), Owner: as("ucg_test_owner"), Server: as(ServerUser),
		Remove: func() { _ = Exec(admin, "drop database if exists "+name+" with (force)") }}, nil
}

// Exec runs SQL on its own connection, as a database administrator would.
func Exec(address, sql string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, address)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, sql)
	return err
}

// Text returns the one text that a query gives.
func Text(address, sql string) (s string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, address)
	if err != nil {
		return "", err
	}
	defer c.Close(ctx)
	err = c.QueryRow(ctx, sql).Scan(&s)
	return s, err
}
