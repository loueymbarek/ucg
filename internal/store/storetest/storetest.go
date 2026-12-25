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

// New creates a database and returns its address and a function that removes it.
func New() (address string, remove func(), err error) {
	admin := os.Getenv(Variable)
	if admin == "" {
		return "", nil, errors.New(Variable + " is not set. Use ./scripts/check.sh, or run: export " + Variable + "=$(./scripts/db.sh url)")
	}
	u, err := url.Parse(admin)
	if err != nil {
		return "", nil, errors.New(Variable + " is not a valid address")
	}
	name := ids.New("ucg_tmp_")
	if err := Exec(admin, "create database "+name); err != nil {
		return "", nil, err
	}
	u.Path = "/" + name
	return u.String(), func() { _ = Exec(admin, "drop database if exists "+name+" with (force)") }, nil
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
