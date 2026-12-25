//go:build unix

package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"guardian/internal/pki"
)

const passphraseHelp = "file with the passphrase, for scripts; without it, the command asks"

// passphrase returns the passphrase for keys that stay with the administrator.
func passphrase(file, what string, twice bool) ([]byte, error) {
	if file != "" {
		return pki.ReadPassphrase(file)
	}
	p, err := ask("Passphrase for " + what + ": ")
	if err != nil {
		return nil, err
	}
	if !twice {
		return p, nil
	}
	if err := pki.CheckPassphrase(p); err != nil {
		return nil, err
	}
	again, err := ask("The same passphrase again: ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p, again) {
		return nil, errors.New("the two passphrases differ")
	}
	return p, nil
}

// ask reads one line from the terminal without showing it. Tests replace it.
var ask = func(question string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("there is no terminal to ask for the passphrase; use -passphrase-file")
	}
	defer tty.Close()
	stty := func(arg string) error {
		c := exec.Command("stty", arg)
		c.Stdin = tty
		return c.Run()
	}
	// Ctrl-C must not leave a terminal that shows nothing.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP)
	defer signal.Stop(stop)
	done := make(chan struct{})
	defer close(done)
	if err := stty("-echo"); err != nil {
		return nil, errors.New("the terminal cannot hide the passphrase; use -passphrase-file")
	}
	defer func() { _ = stty("echo"); fmt.Fprintln(tty) }()
	go func() {
		select {
		case <-stop:
			_ = stty("echo")
			os.Exit(130)
		case <-done:
		}
	}()
	fmt.Fprint(tty, question)
	line, err := bufio.NewReader(tty).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

// readFile reads a private file that has no other name. It looks only at the file
// that it opened: another user of the folder cannot exchange it in between.
func readFile(path string) ([]byte, *syscall.Stat_t, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, nil, fmt.Errorf("%s is a link; name the file itself", path)
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !st.Mode().IsRegular():
		return nil, nil, fmt.Errorf("%s is not a file", path)
	case st.Mode().Perm()&0o077 != 0:
		return nil, nil, fmt.Errorf("%s can be read by other users; run: chmod 600 %s", path, path)
	case sys.Nlink > 1:
		return nil, nil, fmt.Errorf("%s has another name on the disk (a hard link), which would keep the old key; delete that first", path)
	}
	const most = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err == nil && len(b) > most {
		err = fmt.Errorf("%s is too large for a key", path)
	}
	return b, sys, err
}

// encrypt encrypts a key file of an earlier version in its place.
func encrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	path := fs.String("key", "", "ca.key, policy-signing.key or grant-signing.key without encryption")
	file := fs.String("passphrase-file", "", passphraseHelp+". For grant-signing.key: the \"passphrase_file\" of server.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("-key is required")
	}
	// Nothing could read another key after this, such as the ones of the TLS certificates.
	if name := filepath.Base(*path); !slices.Contains([]string{"ca.key", "policy-signing.key", "grant-signing.key"}, name) {
		return fmt.Errorf("%s: only ca.key, policy-signing.key and grant-signing.key are encrypted", *path)
	}
	if filepath.Base(*path) == "grant-signing.key" && *file == "" {
		return errors.New("grant-signing.key needs -passphrase-file: the \"passphrase_file\" of server.json, which the server uses for all its keys")
	}
	plain, st, err := readFile(*path)
	if err != nil {
		return err
	}
	pass, err := passphrase(*file, *path, true)
	if err != nil {
		return err
	}
	b, err := pki.EncryptFile(plain, pass)
	if err != nil {
		return fmt.Errorf("%s %w", *path, err)
	}
	if err := replace(*path, b, st); err != nil {
		return err
	}
	fmt.Printf("%s is encrypted. Delete copies and backups of the old file: anybody who has one has the key.\n", *path)
	return nil
}
