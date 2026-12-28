//go:build unix

package signin

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRead(t *testing.T) {
	const good = `{"issuer":"https://login.example/realms/a","client_id":"ucg","acr_values":["2"]}`
	read := func(text, secret string, mode os.FileMode) (*Config, error) {
		dir := t.TempDir()
		for name, content := range map[string]string{"sign-in.json": text, "sign-in.secret": secret} {
			if content == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), mode); err != nil {
				t.Fatal(err)
			}
		}
		return Read(dir)
	}
	if c, err := read("", "", 0o600); c != nil || err != nil {
		t.Error("without the file:", c, err)
	}
	c, err := read(good, "s\n", 0o600)
	if err != nil || c.Secret != "s" || c.ACR[0] != "2" || c.Issuer != "https://login.example/realms/a" {
		t.Fatal(c, err)
	}
	if _, err := read(good, "", 0o600); err == nil {
		t.Error("no secret")
	}
	if _, err := read(good, " \n", 0o600); err == nil {
		t.Error("empty secret")
	}
	if _, err := read(good, "s", 0o644); err == nil {
		t.Error("everybody can read the secret")
	}
	for name, text := range map[string]string{
		"http":          strings.Replace(good, "https", "http", 1),
		"no issuer":     `{"client_id":"ucg"}`,
		"no host":       `{"issuer":"https:///x","client_id":"ucg"}`,
		"password":      `{"issuer":"https://a:b@login.example","client_id":"ucg"}`,
		"query":         `{"issuer":"https://login.example?a=b","client_id":"ucg"}`,
		"fragment":      `{"issuer":"https://login.example#","client_id":"ucg"}`,
		"no client ID":  `{"issuer":"https://login.example"}`,
		"twice":         `{"issuer":"https://login.example","client_id":"ucg","acr_values":["2"],"ACR_values":[]}`,
		"spelling":      `{"issuer":"https://login.example","client_id":"ucg","acr":["2"]}`,
		"empty value":   `{"issuer":"https://login.example","client_id":"ucg","acr_values":[""]}`,
		"empty method":  `{"issuer":"https://login.example","client_id":"ucg","amr_values":["otp",""]}`,
		"empty list":    `{"issuer":"https://login.example","client_id":"ucg","acr_values":[]}`,
		"no CA file":    `{"issuer":"https://login.example","client_id":"ucg","ca":"none.crt"}`,
		"data after it": good + "{}",
	} {
		if c, err := read(text, "s", 0o600); err == nil {
			t.Error(name, c)
		}
	}
}

func TestRegistration(t *testing.T) {
	r := func(issuer, id string) string { return Config{Issuer: issuer, ClientID: id}.Registration() }
	base := r("https://login.example/a", "ucg")
	for _, issuer := range []string{"https://LOGIN.example/a", "https://login.example:443/a", "https://login.example/a/", "HTTPS://login.example/a"} {
		if r(issuer, "ucg") != base {
			t.Error(issuer)
		}
	}
	for _, other := range []string{r("https://login.example/b", "ucg"), r("https://login.example/A", "ucg"), r("https://login.example/a", "ucg2"), r("https://login.example:444/a", "ucg")} {
		if other == base {
			t.Error(other)
		}
	}
}

func TestNew(t *testing.T) {
	c := Config{Issuer: "https://login.example", ClientID: "ucg", Secret: "s"}
	for _, redirect := range []string{"/auth/callback", "http://ucg.example/auth/callback", ""} {
		if _, err := New(c, redirect, time.Now); err == nil {
			t.Error(redirect)
		}
	}
	if _, err := New(Config{}, "https://ucg.example/auth/callback", time.Now); err == nil {
		t.Error("empty settings")
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{"Amira": "Amira", "a\x1b[2Jb": "a\uFFFD[2Jb", "a\u202Eb": "a\uFFFDb", "a\xffb": "a\uFFFDb", "a\x00b": "a\uFFFDb", "محمد": "محمد", strings.Repeat("é", 200): strings.Repeat("é", 100)} {
		if got := clean(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A sign-in without its secrets is refused before anybody is asked.
func TestFlowWithoutItsSecrets(t *testing.T) {
	c := Config{Issuer: "https://127.0.0.1:1", ClientID: "ucg", Secret: "s"}
	p, err := New(c, "https://ucg.example/auth/callback", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]Flow{"state": {Nonce: "n", Verifier: "v"}, "nonce": {State: "s", Verifier: "v"}, "verifier": {State: "s", Nonce: "n"}} {
		var no *Refused
		if _, err := p.Finish(context.Background(), f, url.Values{"state": {f.State}, "code": {"c"}}); !errors.As(err, &no) {
			t.Error("without", name, err)
		}
	}
	c.AMR = []string{}
	if c.Check() == nil {
		t.Error("an empty list of methods")
	}
}
