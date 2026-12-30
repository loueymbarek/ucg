package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/githubtest"
	"guardian/internal/policyfile"
)

const secret = "aaaa-canary-aaaa-aaaa"

func TestAddress(t *testing.T) {
	const gitlab = "https://gitlab.example"
	for _, c := range []struct {
		s    policyfile.CISystem
		kind Kind
		want string
	}{{policyfile.CISystem{Type: "gitlab", Issuer: gitlab}, GitLab, gitlab}, {policyfile.CISystem{Type: "github", Issuer: "https://token.actions.githubusercontent.com/acme"}, GitHub, "https://api.github.com"}, {policyfile.CISystem{Issuer: gitlab}, "", ""}, {policyfile.CISystem{Type: "jenkins", Issuer: gitlab}, "", ""}} {
		if kind, got, err := Address(c.s); got != c.want || kind != c.kind || (err == nil) != (c.want != "") {
			t.Error(c.s, kind, got, err)
		}
	}
	hub, err := NewApp("1", "2", githubtest.Key())
	if err != nil {
		t.Fatal(err)
	}
	if New(GitLab, gitlab, Token{}, nil, nil) == nil || New(GitHub, gitlab, Token{}, nil, nil) != nil || New(GitHub, gitlab, hub, nil, nil) == nil || New("", gitlab, Token{}, nil, nil) != nil {
		t.Error("the wrong connectors")
	}
	if !Has(GitLab) || !Has(GitHub) || Has("") {
		t.Error("the wrong answers")
	}
}

func TestSealedTokenOpensInOnePlace(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	b, err := NewBox(key)
	if err != nil {
		t.Fatal(err)
	}
	token, err := NewToken(secret)
	if err != nil {
		t.Fatal(err)
	}
	p := Place{"org-a", "con_1", GitLab, "https://gitlab.example"}
	sealed := b.Seal(p, token)
	if bytes.Contains(sealed, []byte(secret)) || bytes.Equal(sealed, b.Seal(p, token)) {
		t.Error("the token is visible, or two are the same")
	}
	if got, err := b.Open(p, sealed); err != nil || got.Reveal() != secret {
		t.Fatal(err)
	}
	for _, q := range []Place{{}, {"org-b", "con_1", GitLab, p.Address}, {"org-a", "con_2", GitLab, p.Address}, {"org-a", "con_1", GitHub, p.Address}, {"org-a", "con_1", GitLab, "https://evil.example"}} {
		if got, err := b.Open(q, sealed); !errors.Is(err, ErrSealed) || got.Reveal() != "" {
			t.Error("opened at", q)
		}
	}
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, err := b.Open(p, bad); !errors.Is(err, ErrSealed) {
			t.Fatal("opened with a changed byte", i)
		}
	}
	for _, bad := range [][]byte{nil, sealed[:5], sealed[:len(sealed)-1]} {
		if _, err := b.Open(p, bad); !errors.Is(err, ErrSealed) {
			t.Error("opened a part")
		}
	}
	other, _ := NewBox(bytes.Repeat([]byte{2}, 32))
	if _, err := other.Open(p, sealed); !errors.Is(err, ErrSealed) {
		t.Error("opened with another key")
	}
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := NewBox(make([]byte, n)); err == nil {
			t.Error("a key of", n, "bytes")
		}
	}
}

// AT-010: no way to print a token shows it.
func TestTokenIsNeverPrinted(t *testing.T) {
	token, _ := NewToken(secret)
	type holder struct {
		T Token
		P *Token
		m map[string]Token
	}
	h := holder{token, &token, map[string]Token{"a": token}}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "token", token, "holder", h, "p", &token)
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "token", token, "holder", h, "p", &token)
	j, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	all := log.String() + string(j)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		all += fmt.Sprintf(verb, token) + fmt.Sprintf(verb, &token) + fmt.Sprintf(verb, h)
	}
	if strings.Contains(all, secret) || strings.Contains(all, secret[6:]) || strings.Contains(strings.ToLower(all), fmt.Sprintf("%x", secret)) {
		t.Error(all)
	}
}

func TestTokenForm(t *testing.T) {
	for _, bad := range []string{"", "short", strings.Repeat("a", 15), strings.Repeat("a", 4097), secret + " ", secret + "\n", "\t" + secret, secret + "é", secret + "\x00"} {
		if _, err := NewToken(bad); err == nil || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// FR-025: the list says something about each operation, and claims no test without a date.
func TestSystems(t *testing.T) {
	if n := reflect.TypeFor[Connector]().NumMethod(); n != len(Operations)+1 { // "runs" is the list and one of them, Check is none, and the events are Envelope.Event
		t.Error(n, "methods, but these operations:", Operations)
	}
	for _, s := range Systems() {
		if len(s.Can) != len(Operations) || s.Name == "" || len(s.Levels) == 0 || len(s.Missing) == 0 {
			t.Error(s.Name, "is not complete")
		}
		for _, o := range Operations {
			if a := s.Can[o]; a != "yes" && a != "no" && a != "planned" || a == "yes" && (!s.Connector || s.Tested == "") {
				t.Error(s.Name, o, a)
			}
		}
		if _, err := time.Parse(time.DateOnly, s.Tested); err != nil {
			t.Error(s.Name, err)
		}
	}
}
