package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestAttackTokenDoesNotPrint(t *testing.T) {
	const secret = "aaaa-CANARY-aaaa-aaaa"
	tok, err := NewToken(secret)
	if err != nil {
		t.Fatal(err)
	}
	type outer struct {
		A Token
		b Token
		M map[string]Token
		P *Token
		E any
	}
	v := outer{tok, tok, map[string]Token{"x": tok}, &tok, tok}
	var out bytes.Buffer
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, f+" "+f+" "+f, v, &v, tok)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(b)
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(h).Info("x", "a", tok, "b", v, "c", &v, "d", errors.Join(fmt.Errorf("%v", tok)))
	}
	for _, bad := range []string{"CANARY", "43414e415259", "0123456789"} {
		if strings.Contains(out.String(), bad) {
			t.Error("shown:", bad, out.String())
		}
	}
}

// A sealed token opens only at exactly its place, also when the parts of two places join to the same text.
func TestAttackSealIsBoundToEveryPart(t *testing.T) {
	box, _ := NewBox(bytes.Repeat([]byte{1}, 32))
	tok, _ := NewToken("aaaa-aaaa-aaaa-aaaa")
	p := Place{"org", "con", GitLab, "https://a.example"}
	sealed := box.Seal(p, tok)
	for name, other := range map[string]Place{
		"organisation": {"org2", "con", GitLab, p.Address},
		"connection":   {"org", "con2", GitLab, p.Address},
		"kind":         {"org", "con", GitHub, p.Address},
		"address":      {"org", "con", GitLab, p.Address + "/"},
		"case":         {"org", "con", GitLab, "https://A.example"},
		"joined":       {"org\"\n\"con", "", GitLab, p.Address},
		"shifted":      {"orgc", "on", GitLab, p.Address},
	} {
		if _, err := box.Open(other, sealed); !errors.Is(err, ErrSealed) {
			t.Error("opened at another", name)
		}
	}
	for i := range sealed {
		x := bytes.Clone(sealed)
		x[i] ^= 1
		if _, err := box.Open(p, x); err == nil {
			t.Error("opened with a changed byte", i)
		}
	}
	for n := range len(sealed) {
		if _, err := box.Open(p, sealed[:n]); err == nil {
			t.Error("opened when cut", n)
		}
	}
	if bytes.Equal(sealed, box.Seal(p, tok)) {
		t.Error("the nonce is not random")
	}
}
