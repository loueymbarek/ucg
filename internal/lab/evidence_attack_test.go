//go:build unix

package lab

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/evidence"
)

// raw signs a statement that evidence.Statement would not write.
func (p *proving) raw(t *testing.T, kind, predicate string, by crypto.Signer) json.RawMessage {
	t.Helper()
	_, digest, _ := strings.Cut(p.art, "@sha256:")
	b, err := evidence.Seal([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"`+digest+`"}}],"predicateType":"`+kind+`","predicate":`+predicate+`}`), by)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func finishedAt(when string) string {
	return `{"check":"secrets","tool":{"name":"outil é <&> \" \\ 漏","version":"##vso[x]"},"status":"passed","finished":"` + when + `","report":{}}`
}

// Whatever was accepted must not stop the next start of the server.
func TestAttackEvidenceRestart(t *testing.T) {
	p := newProving(t)
	for name, e := range map[string]json.RawMessage{
		"strange text":  p.raw(t, evidence.CheckResult, finishedAt("2020-02-29T23:59:59.123456789+23:59"), p.scanner),
		"an old one":    p.raw(t, evidence.CheckResult, finishedAt("1970-01-01T00:00:01Z"), p.scanner),
		"a large one":   p.raw(t, "urn:x:<é&>", `{"a":"`+strings.Repeat("é", 500_000)+`","z":"\u0000"}`, p.scanner),
		"nul in a name": p.raw(t, "urn:x:y", `{"\u0000":"\ud800"}`, p.build),
	} {
		if a, code := p.sends(t, p.Key, "payments", e); code != 201 {
			t.Error(name, code, a.Error)
		}
	}
	release := p.asked(t)
	before := p.shows(t, "admin", release)
	p.StopServer()
	if err := p.StartServer(); err != nil {
		t.Fatal("the server does not start:", err)
	}
	if after := p.shows(t, "admin", release); len(before.Evidence) != 4 || len(after.Evidence) != 4 {
		t.Error(len(before.Evidence), len(after.Evidence))
	}
}

// A time that no JSON can hold is wrong evidence, not a broken database.
func TestAttackEvidenceImpossibleTime(t *testing.T) {
	p := newProving(t)
	a, code := p.sends(t, p.Key, "payments", p.raw(t, evidence.CheckResult, finishedAt("0000-01-01T00:00:00+01:00"), p.scanner))
	if code != 400 || a.Error.Code != "INVALID_EVIDENCE" {
		t.Error("a signed time before the year 0:", code, a.Error)
	}
}

// ECDSA lets anybody make a second signature from the first one. It is the same evidence.
func TestAttackEvidenceCopiesAtOnce(t *testing.T) {
	p := newProving(t)
	first := p.signed(t, p.result(nil), p.art, p.build)
	var env struct {
		PayloadType string              `json:"payloadType"`
		Payload     string              `json:"payload"`
		Signatures  []map[string]string `json:"signatures"`
	}
	if err := json.Unmarshal(first, &env); err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(env.Signatures[0]["sig"])
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	sig.S.Sub(p.build.(*ecdsa.PrivateKey).Curve.Params().N, sig.S)
	der, _ = asn1.Marshal(sig)
	env.Signatures = []map[string]string{{"sig": base64.URLEncoding.EncodeToString(der), "keyid": "scanner"}}
	second, _ := json.Marshal(env)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes, found := map[int]int{}, map[string]int{}
	for i := range 12 {
		wg.Go(func() {
			e := first
			if i%2 == 1 {
				e = second
			}
			var a proved
			code, err := p.Call("POST", evidenceAPI, p.Key, map[string]any{"project": "payments", "evidence": e}, &a)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			codes[code]++
			found[a.ID]++
		})
	}
	wg.Wait()
	if codes[201] != 1 || codes[200] != 11 || len(found) != 1 {
		t.Error(codes, found)
	}
	_, text := p.who["admin"].get("/api/v1/audit?limit=100")
	if n := strings.Count(text, "evidence received"); n != 1 {
		t.Error(n, "events")
	}
}

// Many at once do not pass the limit of an hour.
func TestAttackEvidenceLimitAtOnce(t *testing.T) {
	p := newProving(t)
	at := func(i int) json.RawMessage {
		return p.signed(t, p.result(func(r *evidence.Result) { r.Run = fmt.Sprint(i) }), p.art, p.scanner)
	}
	for i := range 97 {
		if _, code := p.sends(t, p.Key, "payments", at(i)); code != 201 {
			t.Fatal(i, code)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := range 12 {
		e := at(100 + i)
		wg.Go(func() {
			code, err := p.Call("POST", evidenceAPI, p.Key, map[string]any{"project": "payments", "evidence": e}, nil)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			codes[code]++
		})
	}
	wg.Wait()
	if (codes[201] != 3 || codes[429] != 9) && time.Now().Minute() != 0 {
		t.Error(codes)
	}
}
