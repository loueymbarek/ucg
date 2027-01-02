package evidence

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/internal/policyfile"
	"guardian/internal/report"
)

func listOf(kind, predicate string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + file[7:] + `"}}],"predicateType":"` + kind + `","predicate":` + predicate + `}`)
}

const (
	cdx = `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"2026-12-31T10:00:00Z","tools":[{"name":"npm","version":"10"}]},"components":[{"name":"a","version":"1","purl":"pkg:npm/a@1"}]}`
	spd = `{"spdxVersion":"SPDX-2.3","packages":[{"name":"a"}]}`
)

// AT-028: a signed list of parts is read, and a wrong one is refused.
func TestSignedLists(t *testing.T) {
	k := setUp(t)
	e, err := Read(seal(t, listOf("https://cyclonedx.org/bom", cdx), k.scanner), k.policy, "pay", now)
	if err != nil || *e.Parts != (report.Parts{Format: "CycloneDX 1.5", Count: 1}) || *e.Tool != (Tool{"npm", "10"}) || e.Finished.Hour() != 10 || e.Check != "" {
		t.Fatal(e, err)
	}
	if problems := e.Problems(k.policy, "pay", "c", "1"); len(problems) != 0 {
		t.Error(problems)
	}
	e, err = Read(seal(t, listOf("https://spdx.dev/Document/v2.3", spd), k.build), k.policy, "pay", now)
	if err != nil || *e.Parts != (report.Parts{Format: "SPDX 2.3", Count: 1, NoVersion: 1, NoID: 1}) || e.Tool != nil || e.Finished != nil || !e.SelfAttested {
		t.Fatal(e, err)
	}
	e, err = Read(seal(t, listOf("https://cyclonedx.org/bom/v1.5", `{"bomFormat":"CycloneDX","specVersion":"1.5"}`), k.scanner), k.policy, "pay", now)
	if err != nil || strings.Join(e.Problems(k.policy, "pay", "c", "1"), " ") != PartsMissing {
		t.Error(e, err)
	}
	old := e // kept before UCG read lists
	old.Parts = nil
	if strings.Join(old.Problems(k.policy, "pay", "c", "1"), " ") != NotRead {
		t.Error(old.Problems(k.policy, "pay", "c", "1"))
	}
	for name, raw := range map[string][]byte{
		"another format": listOf("https://spdx.dev/Document", cdx),
		"the other way":  listOf("https://cyclonedx.org/bom", spd),
		"text":           listOf("https://spdx.dev/Document", `"SPDXVersion: SPDX-2.3"`),
		"empty":          listOf("https://cyclonedx.org/bom", `{}`),
		"future":         listOf("https://cyclonedx.org/bom", strings.Replace(cdx, "2026-12-31T10", "2026-12-31T13", 1)),
	} {
		if e, err := Read(seal(t, raw, k.scanner), k.policy, "pay", now); !errors.Is(err, ErrFormat) {
			t.Error(name, e, err)
		}
	}
	if e, err := Read(seal(t, listOf("https://cyclonedx.org/bomb", `{}`), k.scanner), k.policy, "pay", now); err != nil || e.Parts != nil {
		t.Error("another type:", e, err)
	}
	// A key for Cosign signatures says nothing about parts.
	company := newECDSA(t)
	for _, kind := range []string{policyfile.CosignFile, policyfile.CosignImage} {
		if e, err := Read(seal(t, listOf("https://cyclonedx.org/bom", cdx), company), cosignPolicy(t, k, public(t, company), kind), "pay", now); !errors.Is(err, ErrUntrusted) {
			t.Error(kind, e, err)
		}
	}
}

// A result with numbers must not say something else than its status.
func TestResultsWithNumbers(t *testing.T) {
	k := setUp(t)
	found := func(f report.Findings, from string) func(*Result) {
		return func(r *Result) { r.Findings = &Findings{f, from} }
	}
	parts := func(p report.Parts) func(*Result) { return func(r *Result) { r.Parts = &p } }
	depends := func(change func(*Dependencies)) func(*Result) {
		return func(r *Result) {
			d := Dependencies{Comparison: report.Comparison{Declared: 2}, SHA256: file[7:]}
			if change != nil {
				change(&d)
			}
			r.Parts, r.Dependencies = &report.Parts{Format: "SPDX 2.3", Count: 3}, &d
		}
	}
	for name, c := range map[string]struct {
		change func(*Result)
		ok     bool
	}{
		"clean":                {found(report.Findings{}, "note"), true},
		"below the limit":      {found(report.Findings{Warning: 2, Note: 3, Suppressed: 4}, "error"), true},
		"passed with an error": {found(report.Findings{Error: 1}, "error"), false},
		"passed with a note":   {found(report.Findings{Note: 1}, "note"), false},
		"failed with an error": {func(r *Result) { r.Status = "failed"; found(report.Findings{Error: 1}, "error")(r) }, true},
		"no level":             {found(report.Findings{}, ""), false},
		"an unknown level":     {found(report.Findings{}, "none"), false},
		"less than nothing":    {found(report.Findings{Error: -1, Warning: 1}, "note"), false},
		"too many":             {found(report.Findings{Suppressed: 1 << 40}, "note"), false},
		"parts":                {parts(report.Parts{Format: "SPDX 2.3", Count: 3, NoVersion: 1, NoID: 3}), true},
		"dependencies":         {depends(nil), true},
		"all allowed":          {depends(func(d *Dependencies) { d.NotFound, d.Allowed = 2, []string{"pkg:golang/stdlib"} }), true},
		"unexpected":           {depends(func(d *Dependencies) { d.Unexpected = 1 }), false},
		"unexpected, said":     {func(r *Result) { depends(func(d *Dependencies) { d.Unexpected = 1 })(r); r.Status = "failed" }, true},
		"other version":        {depends(func(d *Dependencies) { d.OtherVersion = 1 }), false},
		"unknown":              {depends(func(d *Dependencies) { d.Unknown = 1 }), false},
		"half compared":        {depends(func(d *Dependencies) { d.Incomplete = "x" }), false},
		"half compared, said":  {func(r *Result) { depends(func(d *Dependencies) { d.Incomplete = "x" })(r); r.Status = "incomplete" }, true},
		"half with a line":     {func(r *Result) { depends(func(d *Dependencies) { d.Incomplete = "x\n" })(r); r.Status = "incomplete" }, false},
		"nothing declared":     {depends(func(d *Dependencies) { d.Declared = 0 }), false},
		"compared nothing":     {func(r *Result) { depends(nil)(r); r.Parts = nil }, false},
		"below zero":           {depends(func(d *Dependencies) { d.Unexpected = -1 }), false},
		"too many declared":    {depends(func(d *Dependencies) { d.Declared = 1 << 40 }), false},
		"too many not found":   {depends(func(d *Dependencies) { d.NotFound = 3 }), false},
		"more than found":      {func(r *Result) { depends(func(d *Dependencies) { d.Unexpected = 5 })(r); r.Status = "failed" }, false},
		"more in all": {func(r *Result) {
			depends(func(d *Dependencies) { d.Unexpected, d.Unknown = 3, 2 })(r)
			r.Status = "failed"
		}, false},
		"and the program": {func(r *Result) { depends(func(d *Dependencies) { d.Unexpected = 4 })(r); r.Status = "failed" }, true},
		"the same list":   {func(r *Result) { depends(nil)(r); r.Report = &Report{SHA256: file[7:]} }, false},
		"impossibly many": {func(r *Result) {
			depends(func(d *Dependencies) { d.Unexpected, d.OtherVersion = math.MaxInt, math.MaxInt })(r)
			r.Status = "failed"
		}, false},
		"no declared digest": {depends(func(d *Dependencies) { d.SHA256 = "" }), false},
		"a bad allowed one":  {depends(func(d *Dependencies) { d.Allowed = []string{"a\n"} }), false},
		"too many allowed":   {depends(func(d *Dependencies) { d.Allowed = slices.Repeat([]string{"a"}, 21) }), false},
		"no format":          {parts(report.Parts{Count: 3}), false},
		"no parts":           {parts(report.Parts{Format: "SPDX 2.3"}), false},
		"not complete":       {parts(report.Parts{Format: "SPDX 2.3", Count: 1, Incomplete: "x"}), false},
		"not complete, said": {func(r *Result) { r.Status = "incomplete"; parts(report.Parts{Format: "SPDX 2.3", Incomplete: "x"})(r) }, true},
		"a hidden text": {func(r *Result) {
			r.Status = "incomplete"
			parts(report.Parts{Format: "SPDX 2.3", Incomplete: "x\n"})(r)
		}, false},
		"fewer than none": {parts(report.Parts{Format: "SPDX 2.3", Count: 1, NoID: -1}), false},
		"more than all":   {parts(report.Parts{Format: "SPDX 2.3", Count: 1, NoID: 2}), false},
		"too many parts":  {parts(report.Parts{Format: "SPDX 2.3", Count: 1 << 40}), false},
	} {
		r := good()
		c.change(&r)
		s, err := Statement(r, []string{file})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		e, err := Read(seal(t, s, k.scanner), k.policy, "pay", now)
		a, _ := json.Marshal([]any{e.Findings, e.Parts, e.Dependencies})
		b, _ := json.Marshal([]any{r.Findings, r.Parts, r.Dependencies})
		if err != nil || string(a) != string(b) {
			t.Errorf("%s: %s %v", name, a, err)
		}
	}
}

func TestListStatement(t *testing.T) {
	k := setUp(t)
	s, err := report.ReadSBOM([]byte(cdx))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ListStatement(s, []string{file}, now)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := Read(seal(t, b, k.scanner), k.policy, "pay", now); err != nil || e.Parts.Count != 1 || e.Digests[0] != file || e.Tool.Name != "npm" {
		t.Error(e, err)
	}
	for len(s.List) < 20000 {
		s.List = append(s.List, report.Part{Name: strings.Repeat("x", 60)})
	}
	if _, err := ListStatement(s, []string{file}, now); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
	s.List, s.Created = s.List[:1], now.Add(time.Hour)
	if _, err := ListStatement(s, []string{file}, now); err == nil {
		t.Error("from the future")
	}
}
