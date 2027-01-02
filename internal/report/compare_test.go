package report

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func lists(t *testing.T, name string) (found, declared SBOM) {
	t.Helper()
	for end, to := range map[string]*SBOM{".found.json": &found, ".declared.json": &declared} {
		b, err := os.ReadFile("testdata/dependencies/" + name + end)
		if err != nil {
			t.Fatal(err)
		}
		if *to, err = ReadSBOM(b); err != nil {
			t.Fatal(name, end, err)
		}
	}
	return found, declared
}

// FR-082: lists that real tools made for each ecosystem. One more part in the file is always noticed.
func TestDependenciesOfEcosystems(t *testing.T) {
	for name, c := range map[string]struct {
		allow    []string
		declared int
		extra    string
	}{
		"node":   {nil, 2, "pkg:npm/evil@1.0.0"}, // npm names the project itself
		"python": {nil, 5, "pkg:pypi/evil@1.0.0"},
		"java":   {nil, 4, "pkg:maven/org.evil/evil@1.0.0"},
		"go":     {[]string{"pkg:golang/example.com/app", "pkg:golang/stdlib"}, 2, "pkg:golang/example.com/evil@v1.0.0"},
		"rust":   {[]string{"pkg:cargo/app"}, 3, "pkg:cargo/evil@1.0.0"},
	} {
		found, declared := lists(t, name)
		got, _, err := Compare(found, declared, c.allow)
		if err != nil || got.Declared != c.declared || got.Bad() || got.Unknown != 0 || got.Incomplete != "" {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		more := found
		more.List = append(slices.Clone(found.List), Part{Name: "evil", Version: "1.0.0", PURL: c.extra})
		if got, d, _ := Compare(more, declared, c.allow); got.Unexpected != 1 || d.Unexpected[0].PURL != c.extra {
			t.Errorf("%s: an unexpected part: %+v", name, got)
		}
		less := found
		less.List = nil
		if got, _, _ := Compare(less, declared, c.allow); got.Incomplete == "" || got.NotFound != c.declared {
			t.Errorf("%s: nothing found: %+v", name, got)
		}
	}
	// No tool sees what is inside a C program. That must never look good.
	found, declared := lists(t, "cc")
	if got, _, err := Compare(found, declared, nil); err != nil || got.Declared != 1 || got.Incomplete == "" {
		t.Errorf("C: %+v %v", got, err)
	}
}

func of(purls ...string) (s SBOM) {
	for i, p := range purls {
		s.List = append(s.List, Part{Name: fmt.Sprint("n", i), PURL: p})
	}
	s.Count = len(purls)
	return s
}

func TestCompare(t *testing.T) {
	list := func(s ...string) []string { return s }
	for name, c := range map[string]struct {
		found, declared, allow []string
		want                   string // unexpected, other version, unknown, not found
		complete               bool
	}{
		"the same":                  {list("pkg:npm/a@1"), list("pkg:npm/a@1"), nil, "0 0 0 0", true},
		"another version":           {list("pkg:npm/a@2"), list("pkg:npm/a@1"), nil, "0 1 0 0", true},
		"two versions":              {list("pkg:npm/a@2", "pkg:npm/a@1"), list("pkg:npm/a@1", "pkg:npm/a@2"), nil, "0 0 0 0", true},
		"one of two versions":       {list("pkg:npm/a@2", "pkg:npm/a@1"), list("pkg:npm/a@1"), nil, "0 1 0 0", true},
		"another name":              {list("pkg:npm/a@1", "pkg:npm/b@1"), list("pkg:npm/a@1"), nil, "1 0 0 0", true},
		"another group":             {list("pkg:npm/%40x/a@1", "pkg:npm/b@1"), list("pkg:npm/a@1", "pkg:npm/b@1"), nil, "1 0 0 1", true},
		"another kind":              {list("pkg:npm/a@1", "pkg:pypi/b@1"), list("pkg:npm/a@1", "pkg:npm/b@1"), nil, "1 0 0 1", true},
		"capital letters":           {list("pkg:npm/A@1"), list("pkg:npm/a@1"), nil, "1 0 0 1", true},
		"written in another way":    {list("pkg:NPM/@x/a@1+b?arch=x64", "pkg:pypi/A_b.c@1"), list("pkg:npm/%40x/a@1%2Bb", "pkg:pypi/a-b--c@1"), nil, "0 0 0 0", true},
		"a group without a version": {list("pkg:npm/@x/a"), list("pkg:npm/%40x/a@1"), nil, "0 0 1 0", false},
		"no version":                {list("pkg:npm/a"), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"nowhere a version":         {list("pkg:npm/a"), list("pkg:npm/a"), nil, "0 0 1 0", false},
		"declared without version":  {list("pkg:npm/a@1"), list("pkg:npm/a"), nil, "0 1 0 0", true},
		"no purl":                   {list("pkg:npm/a@1", ""), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"no purl in both":           {list("pkg:npm/a@1", ""), list("pkg:npm/a@1", ""), nil, "0 0 1 1", false},
		"no name":                   {list("pkg:npm/a@1", "pkg:npm/"), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"a hidden letter":           {list("pkg:npm/a@1", "pkg:npm/a%E2%80%8B@1"), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"a hidden version":          {list("pkg:npm/a@1", "pkg:npm/a@1%E2%80%8B"), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"a strange kind":            {list("pkg:npm/a@1", "pkg:n%70m/a@1"), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"not in the file":           {list("pkg:npm/a@1"), list("pkg:npm/a@1", "pkg:npm/b@1"), nil, "0 0 0 1", true},
		"a kind is missing":         {list("pkg:npm/a@1"), list("pkg:npm/a@1", "pkg:conan/z@1"), nil, "0 0 0 1", false},
		"allowed":                   {list("pkg:npm/a@1", "pkg:npm/b@7"), list("pkg:npm/a@1"), list("pkg:npm/b"), "0 0 0 0", true},
		"allowed version":           {list("pkg:npm/a@1", "pkg:npm/b@7"), list("pkg:npm/a@1"), list("pkg:npm/b@7"), "0 0 0 0", true},
		"another is allowed":        {list("pkg:npm/a@1", "pkg:npm/b@7"), list("pkg:npm/a@1"), list("pkg:npm/b@8"), "1 0 0 0", true},
		"allowed name":              {list("pkg:npm/a@1", ""), list("pkg:npm/a@1"), list("n1"), "0 0 0 0", true},
		"a name is no purl":         {list("pkg:npm/a@1", "pkg:npm/b@1"), list("pkg:npm/a@1"), list("n1"), "1 0 0 0", true},
		"only the allowed one":      {list("pkg:npm/b@7"), list("pkg:npm/a@1"), list("pkg:npm/b"), "0 0 0 1", false},
		"declared without purls":    {list("pkg:npm/b@1"), list(""), list("pkg:npm/b"), "0 0 0 1", false},
		"a kind with an odd letter": {list("pkg:npm/a@1", "pkg:\u212Aa/a@1"), list("pkg:npm/a@1"), nil, "0 0 1 0", false},
		"nothing declared":          {list("pkg:npm/a@1"), nil, nil, "1 0 0 0", false},
	} {
		got, d, err := Compare(of(c.found...), of(c.declared...), c.allow)
		if s := fmt.Sprint(got.Unexpected, got.OtherVersion, got.Unknown, got.NotFound); err != nil || s != c.want || (got.Incomplete == "") != c.complete {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if len(d.Unexpected) != got.Unexpected || len(d.OtherVersion) != got.OtherVersion || len(d.Unknown) != got.Unknown {
			t.Errorf("%s: %+v", name, d)
		}
	}
	for name, allow := range map[string][]string{
		"nothing": {""}, "an address": {"https://user:SECRET@h"}, "a hidden letter": {"a\u200b"}, "no purl": {"pkg:npm"}, "no version": {"pkg:npm/b@"}, "no version, with more": {"pkg:npm/b@?arch=x"}, "two versions": {"pkg:npm/a@1", "pkg:npm/a@2"},
		"too many": strings.Fields("a b c d e f g h i j k l m n o p q r s t u"),
	} {
		if got, _, err := Compare(of("pkg:npm/a@1"), of("pkg:npm/a@1"), allow); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error(name, got, err)
		}
	}
	got, _, err := Compare(of("pkg:npm/a@1"), of("pkg:npm/a@1"), []string{"z", "pkg:npm/b?vcs_url=SECRET", "z"})
	if err != nil || strings.Join(got.Allowed, " ") != "pkg:npm/b z" {
		t.Error(got, err)
	}
	// The project itself can be in its file, but it does not show that the scanner sees other parts.
	declared := of("pkg:npm/a@1")
	declared.Whole.PURL = "pkg:npm/app@1"
	if got, _, _ := Compare(of("pkg:npm/app@1"), declared, nil); got.Bad() || got.Incomplete == "" {
		t.Error(got)
	}
	if got, _, _ := Compare(of("pkg:npm/app@2", "pkg:npm/a@1"), declared, nil); got.OtherVersion != 1 {
		t.Error(got)
	}
	nothing := of("")
	nothing.Whole.PURL = "pkg:npm/app@1"
	if got, _, _ := Compare(of("pkg:npm/app@1"), nothing, nil); got.Bad() || got.Incomplete == "" {
		t.Error("no declared part can be compared:", got)
	}
	// Some tools name the program only as what the list is about.
	for whole, want := range map[string][2]int{"pkg:npm/app@1": {}, "pkg:npm/tool@1": {}, "pkg:npm/evil@1": {1, 0}, "pkg:npm/app@2": {0, 1}} {
		found := of("pkg:npm/a@1")
		found.Whole.PURL = whole
		if got, _, _ := Compare(found, declared, []string{"pkg:npm/tool"}); got.Unexpected != want[0] || got.OtherVersion != want[1] || got.Incomplete != "" {
			t.Error(whole, got)
		}
		found = of()
		found.Whole.PURL = whole
		if got, _, _ := Compare(found, declared, []string{"pkg:npm/tool"}); got.Incomplete == "" {
			t.Error("the program alone does not show its parts:", got)
		}
	}
	// A list that is not complete makes the comparison not complete.
	full, half := of("pkg:npm/a@1"), of("pkg:npm/a@1")
	half.Incomplete = "x"
	for _, c := range [][2]SBOM{{full, half}, {half, full}} {
		if got, _, _ := Compare(c[0], c[1], nil); got.Incomplete == "" {
			t.Error(got)
		}
	}
}

// The same purl twice is one thing.
func TestWholeWithOnePURLTwice(t *testing.T) {
	ref := `{"referenceType":"purl","referenceLocator":"pkg:npm/app@1"}`
	s, err := ReadSBOM([]byte(`{"spdxVersion":"SPDX-2.3","documentDescribes":["a"],"packages":[{"SPDXID":"a","name":"app","externalRefs":[` + ref + "," + ref + `]}]}`))
	if err != nil || s.Count != 0 || s.Whole.PURL != "pkg:npm/app@1" {
		t.Error(s, err)
	}
}

// What a list is about is known in both formats.
func TestWholeOfAList(t *testing.T) {
	for _, text := range []string{
		`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"app","purl":"pkg:npm/app@1?vcs_url=https://user:SECRET@h"}}}`,
		`{"spdxVersion":"SPDX-2.3","documentDescribes":["a"],"packages":[{"SPDXID":"a","name":"app","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/app@1?vcs_url=https://user:SECRET@h"}]}]}`,
	} {
		if s, err := ReadSBOM([]byte(text)); err != nil || s.Whole != (Part{Name: "app", PURL: "pkg:npm/app@1"}) {
			t.Error(s, err)
		}
		if s, err := ReadSBOM([]byte(strings.Replace(text, `"app"`, `"https://user:SECRET@h"`, 1))); err != nil || s.Whole != (Part{}) {
			t.Error(s, err)
		}
		for _, hidden := range []string{strings.Replace(text, `"app"`, `"a\u200bpp"`, 1), strings.Replace(text, `/app@`, `/a\u200bpp@`, 1)} {
			if s, err := ReadSBOM([]byte(hidden)); err == nil {
				t.Error(s)
			}
		}
	}
}
