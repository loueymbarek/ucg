package report

import (
	"fmt"
	"testing"
	"time"
)

func attackList(t *testing.T, purls ...string) SBOM {
	t.Helper()
	s := SBOM{}
	for i, p := range purls {
		s.List = append(s.List, Part{Name: fmt.Sprintf("p%d", i), PURL: p})
	}
	s.Count = len(s.List)
	return s
}

func clear1(c Comparison) bool {
	return !c.Bad() && c.Unknown == 0 && c.Incomplete == "" && c.Declared > 0
}

// ADR-0044: a part that nobody declared, or another version, never looks good.
func TestAttackComparePURLs(t *testing.T) {
	declared := attackList(t, "pkg:npm/left-pad@1.3.0", "pkg:npm/%40types/node@20.1.0", "pkg:pypi/idna@3.22")
	for _, other := range []string{
		"pkg:npm/left-pad@1.3.1", "pkg:npm/Left-Pad@1.3.0", "pkg:npm/left_pad@1.3.0", "pkg:npm/left-pad%401.3.0",
		"pkg:npm/left-pad%25401.3.0@1.3.0", "pkg:npm/left-pad@6.6.6@1.3.0", "pkg:npm/left-pad@1.3.0/evil",
		"pkg:npm/left-pad/@1.3.0", "pkg:npm/evil/left-pad@1.3.0", "pkg:npm/node@20.1.0", "pkg:npm/left-pad@",
		"pkg:npm/left-pad@%00", "pkg:npm/left-pad%E2%80%8B@1.3.0", "pkg:npm/left-p%D0%B0d@1.3.0",
		"pkg:cargo/left-pad@1.3.0", "pkg:npm/left-pad", "PKG:npm/left-pad@1.3.0", "pkg:npm/@1.3.0", "pkg:npm//@", "",
		// Python names are ASCII; only ASCII capitals are the same. U+0130 becomes "i" with Unicode lower case.
		"pkg:pypi/%C4%B0dna@3.22",
	} {
		found := attackList(t, "pkg:npm/left-pad@1.3.0", "pkg:npm/%40types/node@20.1.0", "pkg:pypi/idna@3.22", other)
		if c, _, err := Compare(found, declared, nil); err != nil || clear1(c) {
			t.Errorf("%q looks good: %+v %v", other, c, err)
		}
	}
}

// An SPDX package can have more than one purl. An undeclared one must not hide behind a declared one.
func TestAttackCompareSecondPURL(t *testing.T) {
	found, err := ReadSBOM([]byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-a","name":"x","versionInfo":"1","externalRefs":[
		{"referenceType":"purl","referenceLocator":"pkg:npm/left-pad@1.3.0"},
		{"referenceType":"purl","referenceLocator":"pkg:npm/evil@6.6.6"}]}]}`))
	if err != nil {
		return // refusing the list is fine
	}
	if c, _, err := Compare(found, attackList(t, "pkg:npm/left-pad@1.3.0"), nil); err != nil || clear1(c) {
		t.Errorf("the second purl is not seen: %+v %v", c, err)
	}
}

// The project itself, and what is allowed, do not show that the scanner can see a language.
func TestAttackCompareAllowAndSelf(t *testing.T) {
	declared := attackList(t, "pkg:npm/left-pad@1.3.0")
	declared.Whole = Part{Name: "app", PURL: "pkg:npm/app@1.0.0"}
	for name, c := range map[string]struct {
		found string
		allow []string
	}{
		"only the project":         {"pkg:npm/app@1.0.0", nil},
		"only an allowed part":     {"pkg:npm/tool@1.0.0", []string{"pkg:npm/tool"}},
		"project, other version":   {"pkg:npm/app@2.0.0", nil},
		"allowed, other version":   {"pkg:npm/tool@2.0.0", []string{"pkg:npm/tool@1.0.0"}},
		"allowed name, but a purl": {"pkg:npm/evil@1.0.0", []string{"p0"}},
	} {
		if got, _, err := Compare(attackList(t, c.found), declared, c.allow); err != nil || clear1(got) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

// 50,000 parts: ten times the parts must not cost about a hundred times the time.
func TestAttackCompareTime(t *testing.T) {
	cost := func(n int) time.Duration {
		purls := make([]string, n)
		for i := range purls {
			purls[i] = fmt.Sprintf("pkg:pypi/a-_.a@%d", i) // one name, many versions
		}
		s := attackList(t, purls...)
		best := time.Duration(1<<62 - 1)
		for range 3 {
			start := time.Now()
			if _, _, err := Compare(s, s, nil); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	if small, large := cost(5000), cost(50000); large > 40*small {
		t.Errorf("5000 parts: %v, 50000 parts: %v", small, large)
	}
}
