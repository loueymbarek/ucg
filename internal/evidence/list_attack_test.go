package evidence

import (
	"strings"
	"testing"

	"guardian/internal/report"
)

// The signed list of an empty list must not say something that the tool did not say.
func TestAttackReportEmptyListKeepsItsReason(t *testing.T) {
	k := setUp(t)
	s, err := report.ReadSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ListStatement(s, []string{file}, now)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Read(seal(t, b, k.scanner), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	if e.Parts.Incomplete != s.Incomplete {
		t.Errorf("the check result says %q, the signed list says %q", s.Incomplete, e.Parts.Incomplete)
	}
}

// A list must not be taken as a check result, and a type that only looks like one of lists is not read.
func TestAttackReportListIsNoCheck(t *testing.T) {
	k := setUp(t)
	with := strings.Replace(cdx, `{`, `{"check":"secrets","status":"passed",`, 1)
	e, err := Read(seal(t, listOf("https://cyclonedx.org/bom/v1.5", with), k.scanner), k.policy, "pay", now)
	if err == nil && (e.Check != "" || e.Status != "") {
		t.Error("a list is a check result:", e.Check, e.Status)
	}
	for _, kind := range []string{"https://cyclonedx.org/bom-x", "https://CycloneDX.org/bom", CheckResult + "/v2"} {
		if e, err := Read(seal(t, listOf(kind, with), k.scanner), k.policy, "pay", now); err == nil && (e.Parts != nil || e.Check != "") {
			t.Error(kind, "was read")
		}
	}
}
