package report

import (
	"strings"
	"testing"
	"time"
)

func attackSARIF(rules, extensionRules, invocation, result string) []byte {
	return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","version":"1","rules":[` + rules + `]},"extensions":[{"name":"e","rules":[` +
		extensionRules + `]}]},"invocations":[{` + invocation + `}],"results":[` + result + `]}]}`)
}

// A finding must not get a lower level than its rules give it: with -fail-from above it, the scan would pass.
func TestAttackReportSARIFLevels(t *testing.T) {
	const (
		note    = `{"id":"A","defaultConfiguration":{"level":"note"}}`
		warning = `{"id":"A","defaultConfiguration":{"level":"warning"}}`
		silent  = `{"id":"A"}` // without a level it is a warning
		bad     = `{"id":"A","defaultConfiguration":{"level":"error"}}`
	)
	for name, c := range map[string]struct {
		file []byte
		from string
	}{
		"same id twice: note, then warning":         {attackSARIF(note, warning, "", `{"ruleId":"A"}`), "warning"},
		"same id twice: no level, then note":        {attackSARIF(silent, note, "", `{"ruleId":"A"}`), "warning"},
		"hierarchical id of an error rule":          {attackSARIF(bad, "", "", `{"ruleId":"A/part"}`), "error"},
		"rule of an extension by its index only":    {attackSARIF("", bad, "", `{"rule":{"index":0,"toolComponent":{"index":0}}}`), "error"},
		"level raised by a rule override":           {attackSARIF(note, "", `"ruleConfigurationOverrides":[{"descriptor":{"id":"A","index":0},"configuration":{"level":"error"}}]`, `{"ruleId":"A","ruleIndex":0}`), "error"},
		"rule index points to a harmless namesake":  {attackSARIF(note+`,`+strings.Replace(bad, `"A"`, `"B"`, 1), "", "", `{"ruleId":"B","ruleIndex":0}`), "error"},
		"suppression that somebody rejected":        {attackSARIF("", "", "", `{"level":"error","suppressions":[{"status":"accepted"},{"status":"rejected"}]}`), "error"},
		"suppression with an unknown status":        {attackSARIF("", "", "", `{"level":"error","suppressions":[{"status":"Accepted"}]}`), "error"},
		"second name in other case hides a finding": {[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"level":"error"}],"Results":[]}]}`), "note"},
		"long s hides a finding":                    {[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"level":"error"}],"re` + "ſ" + `ults":[]}]}`), "note"},
	} {
		s, err := SARIF(c.file)
		if err == nil && s.Findings.From(c.from) == 0 && s.Incomplete == "" {
			t.Errorf("%s: passes with -fail-from %s: %+v", name, c.from, s.Findings)
		}
	}
}

// A character that nobody sees makes two names look the same.
func TestAttackReportInvisibleNames(t *testing.T) {
	for _, r := range []rune{0x202E, 0x200B, 0xFEFF, 0x2028, 0x00A0, 0x034F, 0x115F, 0x3164, 0xFE0F} {
		b := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"left-pad` + string(r) + `"}]}`)
		if _, err := ReadSBOM(b); err == nil {
			t.Errorf("U+%04X is taken in a name", r)
		}
	}
}

// The server reads a signed list of up to 1 MiB on each request. Its time must grow with the size, not with its square.
func TestAttackReportManyDescribed(t *testing.T) {
	list := func(one string, n int) string { return strings.TrimSuffix(strings.Repeat(one+",", n), ",") }
	took := func(part int) time.Duration {
		b := []byte(`{"spdxVersion":"SPDX-2.3","documentDescribes":[` + list(`"b"`, 130000/part) + `],"packages":[` + list(`{"SPDXID":"a","name":"n"}`, 19000/part) + `]}`)
		if len(b) > 1<<20 {
			t.Fatal(len(b))
		}
		best := time.Hour // of three: another program can disturb one of them
		for range 3 {
			start := time.Now()
			if _, err := ReadSBOM(b); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	// Four times the size: about 4 times the time is right, and 16 times would be its square.
	if small, large := took(4), took(1); large > 9*small {
		t.Errorf("a quarter took %v, and all of it %v", small, large)
	}
}
