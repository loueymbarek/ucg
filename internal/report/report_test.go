package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The files in testdata were written by the real tools: gosec, gitleaks 8.30.1 (shortened), npm 10.9.9,
// syft, and cyclonedx-gomod 1.12.0 (shortened).
func file(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// AT-028: files of real scanners are read correctly.
func TestRealSARIF(t *testing.T) {
	for name, want := range map[string]Scan{
		"gosec.sarif":          {Tool: Tool{"gosec", "dev"}, Findings: Findings{Error: 3}},
		"gosec-clean.sarif":    {Tool: Tool{"gosec", "dev"}},
		"gitleaks-clean.sarif": {Tool: Tool{"gitleaks", "v8.0.0"}},
	} {
		if got, err := SARIF(file(t, name)); err != nil || got != want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestRealSBOM(t *testing.T) {
	npm := []Part{{"@types/node", "20.1.0", "pkg:npm/%40types/node@20.1.0"}, {"left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0"}}
	withApp := []Part{npm[0], {"app", "1.0.0", "pkg:npm/app@1.0.0"}, npm[1]}
	for name, want := range map[string]struct {
		format, tool string
		list         []Part
	}{
		"npm.cdx.json":   {"CycloneDX 1.5", "cli 10.9.9", npm},
		"npm.spdx.json":  {"SPDX 2.3", "npm/cli 10.9.9", npm},
		"syft.cdx.json":  {"CycloneDX 1.7", "syft [not provided]", withApp},
		"syft.spdx.json": {"SPDX 2.3", "syft [not provided]", withApp},
		"gomod.cdx.json": {"CycloneDX 1.6", "cyclonedx-gomod v1.12.0", nil},
	} {
		got, err := ReadSBOM(file(t, name))
		if err != nil || got.Format != want.format || got.Tool.Name+" "+got.Tool.Version != want.tool || got.Created.Year() != 2027 || got.Incomplete != "" || got.NoVersion+got.NoID != 0 {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if want.list != nil && fmt.Sprint(got.List) != fmt.Sprint(want.list) || got.Count != len(got.List) || got.Count == 0 {
			t.Errorf("%s: %v", name, got.List)
		}
		// Written again, it says the same.
		b, err := got.CycloneDX()
		if err != nil {
			t.Fatal(err)
		}
		again, err := ReadSBOM(b)
		again.Format = got.Format
		if err != nil || fmt.Sprint(again) != fmt.Sprint(got) {
			t.Errorf("%s again: %+v %v", name, again, err)
		}
	}
}

func run(change string) []byte {
	return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","version":"1","notifications":[{"id":"crash","defaultConfiguration":{"level":"error"}},{"id":"hint"}],"rules":[{"id":"A"},{"id":"B","defaultConfiguration":{"level":"error"}},{"id":"C","guid":"g1","defaultConfiguration":{"level":"note"}},{"id":"D","defaultConfiguration":{"level":"note"}}]},
		"extensions":[{"name":"e","notifications":[],"rules":[{"id":"E","defaultConfiguration":{"level":"error"}},{"id":"D","defaultConfiguration":{"level":"error"}}]}]}` + change + `}]}`)
}

func TestSARIFResults(t *testing.T) {
	for text, want := range map[string]Findings{
		``:                                  {},
		`{"ruleId":"A"}`:                    {Warning: 1},
		`{"ruleId":"B"}`:                    {Error: 1},
		`{"ruleId":"B/part","ruleIndex":1}`: {Error: 1},
		`{"ruleIndex":1}`:                   {Error: 1},
		`{"rule":{"index":1}}`:              {Error: 1},
		`{"rule":{"id":"B"}}`:               {Error: 1},
		`{"ruleId":"C"}`:                    {Note: 1},
		`{"ruleId":"E"}`:                    {Error: 1},
		`{"ruleId":"E","ruleIndex":0}`:      {Error: 1},
		`{"rule":{"index":0,"toolComponent":{"index":0}}}`:              {Error: 1},
		`{"rule":{"index":5,"toolComponent":{"index":0}}}`:              {Error: 1}, // nobody can find this rule
		`{"rule":{"index":0,"toolComponent":{"name":"e"}}}`:             {Error: 1},
		`{"ruleId":"B/part/more"}`:                                      {Error: 1},
		`{"ruleId":"C/part"}`:                                           {Note: 1},
		`{"ruleId":"/"}`:                                                {Warning: 1},
		`{"rule":{"guid":"g1"}}`:                                        {Note: 1},
		`{"rule":{"guid":"g2"}}`:                                        {Error: 1},
		`{"ruleId":"unknown","ruleIndex":1}`:                            {Error: 1},
		`{"ruleId":"D"}`:                                                {Error: 1}, // two rules have this name
		`{"ruleId":"D","ruleIndex":3}`:                                  {Note: 1},
		`{"ruleId":"D/x","ruleIndex":3}`:                                {Note: 1},
		`{}`:                                                            {Warning: 1},
		`{"ruleId":"E","rule":{"index":0,"toolComponent":{"index":0}}}`: {Error: 1},
		`{"ruleId":"unknown"}`:                                          {Warning: 1},
		`{"ruleId":"unknown","ruleIndex":9}`:                            {Error: 1},
		`{"ruleId":"unknown","ruleIndex":-1}`:                           {Warning: 1},
		`{"ruleId":"B","level":"note"}`:                                 {Note: 1},
		`{"level":"none"}`:                                              {Note: 1},
		`{"level":"error","kind":"pass"}`:                               {},
		`{"kind":"notApplicable"},{"kind":"informational"}`:             {},
		`{"kind":"open"},{"kind":"review"},{"kind":"fail"}`:             {Warning: 3},
		`{"level":"error","baselineState":"absent"}`:                    {},
		`{"level":"error","baselineState":"unchanged"}`:                 {Error: 1},
		`{"level":"error","suppressions":[]}`:                           {Error: 1},
		`{"level":"error","suppressions":[{}]}`:                         {Suppressed: 1},
		`{"level":"error","suppressions":[{"status":"accepted"}]}`:      {Suppressed: 1},
		`{"level":"error","suppressions":[{"status":"underReview"}]}`:   {Error: 1},
		`{"level":"error","suppressions":[{"status":"rejected"},{}]}`:   {Error: 1},
	} {
		got, err := SARIF(run(`,"results":[` + text + `]`))
		if err != nil || got.Findings != want || got.Incomplete != "" {
			t.Errorf("%s: %+v %v", text, got, err)
		}
	}
	f := Findings{Error: 1, Warning: 10, Note: 100, Suppressed: 1000}
	if f.From("error") != 1 || f.From("warning") != 11 || f.From("note") != 111 {
		t.Error("the levels")
	}
}

// The run can give a rule another level. The worst counts.
func TestSARIFOverrides(t *testing.T) {
	for text, want := range map[string]Findings{
		`{"descriptor":{"id":"C"},"configuration":{"level":"error"}}`:                                                                                      {Error: 1, Warning: 1},
		`{"descriptor":{"index":2},"configuration":{"level":"error"}}`:                                                                                     {Error: 1, Warning: 1},
		`{"descriptor":{"index":2},"configuration":{"level":"none"}}`:                                                                                      {Note: 1, Warning: 1},
		`{"descriptor":{"index":9},"configuration":{"level":"error"}}`:                                                                                     {Error: 2},
		`{"descriptor":{"index":2,"toolComponent":{"index":0}},"configuration":{"level":"error"}}`:                                                         {Error: 2},
		`{"descriptor":{"id":"C"},"configuration":{"level":"note"}},{"descriptor":{"id":"C"},"configuration":{"level":"error"}},{"descriptor":{"id":"C"}}`: {Error: 1, Warning: 1},
	} {
		got, err := SARIF(run(`,"results":[{"ruleId":"C"},{"ruleId":"A"}],"invocations":[{"ruleConfigurationOverrides":[` + text + `]}]`))
		if err != nil || got.Findings != want {
			t.Errorf("%s: %+v %v", text, got, err)
		}
	}
}

// A scan that did not do everything is not a good scan.
func TestIncompleteSARIF(t *testing.T) {
	invocation := func(more string) string { return `,"results":[],"invocations":[{` + more + `}]` }
	for text, ok := range map[string]bool{
		`,"results":[]`:                          true,
		`,"results":null`:                        false,
		``:                                       false,
		invocation(`"executionSuccessful":true`): true,
		invocation(`"executionSuccessful":true,"exitCode":1`):                                                 true,
		invocation(`"executionSuccessful":false`):                                                             false,
		invocation(`"executionSuccessful":null`):                                                              false,
		invocation(`"exitCode":0`):                                                                            false,
		invocation(`"executionSuccessful":true,"processStartFailureMessage":"x"`):                             false,
		invocation(`"executionSuccessful":true,"exitSignalName":"SIGKILL"`):                                   false,
		invocation(`"executionSuccessful":true,"exitSignalNumber":9`):                                         false,
		invocation(`"executionSuccessful":true,"toolExecutionNotifications":[{"level":"warning"},{}]`):        true,
		invocation(`"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error"}]`):             false,
		invocation(`"executionSuccessful":true,"toolConfigurationNotifications":[{"level":"error"}]`):         false,
		invocation(`"executionSuccessful":true,"toolExecutionNotifications":[{"descriptor":{"id":"crash"}}]`): false,
		invocation(`"executionSuccessful":true,"toolExecutionNotifications":[{"descriptor":{"index":1}}]`):    true,
		invocation(`"executionSuccessful":true,"toolExecutionNotifications":[{"descriptor":{"id":"hint"}}],"notificationConfigurationOverrides":[{"descriptor":{"id":"hint"},"configuration":{"level":"error"}}]`): false,
		`,"results":[],"conversion":{"invocation":{"executionSuccessful":false}}`:                      false,
		`,"results":[],"conversion":{"invocation":{"executionSuccessful":true}}`:                       true,
		`,"results":[],"conversion":{}`:                                                                true,
		`,"results":[],"externalPropertyFileReferences":{"results":[{}]}`:                              false,
		`,"results":[],"externalPropertyFileReferences":{"invocations":[{}]}`:                          false,
		`,"results":[],"externalPropertyFileReferences":{"driver":{"guid":"x"}}`:                       false,
		`,"results":[],"externalPropertyFileReferences":{"extensions":[{}]}`:                           false,
		`,"results":[],"externalPropertyFileReferences":{"conversion":{"a":1}}`:                        false,
		`,"results":[],"externalPropertyFileReferences":{"results":[],"driver":null,"artifacts":[{}]}`: true,
	} {
		if got, err := SARIF(run(text)); err != nil || (got.Incomplete == "") != ok {
			t.Errorf("%s: %+v %v", text, got, err)
		}
	}
}

func TestTimesOfSARIF(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 5, n, 0, 0, 0, 0, time.UTC) }
	for text, want := range map[string][2]time.Time{
		`{"endTimeUtc":"2026-05-02T00:00:00Z"},{"endTimeUtc":"2026-05-01T00:00:00Z"},{"endTimeUtc":"2026-05-03T00:00:00Z"}`: {day(1), day(3)},
		`{"startTimeUtc":"2026-05-02T00:00:00Z"}`:                                     {day(2), day(2)},
		`{"startTimeUtc":"2026-05-02T00:00:00Z","endTimeUtc":"2026-05-03T00:00:00Z"}`: {day(3), day(3)},
		`{},{"endTimeUtc":"2026-05-01T00:00:00Z"}`:                                    {day(1), {}},
		`{"endTimeUtc":"2026-05-01T00:00:00Z"},{}`:                                    {day(1), {}},
		``: {},
	} {
		if got, err := SARIF(run(`,"results":[],"invocations":[` + text + `]`)); err != nil || !got.Finished.Equal(want[0]) || !got.Newest.Equal(want[1]) {
			t.Error(text, got, err)
		}
	}
	one := `{"tool":{"driver":{"name":"x"}},"results":[],"invocations":[{"endTimeUtc":"2026-05-01T00:00:00Z"}]}`
	none := `{"tool":{"driver":{"name":"x"}},"results":[]}`
	for _, text := range []string{one + "," + none, none + "," + one} {
		if got, err := SARIF([]byte(`{"version":"2.1.0","runs":[` + text + `]}`)); err != nil || !got.Finished.Equal(day(1)) || !got.Newest.IsZero() {
			t.Error(text, got, err)
		}
	}
}

// A list of parts never has the password of a repository.
func TestNoPasswordInAList(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:npm/a@1?vcs_url=git+https://user:SECRET@h/x.git#aaa":              "pkg:npm/a@1",
		"pkg:npm/a@1?vcs_url=git%2Bhttps%3A%2F%2Fuser%3ASECRET%40h&arch=arm64": "pkg:npm/a@1?arch=arm64",
		"pkg:npm/a@git%2Bhttps%3A%2F%2Fuser%3ASECRET%40h":                      "",
		"pkg:npm/a@1?arch=user:SECRET@h":                                       "pkg:npm/a@1",
		"pkg:npm/a@1?arch=user%3ASECRET%40h":                                   "pkg:npm/a@1",
		"pkg:npm/a@1?arch=%zz":                                                 "pkg:npm/a@1",
		"pkg:npm/a%zz":                                                         "",
		"pkg:deb/debian/a@1?distro=debian-12&epoch=1":                          "pkg:deb/debian/a@1?distro=debian-12&epoch=1",
		"https://user:SECRET@h":                                                "",
	} {
		s, err := ReadSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a","version":"git+https://user:SECRET@h/x","purl":"` + purl + `"}]}`))
		if err != nil || s.List[0] != (Part{Name: "a", PURL: want}) || s.NoVersion != 1 {
			t.Errorf("%s: %+v %v", purl, s.List, err)
		}
		if b, _ := s.CycloneDX(); strings.Contains(string(b), "SECRET") {
			t.Error(string(b))
		}
	}
	if s, err := ReadSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"https://user:SECRET@h"}]}`)); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error(s, err)
	}
}

func TestWrongReports(t *testing.T) {
	tool := `{"tool":{"driver":{"name":"x"}},"results":[]}`
	for name, text := range map[string]string{
		"nothing":                ``,
		"not JSON":               `x`,
		"another file":           `{"version":"1"}`,
		"version 2.0":            `{"version":"2.0.0","runs":[` + tool + `]}`,
		"no run":                 `{"version":"2.1.0","runs":[]}`,
		"no tool":                `{"version":"2.1.0","runs":[{"results":[]}]}`,
		"two tools":              `{"version":"2.1.0","runs":[` + tool + `,` + strings.Replace(tool, `"x"`, `"y"`, 1) + `]}`,
		"cut off":                `{"version":"2.1.0","runs":[` + tool,
		"and more":               `{"version":"2.1.0","runs":[` + tool + `]}{}`,
		"twice":                  `{"version":"2.1.0","runs":[` + tool + `],"Runs":[]}`,
		"a hidden version":       `{"version":"2.1.0","runs":[` + strings.Replace(tool, `"x"`, `"x","version":"1\u2066"`, 1) + `]}`,
		"a hidden name":          `{"version":"2.1.0","runs":[` + strings.Replace(tool, `"x"`, `"x\u202e"`, 1) + `]}`,
		"an odd level":           string(run(`,"results":[{"level":"Error"}]`)),
		"an odd kind":            string(run(`,"results":[{"kind":"good"}]`)),
		"an odd level of a rule": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"A","defaultConfiguration":{"level":"Error"}}]}},"results":[]}]}`,
		"an odd override":        string(run(`,"results":[],"invocations":[{"ruleConfigurationOverrides":[{"configuration":{"level":"Error"}}]}]`)),
		"an odd note":            string(run(`,"results":[],"invocations":[{"notificationConfigurationOverrides":[{"configuration":{"level":"Error"}}]}]`)),
		"a long rule":            string(run(`,"results":[{"ruleId":"` + strings.Repeat("/", maxText+1) + `"}]`)),
		"a long kind of note":    string(run(`,"results":[],"invocations":[{"toolExecutionNotifications":[{"descriptor":{"id":"` + strings.Repeat("/", maxText+1) + `"}}]}]`)),
		"an odd time":            string(run(`,"results":[],"invocations":[{"endTimeUtc":"yesterday"}]`)),
		"before all":             string(run(`,"results":[],"invocations":[{"endTimeUtc":"0001-01-01T00:00:00Z"}]`)),
	} {
		if got, err := SARIF([]byte(text)); !errors.Is(err, ErrFormat) {
			t.Errorf("SARIF, %s: %+v %v", name, got, err)
		}
	}
	two := `{"version":"2.1.0","runs":[` + tool + `,` + tool + `]}`
	if _, err := SARIF([]byte("\ufeff" + two)); err != nil {
		t.Error(err)
	}
	many := `{"name":"a"}` + strings.Repeat(`,{"name":"a"}`, maxParts)
	for name, text := range map[string]string{
		"nothing":               ``,
		"SARIF":                 two,
		"both":                  `{"bomFormat":"CycloneDX","specVersion":"1.5","spdxVersion":"SPDX-2.3"}`,
		"CycloneDX 1.1":         `{"bomFormat":"CycloneDX","specVersion":"1.1"}`,
		"CycloneDX 2":           `{"bomFormat":"CycloneDX","specVersion":"2.0"}`,
		"SPDX 3":                `{"spdxVersion":"SPDX-3.0"}`,
		"no name":               `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"version":"1"}]}`,
		"no name but group":     `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"group":"g"}]}`,
		"a hidden name":         `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a\u0000"}]}`,
		"a hidden version":      `{"spdxVersion":"SPDX-2.3","packages":[{"name":"a","versionInfo":"1\u200b"}]}`,
		"a long purl":           `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a","purl":"pkg:` + strings.Repeat("x", maxText) + `"}]}`,
		"a hidden tool":         `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"a\n"}]}}`,
		"a hidden tool version": `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"a","version":"1\u3164"}]}}`,
		"odd tools":             `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":7}}`,
		"an odd time":           `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"x"}}`,
		"an odd SPDX time":      `{"spdxVersion":"SPDX-2.3","creationInfo":{"created":"x"}}`,
		"too many":              `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` + many + `]}`,
		"twice":                 `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[],"components":[{"name":"a"}]}`,
		"too deep":              `{"bomFormat":"CycloneDX","specVersion":"1.5","components":` + strings.Repeat(`[{"components":`, 60) + `[]` + strings.Repeat(`}]`, 60) + `}`,
	} {
		if got, err := ReadSBOM([]byte(text)); !errors.Is(err, ErrFormat) {
			t.Errorf("SBOM, %s: %+v %v", name, got.Parts, err)
		}
	}
	if _, err := SARIF(make([]byte, MaxFile+1)); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
}

// What is missing in a list is said.
func TestPartsOfAList(t *testing.T) {
	for text, want := range map[string]Parts{
		`"components":[{"name":"b","components":[{"group":"g","name":"a","version":"1","purl":"pkg:x/a@1"}]},{"type":"file","name":"f"},{"name":"b"},{"name":"c","version":"1","purl":"other"}]`: {Count: 3, NoVersion: 1, NoID: 2},
		`"components":[{"name":"a","version":"1","purl":"pkg:x/a@1"}],"compositions":[{"aggregate":"complete"},{"aggregate":"incomplete_first_party_only"}]`:                                     {Count: 1, Incomplete: "its tool says that it is not complete"},
		`"components":[{"name":"a","version":"1","purl":"pkg:x/a@1"}],"compositions":[{"aggregate":"unknown"}]`:                                                                                  {Count: 1},
		`"metadata":{"component":{"name":"app","components":[{"name":"a","version":"1","purl":"pkg:x/a@1"}]}}`:                                                                                   {Count: 1},
		`"components":[{"name":"a","version":"1","purl":"pkg:x/a@1"}],"externalReferences":[{"type":"bom"}]`:                                                                                     {Count: 1, Incomplete: elsewhere},
		`"components":[{"name":"a","version":"1","purl":"pkg:x/a@1"}],"externalReferences":[{"type":"vcs"}]`:                                                                                     {Count: 1},
		`"components":[{"type":"file","name":"f"},{"type":"file","name":"a","version":"1","purl":"pkg:x/a@1"}]`:                                                                                  {Count: 1},
		`"components":[],"compositions":[{"aggregate":"incomplete"}]`:                                                                                                                            {Incomplete: "it has no parts"},
		`"components":[]`: {Incomplete: "it has no parts"},
		`"components":[{"type":"file","name":"f"}]`:        {Incomplete: "it has no parts"},
		`"metadata":{"tools":[{"name":"a"},{"name":"b"}]}`: {Incomplete: "it has no parts"},
	} {
		got, err := ReadSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5",` + text + `}`))
		want.Format = "CycloneDX 1.5"
		if err != nil || got.Parts != want || got.Tool.Name != "" {
			t.Errorf("%s: %+v %v", text, got, err)
		}
		b, err := got.CycloneDX()
		if err != nil || !json.Valid(b) {
			t.Fatal(string(b), err)
		}
		if again, err := ReadSBOM(b); err != nil || again.Count != got.Count || (again.Incomplete == "") != (got.Incomplete == "") {
			t.Errorf("again: %+v %v", again, err)
		}
	}
	got, err := ReadSBOM([]byte(`{"spdxVersion":"SPDX-2.2","documentDescribes":["SPDXRef-me"],"creationInfo":{"creators":["Tool: a-1","Tool: b-2"]},
		"packages":[{"SPDXID":"SPDXRef-me","name":"me"},{"SPDXID":"SPDXRef-a","name":"a","versionInfo":"NOASSERTION"},{"SPDXID":"SPDXRef-b","name":"b","versionInfo":"NONE"}],
		"relationships":[{"spdxElementId":"SPDXRef-a","relatedSpdxElement":"SPDXRef-b","relationshipType":"DESCRIBES"}]}`))
	if err != nil || got.Count != 2 || got.NoVersion != 2 || got.NoID != 2 || got.Tool.Name != "" {
		t.Errorf("%+v %v", got, err)
	}
}

func TestPartsOfSPDX(t *testing.T) {
	for more, want := range map[string]Parts{
		``:                               {Count: 2, NoVersion: 2, NoID: 2},
		`,"documentDescribes":["a"]`:     {Count: 1, NoVersion: 1, NoID: 1},
		`,"documentDescribes":["a","a"]`: {Count: 1, NoVersion: 1, NoID: 1},
		`,"documentDescribes":["a","b"]`: {Count: 2, NoVersion: 2, NoID: 2}, // nothing gets lost
		`,"externalDocumentRefs":[{"externalDocumentId":"x"}]`: {Count: 2, NoVersion: 2, NoID: 2, Incomplete: elsewhere},
	} {
		want.Format = "SPDX 2.3"
		got, err := ReadSBOM([]byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"a","name":"a"},{"SPDXID":"b","name":"b"}]` + more + `}`))
		if err != nil || got.Parts != want {
			t.Errorf("%s: %+v %v", more, got.Parts, err)
		}
	}
}

func FuzzReports(f *testing.F) {
	for _, n := range []string{"gosec.sarif", "npm.cdx.json", "npm.spdx.json", "syft.cdx.json"} {
		f.Add(file(f, n))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		SARIF(b)
		if s, err := ReadSBOM(b); err == nil {
			again, err := s.CycloneDX()
			if err != nil {
				t.Fatal(err)
			}
			if x, err := ReadSBOM(again); err != nil || x.Count != s.Count {
				t.Error(x.Parts, s.Parts, err)
			}
		}
	})
}
