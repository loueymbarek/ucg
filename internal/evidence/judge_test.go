package evidence

import (
	"strings"
	"testing"
	"time"

	"guardian/internal/policyfile"
)

// AT-004 and AT-005, with real signatures.
func TestJudge(t *testing.T) {
	k := setUp(t)
	required := map[string]policyfile.RequiredCheck{"secrets": {Tool: "gitleaks", Versions: []string{"8.30.1"}, MaxAge: 24, NotFor: []string{"shop"}}}
	k.policy.Environments["production"] = policyfile.Environment{Checks: required}
	about := About{"pay", "production", file, "c0ffee", "7"}
	made := func(change func(*Result)) Evidence {
		r := good()
		if change != nil {
			change(&r)
		}
		e, err := Read(sign(t, r, []string{file}, k.scanner), k.policy, "pay", now)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	status := func(s string, ago time.Duration) Evidence {
		return made(func(r *Result) { r.Status, r.Finished = s, now.Add(-ago) })
	}
	job, err := Read(sign(t, good(), []string{file}, k.build), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := Read(sign(t, good(), []string{other}, k.scanner), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	unread, err := Read(seal(t, []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"`+file[7:]+`"}}],"predicateType":"urn:x"}`), k.scanner), k.policy, "pay", now)
	if err != nil {
		t.Fatal(err)
	}
	gone := made(nil)
	gone.Signers = []Signer{{"scanner", "another key"}}
	otherRun := made(func(r *Result) { r.Run = "8" })
	weaker := func(c *policyfile.RequiredCheck) { c.SelfAttested, c.OtherRun = true, true }
	for name, c := range map[string]struct {
		list   []Evidence
		about  func(*About)
		policy func(*policyfile.RequiredCheck)
		want   string
		which  int
	}{
		"good":                    {[]Evidence{made(nil)}, nil, nil, "VERIFIED ", 0},
		"nothing":                 {nil, nil, nil, "MISSING NO_EVIDENCE", -1},
		"another file":            {[]Evidence{elsewhere}, nil, nil, "MISSING NO_EVIDENCE", -1},
		"another check":           {[]Evidence{made(func(r *Result) { r.Check = "sast" })}, nil, nil, "MISSING NO_EVIDENCE", -1},
		"another type":            {[]Evidence{unread}, nil, nil, "MISSING NO_EVIDENCE", -1},
		"failed":                  {[]Evidence{status("failed", 0)}, nil, nil, "FAILED CHECK_FAILED", 0},
		"skipped":                 {[]Evidence{status("skipped", 0)}, nil, nil, "INCOMPLETE CHECK_SKIPPED", 0},
		"incomplete":              {[]Evidence{status("incomplete", 0)}, nil, nil, "INCOMPLETE CHECK_NOT_FINISHED", 0},
		"exactly a day old":       {[]Evidence{status("passed", 24*time.Hour)}, nil, nil, "VERIFIED ", 0},
		"too old":                 {[]Evidence{status("passed", 24*time.Hour+time.Second)}, nil, nil, "INCOMPLETE TOO_OLD", 0},
		"old good, new bad":       {[]Evidence{status("failed", time.Hour), status("passed", 2*time.Hour)}, nil, nil, "FAILED CHECK_FAILED", 0},
		"old bad, new good":       {[]Evidence{status("failed", 2*time.Hour), status("passed", time.Hour)}, nil, nil, "VERIFIED ", 1},
		"both at once":            {[]Evidence{status("failed", time.Hour), status("passed", time.Hour)}, nil, nil, "FAILED CHECK_FAILED", 0},
		"both at once, turned":    {[]Evidence{status("passed", time.Hour), status("failed", time.Hour)}, nil, nil, "FAILED CHECK_FAILED", 1},
		"good, then skipped":      {[]Evidence{status("passed", time.Hour), status("skipped", 0)}, nil, nil, "INCOMPLETE CHECK_SKIPPED", 1},
		"another commit":          {[]Evidence{made(nil)}, func(a *About) { a.Commit = "c0ffef" }, nil, "UNTRUSTED OTHER_COMMIT", 0},
		"release without commit":  {[]Evidence{made(nil)}, func(a *About) { a.Commit = "" }, nil, "INCOMPLETE COMMIT_UNKNOWN", 0},
		"evidence without commit": {[]Evidence{made(func(r *Result) { r.Commit = "" })}, nil, nil, "INCOMPLETE COMMIT_UNKNOWN", 0},
		"another run":             {[]Evidence{otherRun}, nil, nil, "UNTRUSTED OTHER_RUN", 0},
		"without run":             {[]Evidence{made(func(r *Result) { r.Run = "" })}, nil, nil, "INCOMPLETE RUN_UNKNOWN", 0},
		"another run is enough":   {[]Evidence{otherRun}, nil, weaker, "VERIFIED ", 0},
		"another run and commit":  {[]Evidence{otherRun}, func(a *About) { a.Commit = "x" }, weaker, "UNTRUSTED OTHER_COMMIT", 0},
		"good, bad in a new run":  {[]Evidence{status("passed", time.Hour), made(func(r *Result) { r.Run, r.Status = "8", "failed" })}, nil, nil, "FAILED CHECK_FAILED", 1},
		"bad, good in a new run":  {[]Evidence{status("failed", time.Hour), otherRun}, nil, nil, "FAILED CHECK_FAILED", 0},
		"good, good in a new run": {[]Evidence{status("passed", time.Hour), otherRun}, nil, nil, "VERIFIED ", 0},
		"bad, then skipped":       {[]Evidence{status("failed", time.Hour), status("skipped", 0)}, nil, nil, "FAILED CHECK_FAILED", 0},
		"bad in a new version":    {[]Evidence{status("passed", time.Hour), made(func(r *Result) { r.Tool.Version, r.Status = "9.0.0", "failed" })}, nil, nil, "FAILED CHECK_FAILED", 1},
		"good in a new version":   {[]Evidence{status("failed", time.Hour), made(func(r *Result) { r.Tool.Version = "9.0.0" })}, nil, nil, "FAILED CHECK_FAILED", 0},
		"another tool":            {[]Evidence{made(func(r *Result) { r.Tool.Name = "leaks" })}, nil, nil, "UNTRUSTED OTHER_TOOL", 0},
		"another version":         {[]Evidence{made(func(r *Result) { r.Tool.Version = "8.0.0" })}, nil, nil, "UNTRUSTED OTHER_TOOL", 0},
		"every version":           {[]Evidence{made(func(r *Result) { r.Tool.Version = "8.0.0" })}, nil, func(c *policyfile.RequiredCheck) { c.Versions = nil }, "VERIFIED ", 0},
		"only the build job":      {[]Evidence{job}, nil, nil, "UNTRUSTED SELF_ATTESTED", 0},
		"the build job is enough": {[]Evidence{job}, nil, weaker, "VERIFIED ", 0},
		"lie of the build job":    {[]Evidence{status("failed", time.Hour), job}, nil, nil, "FAILED CHECK_FAILED", 0},
		"a key that is gone":      {[]Evidence{gone}, nil, weaker, "UNTRUSTED KEY_NOT_VALID", 0},
		"not for this project":    {[]Evidence{status("failed", 0)}, func(a *About) { a.Project = "shop" }, nil, "NOT_APPLICABLE NOT_FOR_THIS_PROJECT", -1},
		"unknown environment":     {[]Evidence{made(nil)}, func(a *About) { a.Environment = "test" }, nil, "MISSING NO_EVIDENCE", -1},
	} {
		a, r := about, required["secrets"]
		if c.about != nil {
			c.about(&a)
		}
		if c.policy != nil {
			c.policy(&r)
		}
		k.policy.Environments["production"] = policyfile.Environment{Checks: map[string]policyfile.RequiredCheck{"secrets": r}}
		state, reason, which := Judge(k.policy, a, "secrets", c.list, now)
		if got := state + " " + reason; got != c.want || which != c.which {
			t.Errorf("%s: %s %d", name, got, which)
		}
		if Good(state) != (strings.HasPrefix(c.want, "VER") || strings.HasPrefix(c.want, "NOT")) {
			t.Error(name)
		}
	}
}
