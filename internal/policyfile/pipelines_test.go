package policyfile

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

const withPipelines = `{"environments":{"production":{"gateway":"gw","projects":["payments","web"],"min_level":2,"mode":"enforce"}},
"ci_systems":{"gitlab":{"issuer":"https://gitlab.example","audience":"https://ucg.example/org","claims":{"project":"project_id","branch":"ref_path","pipeline_file":"ci_config_ref_uri","run":"pipeline_id"},"require":{"ref_protected":"true"}}},
"pipelines":{"payments-main":{"ci_system":"gitlab","projects":["payments"],"from":{"project":"42","branch":"refs/heads/main","pipeline_file":"shop//.gitlab-ci.yml@refs/heads/main"}}}}`

func TestPipelines(t *testing.T) {
	p, err := Load([]byte(withPipelines))
	if err != nil {
		t.Fatal(err)
	}
	good := Source{"42", "refs/heads/main", "shop//.gitlab-ci.yml@refs/heads/main"}
	if name, why := p.Find("gitlab", good); name != "payments-main" || why != "" {
		t.Error(name, why)
	}
	for text, c := range map[string]struct {
		system string
		from   Source
		name   string
	}{
		"branch":        {"gitlab", Source{good.Project, "refs/heads/dev", good.PipelineFile}, "payments-main"},
		"pipeline file": {"gitlab", Source{good.Project, good.Branch, "other.yml"}, "payments-main"},
		"project":       {"gitlab", Source{"43", good.Branch, good.PipelineFile}, ""},
		"ci system":     {"github", good, ""},
	} {
		if name, why := p.Find(c.system, c.from); why == "" || name != c.name || c.name != "" && !strings.Contains(why, text) {
			t.Error(text, name, why)
		}
	}
	for text, err := range map[string]error{
		"a key has L1":         p.Proves("payments", "0123456789ab", 1),
		"the pipeline has L2":  p.Proves("payments", "ci:payments-main", 2),
		"the pipeline with L1": p.Proves("payments", "ci:payments-main", 1),
	} {
		if err != nil {
			t.Error(text, err)
		}
	}
	for text, err := range map[string]error{
		"a key with L2":       p.Proves("payments", "0123456789ab", 2),
		"another project":     p.Proves("web", "ci:payments-main", 2),
		"unknown pipeline":    p.Proves("payments", "ci:other", 2),
		"unknown pipeline L1": p.Proves("payments", "ci:other", 1),
		"nobody":              p.Proves("payments", "", 2),
		"more than L2":        p.Proves("payments", "ci:payments-main", 3),
	} {
		if err == nil {
			t.Error("accepted:", text)
		}
	}
}

// FR-137: L3 only for a CI system of a type that UCG can ask, and that was tested.
func TestWhoReachesLevel3(t *testing.T) {
	const gitlab, hub = `"gitlab":{"type":"gitlab",`, `"gitlab":{"type":"github",`
	for name, c := range map[string]struct {
		with, issuer string
		level        int
		ok           bool
	}{
		"gitlab":           {gitlab, "https://gitlab.example", 3, true},
		"gitlab with L4":   {gitlab, "https://gitlab.example", 4, false},
		"github":           {hub, githubIssuer, 3, false},
		"github with L2":   {hub, githubIssuer, 2, true},
		"nobody says what": {`"gitlab":{`, "https://gitlab.example", 3, false},
	} {
		p, err := Load([]byte(strings.Replace(strings.Replace(withPipelines, `"gitlab":{`, c.with, 1), "https://gitlab.example", c.issuer, 1)))
		if err != nil {
			t.Fatal(name, err)
		}
		if err := p.Proves("payments", "ci:payments-main", c.level); (err == nil) != c.ok {
			t.Error(name, err)
		}
		if p.Proves("payments", "0123456789ab", 3) == nil || p.Proves("web", "ci:payments-main", 3) == nil || p.Proves("payments", "ci:other", 3) == nil {
			t.Error(name, "a key, another project or an unknown pipeline has L3")
		}
	}
}

func TestPipelinesWithMistakes(t *testing.T) {
	for name, change := range map[string][2]string{
		"http issuer":           {"https://gitlab.example", "http://gitlab.example"},
		"issuer with a query":   {"https://gitlab.example", "https://gitlab.example?a"},
		"issuer with a user":    {"https://gitlab.example", "https://a@gitlab.example"},
		"issuer without a host": {"https://gitlab.example", "https:///x"},
		"bad commit claim":      {`"run":"pipeline_id"`, `"run":"pipeline_id","commit":"a\n"`},
		"very long branch":      {`refs/heads/main",`, strings.Repeat("a", 501) + `",`},
		"no issuer":             {`"issuer":"https://gitlab.example",`, ``},
		"http audience":         {"https://ucg.example/org", "http://ucg.example/org"},
		"no audience":           {`"audience":"https://ucg.example/org",`, ``},
		"no project claim":      {`"project":"project_id",`, ``},
		"no branch claim":       {`"branch":"ref_path",`, ``},
		"no file claim":         {`"pipeline_file":"ci_config_ref_uri",`, ``},
		"no run claim":          {`,"run":"pipeline_id"`, ``},
		"empty require name":    {`"ref_protected":"true"`, `"":"true"`},
		"empty require value":   {`"ref_protected":"true"`, `"ref_protected":""`},
		"unknown setting":       {`"require"`, `"required"`},
		"keys are null":         {`"require":{"ref_protected":"true"}`, `"keys":null`},
		"bad system name":       {`"gitlab":{`, `"GitLab":{`},
		"unknown system":        {`"ci_system":"gitlab"`, `"ci_system":"github"`},
		"bad pipeline name":     {`"payments-main"`, `"Payments"`},
		"no projects":           {`"projects":["payments"],"from"`, `"projects":[],"from"`},
		"bad project":           {`"projects":["payments"],"from"`, `"projects":["*"],"from"`},
		"project twice":         {`"projects":["payments"],"from"`, `"projects":["payments","payments"],"from"`},
		"no branch":             {`"branch":"refs/heads/main",`, ``},
		"no CI project":         {`"project":"42",`, ``},
		"no pipeline file":      {`,"pipeline_file":"shop//.gitlab-ci.yml@refs/heads/main"`, ``},
		"control character":     {`refs/heads/main",`, `refs/heads/main\n",`},
		"looks like a pattern":  {`refs/heads/main",`, `refs/heads/*",`},
		"the same source twice": {`"pipelines":{`, `"pipelines":{"other":{"ci_system":"gitlab","projects":["web"],"from":{"project":"42","branch":"refs/heads/main","pipeline_file":"shop//.gitlab-ci.yml@refs/heads/main"}},`},
		"the same system twice": {`"ci_systems":{`, `"ci_systems":{"other":{"issuer":"https://gitlab.example","audience":"https://ucg.example/org","claims":{"project":"a","branch":"b","pipeline_file":"c","run":"d"}},`},
	} {
		doc := strings.Replace(withPipelines, change[0], change[1], 1)
		if name == "bad system name" { // everything else about it is right
			doc = strings.Replace(doc, `"ci_system":"gitlab"`, `"ci_system":"GitLab"`, 1)
		}
		if doc == withPipelines {
			t.Fatal("no change:", name)
		}
		if _, err := Load([]byte(doc)); err == nil {
			t.Error("accepted:", name)
		}
	}
}

// The audience says which organisation a token is for. No other one can use it.
func TestAudienceNamesTheOrganisation(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	if f, err := Sign([]byte(withPipelines), "org", key, now, time.Hour); err != nil {
		t.Error(err)
	} else if _, err := Verify(f, "org", pub, now); err != nil {
		t.Error(err)
	}
	for _, org := range []string{"client-b", "rg", "example"} {
		if _, err := Sign([]byte(withPipelines), org, key, now, time.Hour); err == nil || !strings.Contains(err.Error(), "audience") {
			t.Error(org, err)
		}
	}
}

// With several pipelines of one project, the refusal always names the same one.
func TestRefusalIsRepeatable(t *testing.T) {
	doc := strings.Replace(withPipelines, `"pipelines":{`, `"pipelines":{"z":{"ci_system":"gitlab","projects":["web"],"from":{"project":"42","branch":"b","pipeline_file":"f"}},"a":{"ci_system":"gitlab","projects":["web"],"from":{"project":"42","branch":"c","pipeline_file":"f"}},"m":{"ci_system":"gitlab","projects":["web"],"from":{"project":"42","branch":"same","pipeline_file":"f"}},"k":{"ci_system":"gitlab","projects":["web"],"from":{"project":"42","branch":"same","pipeline_file":"g"}},`, 1)
	p, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	for range 30 {
		if name, why := p.Find("gitlab", Source{"42", "other", "f"}); name != "a" || why == "" {
			t.Fatal(name, why)
		}
		if name, why := p.Find("gitlab", Source{"42", "same", "other"}); name != "k" || !strings.Contains(why, "pipeline file") {
			t.Fatal(name, why)
		}
	}
	if name, why := p.Find("gitlab", Source{"43", "b", "f"}); name != "" || why != "the policy does not know this pipeline" {
		t.Error(name, why)
	}
}
