package report

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// MaxAllowed is how many parts can be allowed without being declared.
const MaxAllowed = 20

// Comparison says how the parts that are in a file fit to the parts that its project declares (FR-081).
type Comparison struct {
	Declared     int      `json:"declared"`             // parts that the project declares
	Unexpected   int      `json:"unexpected"`           // in the file, and nobody declared them
	OtherVersion int      `json:"other_version"`        // declared, but in another version
	Unknown      int      `json:"unknown"`              // in the file, without a purl or a version: nobody can compare them
	NotFound     int      `json:"not_found"`            // declared, and not in the file: often only for building or testing
	Allowed      []string `json:"allowed,omitempty"`    // what may be in the file without being declared
	Incomplete   string   `json:"incomplete,omitempty"` // why the comparison is not complete; empty is good
}

// Bad reports whether something is in the file that should not be there.
func (c Comparison) Bad() bool { return c.Unexpected > 0 || c.OtherVersion > 0 }

// Differences are the parts behind the numbers, for people.
type Differences struct{ Unexpected, OtherVersion, Unknown []Part }

var (
	purlType = regexp.MustCompile(`\A[a-z][a-z0-9.+-]{0,30}\z`)
	pypiDash = regexp.MustCompile(`[-_.]+`)
)

// lower changes only A to Z: other letters can become one of these, and then two names look the same.
func lower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		return r
	}, s)
}

// identity is who a part is: two tools write the same purl in different ways. Qualifiers do not count.
func identity(purl string) (kind, name, version string, ok bool) {
	s, _, _ := strings.Cut(strings.TrimPrefix(cleanPURL(purl), "pkg:"), "?")
	kind, name, _ = strings.Cut(strings.TrimLeft(s, "/"), "/")
	if i := strings.LastIndex(name, "@"); i > strings.LastIndex(name, "/")+1 || i > 0 && !strings.Contains(name, "/") {
		name, version = name[:i], name[i+1:]
	}
	name, _ = url.PathUnescape(strings.Trim(name, "/")) // cleanPURL refused what has an error; else this gives ""
	version, _ = url.PathUnescape(version)
	if kind = lower(kind); kind == "pypi" { // Python does not see these differences
		name = pypiDash.ReplaceAllString(lower(name), "-")
	}
	if name == "" || clean(name) != nil || clean(version) != nil || !purlType.MatchString(kind) {
		return "", "", "", false
	}
	return kind, name, version, true
}

// Compare says what is in a file and what its project declares. allow names parts that may be in the file without
// being declared, as the project itself or the standard library: a purl with or without a version, or the name of a part
// that has no purl.
func Compare(found, declared SBOM, allow []string) (c Comparison, d Differences, err error) {
	type id struct{ kind, name string }
	allowed, names := map[id]string{}, map[string]bool{}
	for _, a := range allow {
		kind, name, version, ok := identity(a)
		switch {
		case a == "" || clean(a) != nil || strings.Contains(a, "://"):
			return c, d, invalid("a part that is allowed has no valid name")
		case !strings.HasPrefix(a, "pkg:"):
			names[a] = true
		case !ok:
			return c, d, invalid("a part that is allowed has no valid purl")
		case version == "" && strings.HasSuffix(strings.FieldsFunc(a, func(r rune) bool { return r == '?' || r == '#' })[0], "@"): // an empty variable of the pipeline
			return c, d, invalid("a part that is allowed has an @ and no version")
		default:
			if old, there := allowed[id{kind, name}]; there && old != version {
				return c, d, invalid("a part is allowed twice; write it once, without a version")
			}
			allowed[id{kind, name}] = version
			a = cleanPURL(a)
		}
		if !slices.Contains(c.Allowed, a) {
			c.Allowed = append(c.Allowed, a)
		}
	}
	slices.Sort(c.Allowed)
	if len(c.Allowed) > MaxAllowed {
		return c, d, invalid("more than %d parts are allowed without being declared", MaxAllowed)
	}

	c.Declared = declared.Count
	known, kinds := map[id]map[string]bool{}, map[string]bool{}
	note := func(purl string) (kind string) {
		kind, name, version, _ := identity(purl)
		if known[id{kind, name}] == nil {
			known[id{kind, name}] = map[string]bool{}
		}
		known[id{kind, name}][version] = true
		return kind
	}
	for _, p := range declared.List {
		if kind := note(p.PURL); kind != "" {
			kinds[kind] = true
		}
	}
	comparable := len(kinds) > 0
	self, selfName, _, _ := identity(declared.Whole.PURL)
	note(declared.Whole.PURL) // the project itself can be in its own file

	seen := map[id]bool{}
	all := found.List
	if found.Whole.PURL != "" { // some tools name the program itself only here
		all = append(slices.Clone(all), found.Whole)
	}
	for i, p := range all {
		kind, name, version, ok := identity(p.PURL)
		who := id{kind, name}
		if !ok {
			if !names[p.Name] {
				d.Unknown = append(d.Unknown, p)
			}
			continue
		}
		if want, there := allowed[who]; there && (want == "" || want == version) {
			continue
		}
		if seen[who] = true; i < len(found.List) && (kind != self || name != selfName) {
			delete(kinds, kind) // the scanner can see parts of this kind
		}
		switch {
		case known[who] == nil:
			d.Unexpected = append(d.Unexpected, p)
		case version == "":
			d.Unknown = append(d.Unknown, p)
		case !known[who][version]:
			d.OtherVersion = append(d.OtherVersion, p)
		}
	}
	for _, p := range declared.List {
		kind, name, _, _ := identity(p.PURL)
		if !seen[id{kind, name}] {
			c.NotFound++
		}
	}
	c.Unexpected, c.OtherVersion, c.Unknown = len(d.Unexpected), len(d.OtherVersion), len(d.Unknown)
	switch {
	case declared.Incomplete != "" && declared.Count > 0:
		c.Incomplete = "the declared list is not complete"
	case declared.Count == 0:
		c.Incomplete = "nothing is declared"
	case !comparable:
		c.Incomplete = "no declared part has a purl"
	case found.Incomplete != "":
		c.Incomplete = "the list of the file is not complete"
	case c.Unknown > 0:
		c.Incomplete = "some parts have no purl or no version"
	case len(kinds) > 0: // the scanner may not know this kind: then "nothing bad" means nothing
		missing := []string{}
		for kind := range kinds {
			missing = append(missing, "pkg:"+kind)
		}
		slices.Sort(missing)
		c.Incomplete = "the scanner found no part of the kind " + missing[0]
	}
	return c, d, nil
}
