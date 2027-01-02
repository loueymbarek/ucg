package report

import (
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	maxParts  = 50000
	elsewhere = "a part of the list is in another file"
)

// Part is something that is in a file: a library, for example.
type Part struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"` // the name that is the same everywhere, like pkg:npm/left-pad@1.3.0
}

// Parts is what UCG keeps of a list of parts.
type Parts struct {
	Format     string `json:"format"` // for example CycloneDX 1.6
	Count      int    `json:"count"`
	NoVersion  int    `json:"no_version"`           // parts without a version
	NoID       int    `json:"no_purl"`              // parts that another tool may not recognise
	Incomplete string `json:"incomplete,omitempty"` // why it is not complete; empty is good
}

// SBOM is a list of parts.
type SBOM struct {
	Parts
	Tool    Tool
	Created time.Time // zero when the file does not say it
	List    []Part    // in order, each once
	Whole   Part      // what the list is about; empty when that is not clear
}

// ReadSBOM reads CycloneDX 1.2 to 1.7 or SPDX 2.2 and 2.3, as JSON.
func ReadSBOM(b []byte) (SBOM, error) {
	var kind struct {
		Format string `json:"bomFormat"`
		SPDX   string `json:"spdxVersion"`
	}
	if err := read(b, &kind); err != nil {
		return SBOM{}, err
	}
	switch {
	case kind.Format == "CycloneDX" && kind.SPDX == "":
		return cycloneDX(b)
	case kind.Format == "" && (kind.SPDX == "SPDX-2.2" || kind.SPDX == "SPDX-2.3"):
		return spdx(b)
	}
	return SBOM{}, invalid("it is not CycloneDX or SPDX 2.2 or 2.3 in JSON")
}

func (s *SBOM) finish(format string) error {
	if clean(s.Tool.Name) != nil || clean(s.Tool.Version) != nil {
		return clean(s.Tool.Name + s.Tool.Version)
	}
	if err := cmp.Or(clean(s.Whole.Name), clean(s.Whole.PURL)); err != nil {
		return err
	}
	if s.Whole.PURL = cleanPURL(s.Whole.PURL); s.Whole.PURL == "" || s.Whole.Name == "" || strings.Contains(s.Whole.Name, "://") {
		s.Whole = Part{}
	}
	if len(s.List) > maxParts {
		return invalid("it has more than %d parts", maxParts)
	}
	for i, p := range s.List {
		for _, text := range []string{p.Name, p.Version, p.PURL} {
			if err := clean(text); err != nil {
				return err
			}
		}
		if p.Name == "" {
			return invalid("a part has no name")
		}
		if strings.Contains(p.Name, "://") {
			return invalid("the name of a part is an address")
		}
		if strings.Contains(p.Version, "://") { // an address can have a password in it
			s.List[i].Version = ""
		}
		s.List[i].PURL = cleanPURL(p.PURL)
	}
	slices.SortFunc(s.List, func(a, b Part) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.PURL, b.PURL))
	})
	s.List = slices.Compact(s.List)
	s.Format, s.Count = format, len(s.List)
	for _, p := range s.List {
		if p.Version == "" {
			s.NoVersion++
		}
		if p.PURL == "" {
			s.NoID++
		}
	}
	if s.Count == 0 {
		s.Incomplete = "it has no parts"
	}
	return nil
}

// cleanPURL leaves out what can have a password in it: npm writes the address of a private repository into
// the purl, with its token. It returns nothing when it is no purl.
func cleanPURL(s string) string {
	s, _, _ = strings.Cut(s, "#")
	s, more, _ := strings.Cut(s, "?")
	plain, err := url.PathUnescape(s)
	if err != nil || !strings.HasPrefix(s, "pkg:") || strings.Contains(plain, "://") {
		return ""
	}
	keep := []string{}
	for _, q := range strings.Split(more, "&") {
		name, value, _ := strings.Cut(q, "=")
		value, err := url.QueryUnescape(value)
		if err == nil && slices.Contains([]string{"arch", "classifier", "distro", "epoch", "goarch", "goos", "os", "type"}, name) && !strings.ContainsAny(value, ":/@") {
			keep = append(keep, q)
		}
	}
	if len(keep) > 0 {
		s += "?" + strings.Join(keep, "&")
	}
	return s
}

type cdxPart struct {
	Type       string    `json:"type"`
	Group      string    `json:"group"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	PURL       string    `json:"purl"`
	Components []cdxPart `json:"components"`
}

func (s *SBOM) addAll(list []cdxPart) {
	for _, c := range list {
		if c.Type != "file" || c.PURL != "" { // others are files that belong to a part
			p := Part{c.Name, c.Version, c.PURL}
			if c.Group != "" && c.Name != "" {
				p.Name = c.Group + "/" + c.Name
			}
			s.List = append(s.List, p)
		}
		s.addAll(c.Components)
	}
}

func cycloneDX(b []byte) (s SBOM, err error) {
	var f struct {
		Version  string `json:"specVersion"`
		Metadata struct {
			Timestamp string          `json:"timestamp"`
			Tools     json.RawMessage `json:"tools"`
			Component cdxPart         `json:"component"`
		} `json:"metadata"`
		Components []cdxPart `json:"components"`
		Elsewhere  []struct {
			Type string `json:"type"`
		} `json:"externalReferences"`
		Compositions []struct {
			Aggregate string `json:"aggregate"`
		} `json:"compositions"`
	}
	if err := read(b, &f); err != nil {
		return s, err
	}
	if !slices.Contains([]string{"1.2", "1.3", "1.4", "1.5", "1.6", "1.7"}, f.Version) {
		return s, invalid("UCG reads CycloneDX 1.2 to 1.7 only")
	}
	if s.Created, err = at(f.Metadata.Timestamp); err != nil {
		return s, err
	}
	var tools []Tool // an old and a new form
	if t := strings.TrimSpace(string(f.Metadata.Tools)); strings.HasPrefix(t, "[") {
		err = json.Unmarshal(f.Metadata.Tools, &tools)
	} else if t != "" {
		var now struct{ Components []Tool }
		err = json.Unmarshal(f.Metadata.Tools, &now)
		tools = now.Components
	}
	if err != nil {
		return s, invalid("%v", err)
	}
	if len(tools) == 1 { // with several, nobody knows which one wrote the list
		s.Tool = tools[0]
	}
	for _, c := range f.Compositions {
		if strings.HasPrefix(c.Aggregate, "incomplete") {
			s.Incomplete = "its tool says that it is not complete"
		}
	}
	for _, x := range f.Elsewhere {
		if x.Type == "bom" {
			s.Incomplete = elsewhere
		}
	}
	s.addAll(f.Components)
	s.addAll(f.Metadata.Component.Components) // the whole is no part, but this is in it
	s.Whole = Part{Name: f.Metadata.Component.Name, PURL: f.Metadata.Component.PURL}
	return s, s.finish("CycloneDX " + f.Version)
}

func spdx(b []byte) (s SBOM, err error) {
	var f struct {
		Version string `json:"spdxVersion"`
		Info    struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Describes []string          `json:"documentDescribes"`
		Elsewhere []json.RawMessage `json:"externalDocumentRefs"`
		Packages  []struct {
			ID      string `json:"SPDXID"`
			Name    string `json:"name"`
			Version string `json:"versionInfo"`
			Refs    []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			From string `json:"spdxElementId"`
			To   string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	if err := read(b, &f); err != nil {
		return s, err
	}
	if s.Created, err = at(f.Info.Created); err != nil {
		return s, err
	}
	tools := 0
	for _, c := range f.Info.Creators {
		if name, ok := strings.CutPrefix(c, "Tool: "); ok {
			tools++
			s.Tool = Tool{Name: name}
			if i := strings.LastIndex(name, "-"); i > 0 {
				s.Tool = Tool{name[:i], name[i+1:]}
			}
		}
	}
	if tools != 1 {
		s.Tool = Tool{}
	}
	whole := map[string]bool{} // what the list is about is not one of its parts
	for _, id := range f.Describes {
		whole[id] = true
	}
	for _, r := range f.Relationships {
		if r.Type == "DESCRIBES" && r.From == "SPDXRef-DOCUMENT" {
			whole[r.To] = true
		}
	}
	if len(whole) > 1 { // these can be parts as well
		clear(whole)
	}
	if len(f.Elsewhere) > 0 {
		s.Incomplete = elsewhere
	}
	for _, p := range f.Packages {
		part := Part{Name: p.Name, Version: p.Version}
		if strings.ToLower(part.Version) == "noassertion" || strings.ToLower(part.Version) == "none" {
			part.Version = ""
		}
		for _, r := range p.Refs {
			if r.Type != "purl" || r.Locator == part.PURL {
				continue
			}
			if part.PURL != "" { // it says that it is two things, so both count
				s.List = append(s.List, part)
			}
			part.PURL = r.Locator
		}
		if whole[p.ID] {
			s.Whole = Part{Name: part.Name, PURL: part.PURL}
			continue
		}
		s.List = append(s.List, part)
	}
	return s, s.finish("SPDX " + strings.TrimPrefix(f.Version, "SPDX-"))
}

// CycloneDX writes the list again with the names, versions and purls only: large files get small enough to keep.
func (s SBOM) CycloneDX() ([]byte, error) {
	type component struct {
		Type string `json:"type"`
		Part
	}
	type object = map[string]any
	list := make([]component, len(s.List))
	for i, p := range s.List {
		list[i] = component{"library", p}
	}
	meta := object{}
	if !s.Created.IsZero() {
		meta["timestamp"] = s.Created.UTC().Format(time.RFC3339Nano)
	}
	if s.Tool.Name != "" {
		tool := object{"type": "application", "name": s.Tool.Name}
		if s.Tool.Version != "" {
			tool["version"] = s.Tool.Version
		}
		meta["tools"] = object{"components": []object{tool}}
	}
	if s.Whole.PURL != "" {
		meta["component"] = component{"application", s.Whole}
	}
	doc := object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": meta, "components": list}
	if s.Incomplete != "" {
		doc["compositions"] = []object{{"aggregate": "incomplete"}}
	}
	return json.Marshal(doc)
}
