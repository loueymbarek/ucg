package report

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Levels of findings in SARIF, the worst first.
var Levels = []string{"error", "warning", "note"}

// Findings counts what a scanner found and nobody suppressed.
type Findings struct {
	Error      int `json:"error"`
	Warning    int `json:"warning"`
	Note       int `json:"note"`
	Suppressed int `json:"suppressed"` // somebody decided that these do not count
}

// From counts the findings of this level and worse.
func (f Findings) From(level string) int {
	n := f.Error
	if level != "error" {
		n += f.Warning
	}
	if level == "note" {
		n += f.Note
	}
	return n
}

// Scan is what UCG keeps of a SARIF file.
type Scan struct {
	Tool       Tool
	Finished   time.Time // the oldest part; zero when the file does not say it
	Newest     time.Time // the newest part; zero when it is not known of each
	Findings   Findings
	Incomplete string // why the scan did not do everything; empty is good
}

// sarifRule is a rule, or a kind of message of the tool.
type sarifRule struct {
	ID            string      `json:"id"`
	GUID          string      `json:"guid"`
	Configuration sarifConfig `json:"defaultConfiguration"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifTool struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion"`
	Rules           []sarifRule `json:"rules"`
	Notifications   []sarifRule `json:"notifications"`
}

// sarifRef names a rule in one of several ways.
type sarifRef struct {
	ID    string `json:"id"`
	GUID  string `json:"guid"`
	Index *int   `json:"index"`
	Part  *struct {
		Index *int `json:"index"`
	} `json:"toolComponent"` // an extension of the tool
}

type sarifOverride struct {
	Rule          sarifRef    `json:"descriptor"`
	Configuration sarifConfig `json:"configuration"`
}

type sarifNote struct {
	Level string   `json:"level"`
	Kind  sarifRef `json:"descriptor"`
}

type sarifInvocation struct {
	Successful    *bool           `json:"executionSuccessful"`
	StartFailure  string          `json:"processStartFailureMessage"`
	Signal        string          `json:"exitSignalName"`
	SignalNumber  int             `json:"exitSignalNumber"`
	Start         string          `json:"startTimeUtc"`
	End           string          `json:"endTimeUtc"`
	Notifications []sarifNote     `json:"toolExecutionNotifications"`
	Configuration []sarifNote     `json:"toolConfigurationNotifications"`
	Overrides     []sarifOverride `json:"ruleConfigurationOverrides"`
	NoteOverrides []sarifOverride `json:"notificationConfigurationOverrides"`
}

type sarifRun struct {
	Tool struct {
		Driver     sarifTool   `json:"driver"`
		Extensions []sarifTool `json:"extensions"`
	} `json:"tool"`
	Results *[]struct {
		RuleID       string   `json:"ruleId"`
		RuleIndex    *int     `json:"ruleIndex"`
		Rule         sarifRef `json:"rule"`
		Kind         string   `json:"kind"`
		Level        string   `json:"level"`
		Baseline     string   `json:"baselineState"`
		Suppressions []struct {
			Status string `json:"status"`
		} `json:"suppressions"`
	} `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
	Conversion  *struct {
		Invocation *sarifInvocation `json:"invocation"`
	} `json:"conversion"` // another tool made this file from a report in another format
	External map[string]json.RawMessage `json:"externalPropertyFileReferences"`
}

// SARIF reads a file in the format SARIF 2.1.0.
func SARIF(b []byte) (s Scan, err error) {
	var file struct {
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	if err := read(b, &file); err != nil {
		return s, err
	}
	if file.Version != "2.1.0" {
		return s, invalid("UCG reads SARIF 2.1.0 only")
	}
	if len(file.Runs) == 0 {
		return s, invalid("it has no run of a tool")
	}
	timed := true
	for i, run := range file.Runs {
		d := run.Tool.Driver
		tool := Tool{d.Name, d.SemanticVersion}
		if tool.Version == "" {
			tool.Version = d.Version
		}
		switch {
		case tool.Name == "":
			return s, invalid("it does not name its tool")
		case i > 0 && tool != s.Tool:
			return s, invalid("it has results of two tools; sign one file for each tool")
		}
		if s.Tool = tool; clean(tool.Name) != nil || clean(tool.Version) != nil {
			return s, clean(tool.Name + tool.Version)
		}
		all, err := s.add(run)
		if err != nil {
			return s, err
		}
		timed = timed && all
	}
	if !timed {
		s.Newest = time.Time{}
	}
	return s, nil
}

// add reads one run. timed says that it is known when all of it ended.
func (s *Scan) add(run sarifRun) (timed bool, err error) {
	bad := func(why string) {
		if s.Incomplete == "" {
			s.Incomplete = why
		}
	}
	rules, err := run.levels(func(t sarifTool) []sarifRule { return t.Rules }, func(v sarifInvocation) []sarifOverride { return v.Overrides })
	if err != nil {
		return false, err
	}
	notes, err := run.levels(func(t sarifTool) []sarifRule { return t.Notifications }, func(v sarifInvocation) []sarifOverride { return v.NoteOverrides })
	if err != nil {
		return false, err
	}
	timed = len(run.Invocations) > 0
	for _, v := range run.Invocations {
		when, err := at(cmp.Or(v.End, v.Start))
		if err != nil {
			return false, err
		}
		if when.IsZero() {
			timed = false
		} else {
			if s.Finished.IsZero() || when.Before(s.Finished) {
				s.Finished = when
			}
			if when.After(s.Newest) {
				s.Newest = when
			}
		}
	}
	all := run.Invocations
	if run.Conversion != nil && run.Conversion.Invocation != nil {
		all = append(slices.Clone(all), *run.Conversion.Invocation)
	}
	for _, v := range all {
		// The exit code is no sign: many tools use it to say that they found something.
		if v.Successful == nil || !*v.Successful || v.StartFailure != "" || v.Signal != "" || v.SignalNumber != 0 {
			bad("the tool does not say that it finished well")
		}
		for _, n := range slices.Concat(v.Notifications, v.Configuration) {
			level := n.Level
			if level == "" {
				if level, err = notes.of(n.Kind); err != nil {
					return false, err
				}
			}
			if level == "error" {
				bad("the tool had an error")
			}
		}
	}
	for _, name := range []string{"results", "invocations", "driver", "extensions", "conversion"} {
		if v := string(run.External[name]); v != "" && v != "null" && v != "[]" {
			bad("a part of the report is in other files")
		}
	}
	if run.Results == nil { // SARIF: an empty list means "nothing found", no list means "not looked"
		bad("it has no list of results")
		return timed, nil
	}
	for _, r := range *run.Results {
		switch r.Kind {
		case "", "fail", "open", "review":
		case "pass", "notApplicable", "informational":
			continue
		default:
			return false, invalid("a result has an unknown kind")
		}
		if r.Baseline == "absent" { // it was there before, and is gone
			continue
		}
		suppressed := len(r.Suppressions) > 0
		for _, x := range r.Suppressions {
			suppressed = suppressed && (x.Status == "" || x.Status == "accepted")
		}
		if suppressed {
			s.Findings.Suppressed++
			continue
		}
		level := r.Level
		if level == "" {
			ref := r.Rule
			ref.ID, ref.Index = cmp.Or(r.RuleID, ref.ID), cmp.Or(r.RuleIndex, ref.Index)
			if level, err = rules.of(ref); err != nil {
				return false, err
			}
		}
		switch level {
		case "error":
			s.Findings.Error++
		case "", "warning": // SARIF: without a level it is a warning
			s.Findings.Warning++
		case "note", "none":
			s.Findings.Note++
		default:
			return false, invalid("a result has an unknown level")
		}
	}
	return timed, nil
}

// rank puts levels in order. SARIF: without a level it is a warning.
func rank(level string) int {
	return map[string]int{"none": 0, "note": 1, "": 2, "warning": 2, "error": 3}[level]
}

func worse(a, b string) string {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// ruleLevels are the levels of all rules of a run. When it is not clear which rule or level is meant, the worst one counts.
type ruleLevels struct {
	parts  [][]sarifRule     // of the tool itself, and of its extensions
	byID   map[string]string // the worst of all rules with this ID
	byGUID map[string]*sarifRule
	over   map[string]string // the worst that the run says instead
}

func (run sarifRun) levels(rules func(sarifTool) []sarifRule, overrides func(sarifInvocation) []sarifOverride) (l ruleLevels, err error) {
	l = ruleLevels{byID: map[string]string{}, byGUID: map[string]*sarifRule{}, over: map[string]string{}}
	note := func(in map[string]string, id, level string) {
		if _, known := map[string]bool{"": true, "none": true, "note": true, "warning": true, "error": true}[level]; !known {
			err = invalid("a rule has an unknown level")
		}
		if old, there := in[id]; there {
			level = worse(old, level)
		}
		in[id] = level
	}
	for _, t := range append([]sarifTool{run.Tool.Driver}, run.Tool.Extensions...) {
		list := rules(t)
		l.parts = append(l.parts, list)
		for i, r := range list {
			note(l.byID, r.ID, r.Configuration.Level)
			if r.GUID != "" {
				l.byGUID[r.GUID] = &list[i]
			}
		}
	}
	for _, v := range run.Invocations {
		for _, o := range overrides(v) {
			id := o.Rule.ID
			if r := l.find(o.Rule); r != nil {
				id = r.ID
			}
			note(l.over, id, o.Configuration.Level) // without an ID: for all results
		}
	}
	return l, err
}

// find looks for exactly the rule that is named by its place or GUID.
func (l ruleLevels) find(ref sarifRef) *sarifRule {
	if r := l.byGUID[ref.GUID]; r != nil {
		return r
	}
	part := 0
	if ref.Part != nil {
		if ref.Part.Index == nil {
			return nil
		}
		part = *ref.Part.Index + 1
	}
	if i := ref.Index; i != nil && part >= 0 && part < len(l.parts) && *i >= 0 && *i < len(l.parts[part]) {
		if r := &l.parts[part][*i]; ref.ID == "" || ref.ID == r.ID || strings.HasPrefix(ref.ID, r.ID+"/") {
			return r
		}
	}
	return nil
}

// of returns the level of a result that does not say it itself.
func (l ruleLevels) of(ref sarifRef) (level string, err error) {
	if len(ref.ID) > maxText {
		return "", invalid("the ID of a rule is longer than %d characters", maxText)
	}
	id, found := ref.ID, false
	if r := l.find(ref); r != nil {
		id, level, found = r.ID, r.Configuration.Level, true
	}
	for name := id; !found && name != ""; { // the rule of A/b/c can be A/b or A
		if level, found = l.byID[name]; found {
			id = name
		} else {
			name = name[:max(0, strings.LastIndex(name, "/"))]
		}
	}
	placed := ref.Index != nil && *ref.Index != -1 // SARIF: -1 means no place
	if !found && (placed || ref.Part != nil || ref.GUID != "") {
		return "error", nil // it names a rule that is not there
	}
	for _, name := range []string{id, ""} {
		if o, there := l.over[name]; there {
			level = worse(level, o)
		}
	}
	return level, nil
}
