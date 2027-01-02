package evidence

import (
	"slices"
	"time"

	"guardian/internal/policyfile"
)

// States of a required check (FR-063).
const (
	Verified      = "VERIFIED"
	Failed        = "FAILED"
	Missing       = "MISSING"
	Incomplete    = "INCOMPLETE"
	Untrusted     = "UNTRUSTED"
	NotApplicable = "NOT_APPLICABLE"
)

// Why a check is not VERIFIED, next to the problems of evidence.
const (
	NoEvidence   = "NO_EVIDENCE"
	CheckFailed  = "CHECK_FAILED"
	CheckSkipped = "CHECK_SKIPPED"
	NotFinished  = "CHECK_NOT_FINISHED"
	TooOld       = "TOO_OLD"
	OtherTool    = "OTHER_TOOL"
	NotForThis   = "NOT_FOR_THIS_PROJECT"
)

// Good reports whether a release may go on with a check in this state.
func Good(state string) bool { return state == Verified || state == NotApplicable }

// About is what a release is about.
type About struct{ Project, Environment, Digest, Commit, Run string }

// Judge says in which state a required check is (FR-062, 063), why, and which piece of evidence
// decided that; -1 is none. The server and the gateway both use it, each with evidence that it
// checked itself. Only the signed result counts, never what a CI system says about a job (FR-064).
//
// The newest result by its signed time decides, so an old good one cannot hide a new bad one. After a failure, only a
// newer result that passed is better: one that was skipped or did not finish says nothing. A failure of another
// version of the tool counts, too.
func Judge(p *policyfile.Policy, a About, check string, list []Evidence, now time.Time) (state, reason string, decided int) {
	c, there := p.Environments[a.Environment].Checks[check]
	if !there {
		return Missing, NoEvidence, -1 // nobody should ask
	}
	if slices.Contains(c.NotFor, a.Project) {
		return NotApplicable, NotForThis, -1
	}
	if c.Cosign() {
		return signatureOf(p, a, check, c, list)
	}
	state, reason, decided = Missing, NoEvidence, -1
	newest, clear, fits := -1, -1, -1 // of every run; of those only passed or failed; of this commit and run
	later := func(i, than int) bool {
		if than < 0 {
			return true
		}
		if x, y := *list[i].Finished, *list[than].Finished; !x.Equal(y) {
			return x.After(y)
		}
		return list[i].Status != "passed" // at the same time, the worse one
	}
	why := map[int]string{}
	for i, e := range list {
		if e.Check != check || !slices.Contains(e.Digests, a.Digest) {
			continue
		}
		var against []string
		for _, problem := range e.Problems(p, a.Project, a.Commit, a.Run) {
			if problem == SelfAttested && c.SelfAttested || c.OtherRun && (problem == OtherRun || problem == NoRun) {
				continue
			}
			against = append(against, problem)
		}
		if e.Tool.Name != c.Tool || e.Status != "failed" && len(c.Versions) > 0 && !slices.Contains(c.Versions, e.Tool.Version) {
			against = append(against, OtherTool)
		}
		for _, problem := range []string{KeyGone, SelfAttested, OtherTool} { // nobody has to believe it at all
			if why[i] == "" && slices.Contains(against, problem) {
				why[i] = problem
			}
		}
		if why[i] != "" {
			if state == Missing {
				state, reason, decided = Untrusted, why[i], i
			}
			continue
		}
		if later(i, newest) {
			newest = i
		}
		if (e.Status == "passed" || e.Status == "failed") && later(i, clear) {
			clear = i
		}
		if len(against) == 0 && later(i, fits) {
			fits = i
		} else if len(against) > 0 {
			why[i] = against[0]
		}
	}
	switch {
	case newest < 0:
		return state, reason, decided
	case clear >= 0 && list[clear].Status == "failed": // also in another run: the file is the same
		return Failed, CheckFailed, clear
	case fits < 0 && (why[newest] == NoCommit || why[newest] == NoRun):
		return Incomplete, why[newest], newest
	case fits < 0:
		return Untrusted, why[newest], newest
	}
	switch e := list[fits]; {
	case e.Status == "failed":
		return Failed, CheckFailed, fits
	case e.Status == "skipped":
		return Incomplete, CheckSkipped, fits
	case e.Status != "passed":
		return Incomplete, NotFinished, fits
	case now.Sub(*e.Finished) > c.Age():
		return Incomplete, TooOld, fits
	}
	return Verified, "", fits
}
