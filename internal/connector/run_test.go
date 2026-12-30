package connector

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// Level L3 believes the answer about a run. So it must be about that run, and say all that UCG needs.
func TestAnswerAboutAnotherRun(t *testing.T) {
	f, g, _ := fakeGitLab(t)
	for body, want := range map[string]error{
		`{"id":7,"project_id":1,"tag":false}`: nil,
		`{"id":8,"project_id":1,"tag":false}`: ErrAnswer,
		`{"id":7,"project_id":2,"tag":false}`: ErrAnswer,
		`{"id":7,"tag":false}`:                ErrAnswer,
		`{"id":7,"project_id":1}`:             ErrAnswer,
		`{"id":7,"project_id":1,"tag":null}`:  ErrAnswer,
	} {
		f.Before = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
		if r, err := g.Run(t.Context(), "1", "7"); !errors.Is(err, want) {
			t.Error(body, r, err)
		}
	}
	f.Before = func(w http.ResponseWriter, _ *http.Request) bool {
		fmt.Fprint(w, `{"id":7,"project_id":1,"tag":true}`)
		return true
	}
	if r, err := g.Run(t.Context(), "1", "7"); err != nil || !r.Tag {
		t.Error(r, err)
	}
}
