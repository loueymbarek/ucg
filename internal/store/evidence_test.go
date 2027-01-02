package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/evidence"
	"guardian/internal/store/storetest"
)

var (
	fileA = "sha256:" + strings.Repeat("a", 64)
	fileB = "sha256:" + strings.Repeat("b", 64)
)

func proof(id string) *Evidence {
	done := now.Add(-time.Minute)
	return &Evidence{ID: id, Project: "payments", KeyID: "k1", Received: now, Evidence: evidence.Evidence{
		Type: evidence.CheckResult, Digests: []string{fileA}, Signers: []evidence.Signer{{Name: "scanner", Key: "x"}},
		Check: "secrets", Tool: &evidence.Tool{Name: "gitleaks", Version: "8"}, Commit: "c", Run: "7", Status: "passed", Finished: &done,
		Content: "content of " + id, Envelope: []byte(`{"payload":"` + id + `"}`)}}
}

func idsOf(list []Evidence) (l []string) {
	for _, e := range list {
		l = append(l, e.ID)
	}
	return l
}

func TestEvidenceIsKept(t *testing.T) {
	db := database(t)
	o := open(t, db)
	first := proof("e1")
	if got, fresh, err := o.AddEvidence(ctx, first); err != nil || !fresh || got.ID != "e1" {
		t.Fatal(got, fresh, err)
	}
	// The same evidence again is the first one, and no new event.
	again := proof("e2")
	again.Content, again.KeyID = first.Content, "k2"
	if got, fresh, err := o.AddEvidence(ctx, again); err != nil || fresh || got.ID != "e1" || got.KeyID != "k1" {
		t.Fatal(got, fresh, err)
	}
	other := proof("e3") // the same text in another project is another record
	other.Content, other.Project = first.Content, "website"
	both, self := proof("e4"), proof("e5")
	both.Digests, self.SelfAttested = []string{fileB, fileA}, true
	for _, e := range []*Evidence{other, self, both} {
		_, fresh, err := o.AddEvidence(ctx, e)
		if must(t, err); !fresh {
			t.Error(e.ID)
		}
	}
	must(t, o.Close())
	o = open(t, db) // every record is checked again
	list, more, err := o.EvidenceOf(ctx, "payments", fileA)
	if err != nil || more || !slices.Equal(idsOf(list), []string{"e4", "e1", "e5"}) || !same(list[1], first) {
		t.Fatal(idsOf(list), more, err)
	}
	for _, c := range [][3]string{{"payments", fileB, "e4"}, {"website", fileA, "e3"}, {"website", fileB, ""}, {"payments", "x", ""}, {"pay\x00", fileA, ""}} {
		if list, _, err := o.EvidenceOf(ctx, c[0], c[1]); err != nil || strings.Join(idsOf(list), " ") != c[2] {
			t.Error(c, idsOf(list), err)
		}
	}
	_, lines, err := Audit(ctx, db.Server, "org-a", "")
	must(t, err)
	text := fmt.Sprint(lines)
	for _, want := range []string{"evidence received", fileA, "secrets passed", "gitleaks 8", "signed by scanner", "only the build job signed it", "commit c", "run 7"} {
		if !strings.Contains(text, want) {
			t.Error("not in the audit record:", want)
		}
	}
	if n := strings.Count(text, "evidence received"); n != 4 {
		t.Error(n, "events")
	}
}

// Self-attested evidence, which an attacker in the job can make, never hides the other.
func TestManySelfAttested(t *testing.T) {
	o := open(t, database(t))
	_, _, err := o.AddEvidence(ctx, proof("good"))
	must(t, err)
	for i := range maxEvidence + 5 {
		e := proof(fmt.Sprintf("s%03d", i))
		e.SelfAttested, e.KeyID = true, fmt.Sprint("key", i/50)
		_, _, err := o.AddEvidence(ctx, e)
		must(t, err)
	}
	list, more, err := o.EvidenceOf(ctx, "payments", fileA)
	if err != nil || !more || len(list) != maxEvidence || list[0].ID != "good" || list[1].ID != fmt.Sprintf("s%03d", maxEvidence+4) {
		t.Fatal(idsOf(list), more, err)
	}
}

func TestEvidenceHasALimit(t *testing.T) {
	db := database(t)
	o := open(t, db)
	add := func(id, key string) error {
		e := proof(id)
		e.KeyID = key
		_, _, err := o.AddEvidence(ctx, e)
		return err
	}
	for i := range maxHourly {
		must(t, add(fmt.Sprint("e", i), "k1"))
	}
	if err := add("more", "k1"); !errors.Is(err, ErrTooMuchEvidence) {
		if time.Now().Minute() == 0 {
			t.Skip("a new hour began")
		}
		t.Fatal(err)
	}
	must(t, add("e0", "k1")) // it is here already
	must(t, add("other", "k2"))
	must(t, o.Close())
	o = open(t, db)
	if err := add("more", "k1"); !errors.Is(err, ErrTooMuchEvidence) && time.Now().Minute() != 0 {
		t.Error("after a restart:", err)
	}
}

// Any change of the evidence in the table is damage.
func TestChangedEvidence(t *testing.T) {
	for name, q := range map[string]string{
		"status":        `update ucg.evidence set facts = replace(facts::text, '"passed"', '"failed"')::json`,
		"envelope":      `update ucg.evidence set envelope = '{}'`,
		"project":       `alter table ucg.evidence_files disable trigger all; alter table ucg.evidence disable trigger all; update ucg.evidence set project = 'website'`,
		"files":         `update ucg.evidence_files set digest = '` + fileB + `'`,
		"file removed":  `delete from ucg.evidence_files`,
		"file added":    `insert into ucg.evidence_files select tenant_id, evidence_id, 9, project, 'x' from ucg.evidence_files`,
		"self attested": `update ucg.evidence set self_attested = true`,
		"content":       `update ucg.evidence set content = 'x'`,
		"position":      `update ucg.evidence set seq = 1`,
		"ID":            `alter table ucg.evidence_files disable trigger all; alter table ucg.evidence disable trigger all; update ucg.evidence_files set evidence_id = 'x'; update ucg.evidence set id = 'x'`,
		"removed":       `delete from ucg.evidence_files; delete from ucg.evidence`,
		"added": `insert into ucg.evidence (tenant_id, id, seq, project, self_attested, content, facts, envelope)
			select tenant_id, 'e2', 1, project, self_attested, 'y', facts, envelope from ucg.evidence`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := database(t)
			o := open(t, db)
			_, _, err := o.AddEvidence(ctx, proof("e1"))
			must(t, err)
			must(t, o.Close())
			must(t, storetest.Exec(db.Admin, q))
			if _, err := start(db); !errors.Is(err, ErrCorrupt) {
				t.Error(err)
			}
		})
	}
}

func TestEvidenceStaysInTheOrganisation(t *testing.T) {
	db, a, b := two(t)
	_, _, err := a.AddEvidence(ctx, proof("e1"))
	must(t, err)
	if list, _, err := b.EvidenceOf(ctx, "payments", fileA); err != nil || len(list) != 0 {
		t.Error(idsOf(list), err)
	}
	if _, fresh, err := b.AddEvidence(ctx, proof("e1")); err != nil || !fresh {
		t.Error(fresh, err)
	}
	must(t, a.Close())
	for _, q := range []string{"update ucg.evidence set content = 'x'", "delete from ucg.evidence_files", "update ucg.evidence_files set place = 9"} {
		if err := storetest.Exec(db.Server, "begin; select set_config('ucg.tenant', 'org-a', true); "+q+"; commit"); err == nil {
			t.Error("the server's database user can:", q)
		}
	}
}

func TestEvidenceHasASizeLimit(t *testing.T) {
	o := open(t, database(t))
	large := func(id string) *Evidence {
		e := proof(id)
		e.Envelope = []byte(`{"payload":"` + strings.Repeat("a", maxBytes/10) + `"}`)
		return e
	}
	for i := range 9 {
		_, _, err := o.AddEvidence(ctx, large(fmt.Sprint(i)))
		must(t, err)
	}
	if _, _, err := o.AddEvidence(ctx, large("more")); !errors.Is(err, ErrTooMuchEvidence) && time.Now().Minute() != 0 {
		t.Error(err)
	}
	_, _, err := o.AddEvidence(ctx, proof("small"))
	must(t, err)
}

// Without the index, each look at a release would read all evidence of the project.
func TestEvidenceIsFoundWithTheIndex(t *testing.T) {
	o := open(t, database(t))
	var plan []string
	must(t, o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		if _, err := tx.Exec(ctx, "set local enable_seqscan = off"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "explain select evidence_id from evidence_files where project = 'payments' and digest = 'x'")
		if err != nil {
			return err
		}
		plan, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}))
	if text := strings.Join(plan, " "); !strings.Contains(text, "evidence_files_digest") || !strings.Contains(text, "digest = 'x'") || strings.Contains(text, "Filter") {
		t.Error(text)
	}
}

// What decides about a check: the newest by the signed time, and nothing hides it.
func TestEvidenceForACheck(t *testing.T) {
	o := open(t, database(t))
	add := func(id, key string, finished time.Time, change func(*Evidence)) {
		t.Helper()
		e := proof(id)
		e.Signers[0].Key, e.Finished, e.KeyID = key, &finished, id
		if change != nil {
			change(e)
		}
		_, _, err := o.AddEvidence(ctx, e)
		must(t, err)
	}
	add("new", "good", now, nil)
	add("old", "good", now.Add(-time.Hour), nil) // it arrives later
	add("half", "good", now.Add(-time.Hour+time.Millisecond), nil)
	add("sast", "good", now, func(e *Evidence) { e.Check = "sast" })
	add("other file", "good", now, func(e *Evidence) { e.Digests = []string{fileB} })
	add("other project", "good", now, func(e *Evidence) { e.Project = "website" })
	add("unread", "good", now, func(e *Evidence) { e.Check, e.Tool, e.Finished = "", nil, nil })
	for i := range maxDeciding + 5 {
		add(fmt.Sprint("job", i), "job", now.Add(time.Duration(i)*time.Second), nil)
	}
	got, err := o.EvidenceFor(ctx, "payments", fileA, "secrets", []string{"good", "x"})
	if err != nil || strings.Join(idsOf(got), " ") != fmt.Sprint("new half old job", maxDeciding+4) {
		t.Error(idsOf(got), err)
	}
	if b, err := o.EvidenceEnvelope(ctx, "new"); err != nil || string(b) != `{"payload":"new"}` {
		t.Error(string(b), err)
	}
	if b, err := o.EvidenceEnvelope(ctx, "gone"); err == nil {
		t.Error(string(b))
	}
	if got, err := o.EvidenceFor(ctx, "payments", fileA, "secrets", []string{"job"}); err != nil || len(got) != maxDeciding+1 || got[0].ID != fmt.Sprint("job", maxDeciding+4) || got[maxDeciding].ID != "new" {
		t.Error(idsOf(got), err)
	}
	add("signature", "good", now, func(e *Evidence) { e.Type, e.Check, e.Tool, e.Finished = evidence.SignedFile, "", nil, nil })
	add("other signature", "job", now, func(e *Evidence) { e.Type, e.Check, e.Tool, e.Finished = evidence.SignedFile, "", nil, nil })
	add("signature elsewhere", "good", now, func(e *Evidence) {
		e.Type, e.Check, e.Tool, e.Finished, e.Digests = evidence.SignedFile, "", nil, nil, []string{fileB}
	})
	add("signed image", "good", now, func(e *Evidence) { e.Type, e.Check, e.Tool, e.Finished = evidence.SignedImage, "", nil, nil })
	if got, err := o.EvidenceFor(ctx, "payments", fileA, evidence.SignedFile, []string{"good"}); err != nil || strings.Join(idsOf(got), ", ") != "signature, other signature" {
		t.Error(idsOf(got), err)
	}
	if got, err := o.EvidenceFor(ctx, "payments", fileA, "secrets", []string{}); err != nil || len(got) != 1 {
		t.Error(idsOf(got), err)
	}
	if got, err := o.EvidenceFor(ctx, "pay\x00", fileA, "secrets", []string{}); err != nil || len(got) != 0 {
		t.Error(idsOf(got), err)
	}
}
