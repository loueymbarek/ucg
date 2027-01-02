package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"guardian/internal/evidence"
	"guardian/internal/journal"
)

const (
	maxEvidence = 100      // about one file, in one list
	maxDeciding = 200      // about one check of one file
	maxHourly   = 100      // new evidence from one pipeline or key in one hour
	maxBytes    = 20 << 20 // of all envelopes in that hour
)

// ErrTooMuchEvidence means that a pipeline reached maxHourly or maxBytes.
var ErrTooMuchEvidence = fmt.Errorf("one pipeline can send %d pieces of evidence and %d MiB in an hour", maxHourly, maxBytes>>20)

// Evidence is signed evidence that UCG checked and keeps.
type Evidence struct {
	ID       string    `json:"id"`
	Project  string    `json:"project"`
	KeyID    string    `json:"pipeline_key_id"` // who sent it; that proves nothing
	Received time.Time `json:"received"`
	evidence.Evidence
}

// evidenceChange is what the audit record says about it.
type evidenceChange struct {
	Evidence
	Hash     string `json:"content_sha256"`
	Envelope string `json:"envelope_sha256"`
	Size     int    `json:"envelope_bytes"`
}

func (e *Evidence) change() *evidenceChange {
	sum := sha256.Sum256(e.Envelope)
	return &evidenceChange{*e, e.Content, hex.EncodeToString(sum[:]), len(e.Evidence.Envelope)}
}

// withoutEnvelope reads the facts only: the envelopes can be large.
var withoutEnvelope = strings.Replace(evidenceColumns, "envelope", "'{}'::json", 1)

const evidenceColumns = `select seq, id, project, (select array_agg(digest order by place) from evidence_files f where f.tenant_id = e.tenant_id and f.evidence_id = e.id),
	self_attested, content, facts, envelope from evidence e `

type evidenceRow struct {
	seq uint64
	Evidence
}

func scanEvidence(row pgx.CollectableRow) (r evidenceRow, err error) {
	var id, project, content string
	var digests []string
	var self bool
	var facts, envelope []byte
	if err := row.Scan(&r.seq, &id, &project, &digests, &self, &content, &facts, &envelope); err != nil {
		return r, err
	}
	// The columns are for searching. They must say the same as the facts.
	if err := json.Unmarshal(facts, &r.Evidence); err != nil || r.ID != id || r.Project != project || !slices.Equal(r.Digests, digests) || r.SelfAttested != self {
		return r, fmt.Errorf("%w: evidence %s", ErrCorrupt, id)
	}
	r.Content, r.Envelope = content, envelope
	return r, nil
}

// AddEvidence saves evidence. When the same is there already, it returns that one, and fresh is false.
func (o *Organisation) AddEvidence(ctx context.Context, e *Evidence) (kept *Evidence, fresh bool, err error) {
	facts, err := json.Marshal(e)
	if err != nil {
		return nil, false, err
	}
	find := func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		rows, err := tx.Query(ctx, evidenceColumns+"where project = $1 and content = $2", e.Project, e.Content)
		if err != nil {
			return err
		}
		r, err := pgx.CollectOneRow(rows, scanEvidence)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		kept = &r.Evidence
		return err
	}
	there := errors.New("the same evidence is there already")
	err = o.change(ctx, func() (*event, error) {
		if w := o.admin.evidence(e.KeyID, stamp()); w.n >= maxHourly || w.bytes+len(e.Envelope) > maxBytes {
			return nil, ErrTooMuchEvidence
		}
		return &event{Type: "evidence", Evidence: e.change()}, nil
	}, func(ctx context.Context, tx pgx.Tx, seq uint64) error {
		tag, err := tx.Exec(ctx, `insert into evidence (tenant_id, id, seq, project, self_attested, content, facts, envelope)
			values ($1, $2, $3, $4, $5, $6, $7, $8) on conflict (tenant_id, project, content) do nothing`,
			o.id, e.ID, seq, e.Project, e.SelfAttested, e.Content, facts, e.Envelope)
		if err == nil && tag.RowsAffected() == 0 {
			return there // and the event is not saved, either
		}
		if err == nil {
			_, err = tx.Exec(ctx, "insert into evidence_files select $1, $2, n, $3, d from unnest($4::text[]) with ordinality as x(d, n)", o.id, e.ID, e.Project, e.Digests)
		}
		return err
	})
	if errors.Is(err, there) || errors.Is(err, ErrTooMuchEvidence) { // what is there can be sent again without a limit
		if found := o.tx(ctx, nil, find); !errors.Is(found, ErrNotFound) {
			return kept, false, found
		}
	}
	if err != nil {
		return nil, false, err
	}
	return e, true, nil
}

// EvidenceOf lists the evidence about a file for a project: first what somebody independent
// signed, and the newest first. more says that there is more than the list has.
func (o *Organisation) EvidenceOf(ctx context.Context, project, digest string) (list []Evidence, more bool, err error) {
	if !storable(project) {
		return nil, false, nil
	}
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		rows, err := tx.Query(ctx, withoutEnvelope+"where id in (select evidence_id from evidence_files where project = $1 and digest = $2) order by self_attested, seq desc limit $3", project, digest, maxEvidence+1)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, scanEvidence)
		for _, r := range all {
			r.Envelope = nil
			list = append(list, r.Evidence)
		}
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if len(list) > maxEvidence {
		return list[:maxEvidence], true, nil
	}
	return list, false, nil
}

// EvidenceFor lists what can decide about a check of a file, or with a type of signatures in place of the check these: the newest results, by their signed
// time, that one of these keys signed, and at least one other, which shows that somebody tried.
func (o *Organisation) EvidenceFor(ctx context.Context, project, digest, check string, keys []string) (list []Evidence, err error) {
	if !storable(project) {
		return nil, nil
	}
	field := "check"
	if strings.Contains(check, ":") { // the name of a check has none
		field = "type"
	}
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		for _, q := range []struct {
			signed string
			most   int
		}{{"", maxDeciding}, {"not", 1}} {
			rows, err := tx.Query(ctx, withoutEnvelope+`where id in (select evidence_id from evidence_files where project = $1 and digest = $2) and facts->>'`+field+`' = $3
				and `+q.signed+` exists (select 1 from json_array_elements(facts->'signers') s where s->>'key_sha256' = any($4)) order by (facts->>'finished')::timestamptz desc, seq desc limit $5`,
				project, digest, check, keys, q.most)
			if err != nil {
				return err
			}
			all, err := pgx.CollectRows(rows, scanEvidence)
			if err != nil {
				return err
			}
			for _, r := range all {
				r.Envelope = nil
				list = append(list, r.Evidence)
			}
		}
		return nil
	})
	return list, err
}

// EvidenceEnvelope returns the signed text of evidence, for a gateway.
func (o *Organisation) EvidenceEnvelope(ctx context.Context, id string) (b json.RawMessage, err error) {
	err = o.tx(ctx, nil, func(ctx context.Context, tx pgx.Tx, _ uint64) error {
		return tx.QueryRow(ctx, "select envelope from evidence where id = $1", id).Scan(&b)
	})
	return b, err
}

// evidence counts what a pipeline sent in the hour of at.
func (a *admin) evidence(key string, at time.Time) window {
	w := a.sent[key]
	if hour := at.Unix() / 3600; w.hour != hour {
		w = window{hour: hour}
	}
	return w
}

// checkEvidence compares the table with the audit events, one row after the other: the envelopes are large.
func checkEvidence(ctx context.Context, tx pgx.Tx, want map[uint64]*evidenceChange) error {
	rows, err := tx.Query(ctx, evidenceColumns)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanEvidence(rows)
		if err != nil {
			return err
		}
		if !same(want[r.seq], r.change()) {
			return fmt.Errorf("%w: evidence %s differs from the audit events", ErrCorrupt, r.ID)
		}
		delete(want, r.seq)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, w := range want {
		return fmt.Errorf("%w: evidence %s is missing", ErrCorrupt, w.ID)
	}
	return nil
}

// line is the evidence in the audit record.
func (e *evidenceChange) line(entry journal.Entry, actor string) AuditEvent {
	detail := []string{"project " + e.Project}
	if e.Type == evidence.SignedFile || e.Type == evidence.SignedImage {
		detail = append(detail, "Cosign signature")
	} else if e.Check == "" && e.Parts != nil {
		detail = append(detail, "list of parts")
	} else if e.Check == "" {
		detail = append(detail, "type "+e.Type+", which UCG does not read")
	} else {
		detail = append(detail, e.Check+" "+e.Status, "tool "+e.Tool.Name+" "+e.Tool.Version, "finished "+e.Finished.Format(time.RFC3339))
		if e.Commit != "" {
			detail = append(detail, "commit "+e.Commit)
		}
		if e.Run != "" {
			detail = append(detail, "run "+e.Run)
		}
	}
	if p := e.Parts; p != nil {
		detail = append(detail, fmt.Sprintf("%s with %d parts", p.Format, p.Count))
		if p.Incomplete != "" {
			detail = append(detail, "not complete: "+p.Incomplete)
		}
	}
	if d := e.Dependencies; d != nil {
		detail = append(detail, fmt.Sprintf("%d parts declared: %d unexpected, %d in another version, %d unknown, %d not found", d.Declared, d.Unexpected, d.OtherVersion, d.Unknown, d.NotFound))
		if len(d.Allowed) > 0 {
			detail = append(detail, "allowed without being declared: "+strings.Join(d.Allowed, " "))
		}
		if d.Incomplete != "" {
			detail = append(detail, "not complete: "+d.Incomplete)
		}
	}
	if f := e.Findings; f != nil {
		detail = append(detail, fmt.Sprintf("%d errors, %d warnings, %d notes and %d suppressed, fails from %s", f.Error, f.Warning, f.Note, f.Suppressed, f.FailFrom))
	}
	by := []string{}
	for _, s := range e.Signers {
		by = append(by, s.Name)
	}
	detail = append(detail, "signed by "+strings.Join(by, " and "))
	if e.SelfAttested {
		detail = append(detail, "only the build job signed it")
	}
	return AuditEvent{entry.Seq, entry.Time.UTC(), actor, "evidence received", "artifact " + strings.Join(e.Digests, " "), strings.Join(append(detail, "evidence "+e.ID), ", ")}
}
