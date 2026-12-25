//go:build unix

// Package journal is a durable, append-only, hash-chained file.
//
// Append returns only after the record has been flushed to disk. If a write or
// flush fails, the journal stops accepting records, because it can no longer
// tell what is on disk. The hash chain detects damage and simple edits. It does
// not stop an attacker who can rewrite the whole file.
package journal

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Entry is one stored record.
type Entry struct {
	Seq  uint64          `json:"seq"`
	Time time.Time       `json:"time"`
	Prev string          `json:"prev"`
	Data json.RawMessage `json:"data"`
	Hash string          `json:"hash"`
}

func (e Entry) sum() string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\n%s\n%s\n", e.Seq, e.Time.UTC().Format(time.RFC3339Nano), e.Prev)
	h.Write(e.Data)
	return hex.EncodeToString(h.Sum(nil))
}

// Next builds the entry that follows the entry with this number and hash.
func Next(seq uint64, head string, now time.Time, data []byte) Entry {
	e := Entry{Seq: seq + 1, Time: now, Prev: head, Data: data}
	e.Hash = e.sum()
	return e
}

// Intact reports whether the entry still has the content that was hashed.
func (e Entry) Intact() bool { return e.Hash == e.sum() }

// Follows reports whether the entry is intact and comes directly after the entry
// with this number and hash.
func (e Entry) Follows(seq uint64, head string) bool {
	return e.Seq == seq+1 && e.Prev == head && e.Intact()
}

// Journal is safe for concurrent use. Only one process can open a file at a time.
type Journal struct {
	mu   sync.Mutex
	f    *os.File
	off  int64
	seq  uint64
	head string
	fail error
}

var (
	ErrCorrupt = errors.New("journal is damaged or was edited")
	ErrLocked  = errors.New("journal is in use by another process")
)

// Open reads and checks an existing journal, or creates one. Replay is called for each entry.
func Open(path string, replay func(Entry) error) (*Journal, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	j := &Journal{f: f}
	if err := j.load(path, replay); err != nil {
		f.Close()
		return nil, err
	}
	return j, nil
}

func (j *Journal) load(path string, replay func(Entry) error) error {
	if err := syscall.Flock(int(j.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("%w: %s", ErrLocked, path)
	}
	// Another process may have put a new file here before this one got the lock.
	mine, err := j.f.Stat()
	if err != nil {
		return err
	}
	if now, err := os.Stat(path); err != nil || !os.SameFile(mine, now) {
		return fmt.Errorf("%w: %s was replaced just now; try again", ErrLocked, path)
	}
	// Make the file name itself durable.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	dir.Close()
	if err != nil {
		return err
	}
	r := bufio.NewReader(j.f)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			if len(line) > 0 {
				// A last line without newline was never confirmed to the caller: the
				// process stopped while writing it. Nothing was done because of it.
				if err := j.f.Truncate(j.off); err != nil {
					return err
				}
				return j.f.Sync()
			}
			return nil
		}
		if err != nil {
			return err
		}
		var e Entry
		if err := json.Unmarshal(bytes.TrimSpace(line), &e); err != nil {
			return fmt.Errorf("%w: entry %d of %s", ErrCorrupt, j.seq+1, path)
		}
		if !e.Follows(j.seq, j.head) {
			return fmt.Errorf("%w: entry %d of %s", ErrCorrupt, j.seq+1, path)
		}
		if err := replay(e); err != nil {
			return fmt.Errorf("entry %d of %s: %w", e.Seq, path, err)
		}
		j.seq, j.head, j.off = e.Seq, e.Hash, j.off+int64(len(line))
	}
}

// Append stores v and returns once it is on disk.
func (j *Journal) Append(v any) (Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.fail != nil {
		return Entry{}, fmt.Errorf("journal stopped after an earlier error: %w", j.fail)
	}
	data, err := json.Marshal(v)
	if err != nil {
		return Entry{}, err
	}
	e := Next(j.seq, j.head, time.Now().UTC(), data)
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')
	if _, err := j.f.WriteAt(line, j.off); err != nil {
		j.fail = err
		return Entry{}, err
	}
	if err := j.f.Sync(); err != nil {
		j.fail = err
		return Entry{}, err
	}
	j.seq, j.head, j.off = e.Seq, e.Hash, j.off+int64(len(line))
	return e, nil
}

// Close releases the file.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.fail == nil {
		j.fail = os.ErrClosed
	}
	return j.f.Close()
}
