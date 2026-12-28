//go:build unix

package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"guardian/internal/ids"
	"guardian/internal/policyfile"
)

// PipelineKey identifies one pipeline of one organisation without OIDC. It gives level L1.
type PipelineKey struct {
	Organisation string    `json:"organisation"`
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Project      string    `json:"project"`
	Hash         string    `json:"sha256"` // the key itself is never stored
	Expires      time.Time `json:"expires"`
	Created      time.Time `json:"created,omitzero"`
	CreatedBy    string    `json:"created_by,omitempty"` // the user of the computer, a claim
	Revoked      bool      `json:"revoked,omitempty"`
	RevokedAt    time.Time `json:"revoked_at,omitzero"`
	RevokedBy    string    `json:"revoked_by,omitempty"`
}

// KeyFile stores pipeline keys. It is read on every request, so revoking a key
// takes effect at once.
type KeyFile struct{ Path string }

const keyPrefix = "ucgk_"

func (k KeyFile) load() ([]PipelineKey, error) {
	b, err := os.ReadFile(k.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []PipelineKey
	return out, json.Unmarshal(b, &out)
}

// update changes the file atomically, under a lock, so that two commands cannot
// overwrite each other's change.
func (k KeyFile) update(change func([]PipelineKey) ([]PipelineKey, error)) error {
	lock, err := os.OpenFile(k.Path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	keys, err := k.load()
	if err != nil {
		return err
	}
	if keys, err = change(keys); err != nil {
		return err
	}
	b, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(k.Path), ".keys-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), k.Path)
}

// person is the user of the computer that runs the command.
// ComputerUser is the user who runs this program. That is a claim, not a proof.
func ComputerUser() string {
	u, err := user.Current()
	if err != nil {
		return fmt.Sprint("user number ", os.Getuid())
	}
	return u.Username
}

// Create makes a key and returns it. It can never be shown again.
func (k KeyFile) Create(organisation, project, name string, life time.Duration) (string, PipelineKey, error) {
	if !ids.ValidName(organisation) || !ids.ValidName(project) || !ids.ValidName(name) {
		return "", PipelineKey{}, errors.New("organisation, project and name must use lower-case letters, digits and hyphens")
	}
	if life <= 0 || life > 366*24*time.Hour {
		return "", PipelineKey{}, errors.New("a key must expire within one year")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", PipelineKey{}, err
	}
	id := ids.New("")[:12]
	token := keyPrefix + id + "_" + hex.EncodeToString(secret)
	sum := sha256.Sum256([]byte(token))
	pk := PipelineKey{Organisation: organisation, ID: id, Name: name, Project: project, Hash: hex.EncodeToString(sum[:]), Expires: time.Now().Add(life).UTC().Truncate(time.Second),
		Created: time.Now().UTC().Truncate(time.Second), CreatedBy: ComputerUser()}
	return token, pk, k.update(func(l []PipelineKey) ([]PipelineKey, error) { return append(l, pk), nil })
}

// Revoke disables a key.
func (k KeyFile) Revoke(id string) error {
	return k.update(func(l []PipelineKey) ([]PipelineKey, error) {
		for i := range l {
			if l[i].ID == id {
				if !l[i].Revoked {
					l[i].Revoked, l[i].RevokedAt, l[i].RevokedBy = true, time.Now().UTC().Truncate(time.Second), ComputerUser()
				}
				return l, nil
			}
		}
		return nil, fmt.Errorf("no key with id %s", id)
	})
}

// Check returns the key that token belongs to, if it is valid now. A key without
// an organisation was made before task 1.3 and is not valid.
func (k KeyFile) Check(token string, now time.Time) (PipelineKey, bool, error) {
	id, _, ok := strings.Cut(strings.TrimPrefix(token, keyPrefix), "_")
	if !ok || !strings.HasPrefix(token, keyPrefix) || strings.HasPrefix(id, policyfile.PipelinePrefix) { // that is the name of an identity
		return PipelineKey{}, false, nil
	}
	l, err := k.load()
	if err != nil {
		return PipelineKey{}, false, err
	}
	sum := sha256.Sum256([]byte(token))
	got := hex.EncodeToString(sum[:])
	for _, pk := range l {
		if pk.ID == id && subtle.ConstantTimeCompare([]byte(pk.Hash), []byte(got)) == 1 {
			return pk, pk.Organisation != "" && !pk.Revoked && now.Before(pk.Expires), nil
		}
	}
	return PipelineKey{}, false, nil
}
