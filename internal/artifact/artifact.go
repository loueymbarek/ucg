// Package artifact parses references that name one exact artifact by digest.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Kind says where an artifact lives.
type Kind string

const (
	KindFile  Kind = "file"  // file:<path>@sha256:<hex>
	KindImage Kind = "image" // <registry>/<name>@sha256:<hex>
)

// Ref names one immutable artifact.
type Ref struct {
	Kind   Kind
	Name   string // path or image name, without digest
	Digest string // sha256:<hex>
}

var (
	digestRE = regexp.MustCompile(`\Asha256:[a-f0-9]{64}\z`)
	fileRE   = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*\z`)
	imageRE  = regexp.MustCompile(`\A(?:[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?/)?[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*\z`)
)

// ErrNotPinned is returned for references that could change meaning, such as a tag.
var ErrNotPinned = errors.New("artifact must be named by digest only, for example registry.example.tn/app@sha256:<64 hex characters>; tags are not accepted")

// Parse reads a reference. Anything that is not pinned by a sha256 digest is refused.
func Parse(s string) (Ref, error) {
	if len(s) > 512 {
		return Ref{}, errors.New("artifact reference is too long")
	}
	name, digest, ok := strings.Cut(s, "@")
	if !ok || !digestRE.MatchString(digest) {
		return Ref{}, ErrNotPinned
	}
	if path, isFile := strings.CutPrefix(name, "file:"); isFile {
		if !fileRE.MatchString(path) {
			return Ref{}, fmt.Errorf("invalid artifact file name %q", path)
		}
		return Ref{KindFile, path, digest}, nil
	}
	if !imageRE.MatchString(name) {
		if strings.Contains(name[strings.LastIndex(name, "/")+1:], ":") {
			return Ref{}, ErrNotPinned
		}
		return Ref{}, fmt.Errorf("invalid image name %q", name)
	}
	return Ref{KindImage, name, digest}, nil
}

func (r Ref) String() string {
	if r.Kind == KindFile {
		return "file:" + r.Name + "@" + r.Digest
	}
	return r.Name + "@" + r.Digest
}

// CopyAndHash copies src to dst and returns the digest of the bytes that were copied.
func CopyAndHash(dst io.Writer, src io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, h), src); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// HashFile returns the digest of a local file.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return CopyAndHash(io.Discard, f)
}
