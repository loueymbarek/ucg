package evidence

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"guardian/internal/policyfile"
)

const (
	bundleType  = "application/vnd.dev.sigstore.bundle" // and its version
	bundleThree = bundleType + ".v0.3+json"
	sha2        = "SHA2_256"
)

// bundle is a Sigstore bundle, or only a DSSE envelope. Its certificates, log entries and hints are not read:
// UCG believes keys of its policy and nothing from the public Sigstore (FR-084).
type bundle struct {
	MediaType string         `json:"mediaType"`
	DSSE      *envelope      `json:"dsseEnvelope"`
	File      *fileSignature `json:"messageSignature"`
	envelope
}

// fileSignature is what "cosign sign-blob" writes: the signature of the digest of a file.
type fileSignature struct {
	Digest struct {
		Algorithm string `json:"algorithm"`
		Digest    string `json:"digest"`
	} `json:"messageDigest"`
	Signature string `json:"signature"`
}

// signature is the kind of check that this can prove, when it is a Cosign signature.
func (e Evidence) signature() string {
	return map[string]string{SignedFile: policyfile.CosignFile, SignedImage: policyfile.CosignImage}[e.Type]
}

// open returns the envelope, which is empty for the signature of a file.
func (b *bundle) open() (env envelope, err error) {
	switch {
	case b.MediaType == "" && b.DSSE == nil && b.File == nil:
		return b.envelope, nil
	case !strings.HasPrefix(b.MediaType, bundleType):
		return env, invalid("it is not a DSSE envelope and not a Sigstore bundle (cosign writes one with --bundle; cosign 2 also needs --new-bundle-format)")
	case b.Payload != "" || (b.DSSE == nil) == (b.File == nil):
		return env, invalid("a Sigstore bundle must have one dsseEnvelope or one messageSignature")
	case b.DSSE != nil:
		return *b.DSSE, nil
	}
	return env, nil
}

// read checks the signature of a file. ECDSA signs the digest, so UCG does not need the file. Ed25519 would need it.
func (f *fileSignature) read(p *policyfile.Policy, project string) (Evidence, error) {
	digest, err := decode(f.Digest.Digest)
	if err != nil || f.Digest.Algorithm != sha2 || len(digest) != 32 {
		return Evidence{}, invalid("the signature of a file needs its SHA2_256 digest")
	}
	sig, err := decode(f.Signature)
	if err != nil {
		return Evidence{}, invalid("a signature is not base64")
	}
	found := map[string]string{}
	for name, k := range p.EvidenceKeys {
		if key, ok := k.Key.(*ecdsa.PublicKey); ok && p.Signs(k, project, policyfile.CosignFile) && ecdsa.VerifyASN1(key, digest, sig) {
			found[name] = base64.StdEncoding.EncodeToString(sig)
		}
	}
	if len(found) == 0 {
		return Evidence{}, ErrUntrusted
	}
	e := Evidence{Type: SignedFile, Digests: []string{"sha256:" + hex.EncodeToString(digest)}}
	e.signedBy(p, found, []byte("cosign signature of the file "+e.Digests[0]))
	kept := fileSignature{Digest: f.Digest, Signature: base64.StdEncoding.EncodeToString(sig)}
	kept.Digest.Digest = base64.StdEncoding.EncodeToString(digest)
	e.Envelope, err = json.Marshal(map[string]any{"mediaType": bundleThree, "messageSignature": kept})
	return e, err
}

// signatureOf says whether somebody that the policy believes signed the file. One good signature is enough, and it
// does not get old: who does not believe a key any more takes it out of the policy.
func signatureOf(p *policyfile.Policy, a About, check string, c policyfile.RequiredCheck, list []Evidence) (state, reason string, decided int) {
	state, reason, decided = Missing, NoEvidence, -1
	for i, e := range list {
		if e.signature() != c.Kind || !slices.Contains(e.Digests, a.Digest) {
			continue
		}
		problem := KeyGone
		for _, s := range e.Signers {
			k := p.EvidenceKeys[s.Name]
			if k.ID != s.Key || !k.MaySign(a.Project, check) {
				continue
			}
			if c.SelfAttested || !e.SelfAttested && k.Signer == policyfile.SignerIndependent {
				return Verified, "", i
			}
			problem = SelfAttested
		}
		if state == Missing || problem == SelfAttested && reason == KeyGone {
			state, reason, decided = Untrusted, problem, i
		}
	}
	return state, reason, decided
}
