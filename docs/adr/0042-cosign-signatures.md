# ADR-0042: Cosign signatures

Date: 2 January 2027. Status: accepted by the owner (task 3.3: no new package, the company's own key only).

An environment can need a Cosign signature of the file itself (FR-084): a check with `"kind": "cosign_file"` or `"cosign_image"`. It has the states of [ADR-0041](0041-required-checks.md),
and the server and the gateway both check it.

**No new package.** UCG reads the Sigstore bundle with the cryptography of Go. The format was tested with files that the real Cosign 2.6.6 and 3.1.7 made; they are in `internal/evidence/testdata/cosign`.

**Only keys of the signed policy.** UCG never asks the public Sigstore, and does not read the certificates and log entries in a bundle. So a signature without a key ("keyless") is refused.
A private certificate authority for signing is not supported. The owner can decide that later; it needs the Sigstore package.

**Two forms.** An image: a statement with the digest of the image, as Cosign 3 makes it. A file: the signature of its SHA-256 digest, so UCG does not need the file. This second form works with ECDSA P-256, the
normal kind of a Cosign key. With Ed25519 the whole file would be needed, so such a policy does not load.

**The pipeline brings the signature** with `ucg evidence send`. UCG does not read it from the registry.

**A signature has no time, commit or run.** It says one thing: this key signed exactly this file. So it does not get old. Who does not believe a key any more takes it out of the policy.

**A key in the build job proves little.** An attacker in the job can sign, too. Such a signature is `SELF_ATTESTED` and does not count, unless the policy says `self_attested`. A signature that arrived while
the policy said `build_job` stays so. When the key moves out of the job, make a new key: the old one may be known, and the gateway sees only the policy of now.

**One key for one kind.** The policy does not load when a key may sign two kinds of checks: files, images, or results. A check that no environment needs counts as a result. Who can make a tool sign any file could write a file that looks,
to the signature, like the signature of an image or a result. The attack test showed it. **UCG cannot see what else you sign with a key:** never use the key for images with `cosign sign-blob`.

**A digest without a file.** Anybody can calculate a number and an ECDSA signature that fit a public key, but not a file with that digest. UCG would keep it as a signature of that digest, and nothing can be deployed with it.
