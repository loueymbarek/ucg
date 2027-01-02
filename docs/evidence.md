# Signed evidence

A scanner checks a file and signs the result. UCG checks the signature and keeps the result. The policy can say that a release needs it (section 4).

## 1. Make a key

On the machine of the scanner, not in the build job:

```sh
openssl genpkey -algorithm ed25519 -out scanner.key
openssl pkey -in scanner.key -pubout -out scanner.pub
```

`scanner.key` stays there. Never put it in the project. A key pair of cosign (ECDSA P-256) works too: UCG needs only its public part.

## 2. Tell the policy

Add the public key to `policy.json`, and sign the policy again ([policy.md](policy.md)):

```json
"evidence_keys": {
  "scanner": {
    "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "signer": "independent",
    "projects": ["payments"],
    "checks": ["secrets"]
  }
}
```

`jq -Rs . scanner.pub` writes the key as JSON text.

| `signer` | When |
|---|---|
| `independent` | the build job cannot use the key: another machine, or a job that the project cannot change |
| `build_job` | the build job has the key. An attacker in the job can then sign lies, so UCG marks this evidence as **self-attested** |

UCG cannot see where a key is. If you write `independent` for a key of the build job, the mark is missing.

## 3. Sign and send

After the check, with the digest of the file (`ucg digest <file>`):

```sh
ucg evidence sign -key scanner.key -check secrets -tool gitleaks -tool-version 8.30.1 -status passed \
  -artifact file:app.tar@sha256:... -commit "$CI_COMMIT_SHA" -run "$CI_PIPELINE_ID" -report report.json -out evidence.json
ucg evidence send -project payments evidence.json
```

Better: let UCG read the report of the scanner. Then nobody types the status:

```sh
rm -f report.sarif   # an old report must not count
gitleaks dir . --exit-code 0 -f sarif -r report.sarif &&
ucg evidence sign -key scanner.key -check secrets -sarif report.sarif -tool-version 8.30.1 -artifact file:app.tar@sha256:... -out evidence.json

npm sbom --sbom-format cyclonedx > sbom.json
ucg evidence sign -key scanner.key -check sbom -sbom sbom.json -tool npm -artifact file:app.tar@sha256:... -out evidence.json -parts-out parts.json
```

| Option | Meaning |
|---|---|
| `-sarif` | results in SARIF 2.1.0. `failed` when there is a finding, `incomplete` when the tool says that it did not finish well |
| `-fail-from` | with `-sarif`: `note` (normal, every finding), `warning` or `error` |
| `-sbom` | a list of parts in CycloneDX or SPDX (JSON). `incomplete` when its tool says so, or when it is empty |
| `-parts-out` | with `-sbom`: also writes the signed list itself. Send it like the other file |
| `-declared` | with `-sbom`: the list that the project declares. See below |
| `-allow` | with `-declared`: a part that may be there without being declared. Can be used more than once |
| `-tool`, `-tool-version` | win over what the file says. Some tools write a wrong version |

Many scanners do not write how they finished. So sign only when the scanner itself ended without an error, as with `&&` here. More in [ADR-0043](adr/0043-reports.md). Without a report, `status` is `passed`, `failed`, `skipped` or `incomplete`. `send` uses `UCG_SERVER`, `UCG_CA` and `UCG_TOKEN` or `UCG_KEY`, as `ucg release request` does. The build job can send
the file: it cannot change it. `sign` needs no server.

Another tool can make the same: an in-toto statement (version 1 or 0.1) with the `predicateType` `urn:ucg:check-result:v1`, in a DSSE envelope.

### Is there a library that nobody declared?

Make one list of the source code and one of the finished file. Example for Go:

```sh
source=$(mktemp -d) && cp go.mod go.sum "$source" &&   # a new folder: an old list must not count
syft scan "dir:$source" -q -o cyclonedx-json > declared.json &&
syft scan file:app -q -o cyclonedx-json > found.json &&
ucg evidence sign -key scanner.key -check dependencies -sbom found.json -declared declared.json -tool-version 1.0.0 \
  -allow pkg:golang/example.com/app -allow pkg:golang/stdlib -artifact file:app@sha256:... -out evidence.json
```

Write your version of syft after `-tool-version`. Every other library, or another version, makes the check `failed`, and the command names it. For Node.js, add `--select-catalogers +javascript-package-cataloger` to the second syft command.

| Language | Works |
|---|---|
| Node.js, Python, Java (Maven), Go | yes |
| Rust | when `cargo auditable` built the program |
| C, C++ | no: no scanner sees the libraries in the program, so the result is `incomplete` |

Commands and limits for each language: [ADR-0044](adr/0044-dependencies.md).

## 4. Require it

In `policy.json`, inside an environment:

```json
"checks": {
  "secrets": { "tool": "gitleaks", "versions": ["8.30.1"], "max_age_hours": 24 }
}
```

| Setting | Meaning |
|---|---|
| `tool` | the tool that must have made the result |
| `versions` | its allowed versions. Without this, every version |
| `max_age_hours` | how old the result can be, 1 to 720. Normal: 24 |
| `not_for` | projects of this environment that do not need the check |
| `other_run` | `true`: a result of another run is enough, for the same file and commit |
| `self_attested` | `true`: a key of the build job is enough. Weaker: an attacker in the job can then sign lies |

Send the evidence first, then ask for the release. In enforce mode, every state except the first two means **no release**:

| State | Meaning |
|---|---|
| `VERIFIED` | the newest result passed, and everything fits |
| `NOT_APPLICABLE` | the project is in `not_for` |
| `FAILED` | the newest result says "failed", also when another run made it |
| `MISSING` | there is no signed result for this file |
| `INCOMPLETE` | skipped, not finished, too old, or it does not say its commit or run |
| `UNTRUSTED` | wrong key, tool, commit or run, or only the build job signed it |

The answer has the reason, for example `the check "secrets" is INCOMPLETE (TOO_OLD)`. UCG looks again before the grant, and the gateway checks the signatures again itself. In the modes
observe and warn the release goes on, and UCG says what is wrong. More in [ADR-0041](adr/0041-required-checks.md).

**Limit:** if the scanner found something and nobody sends that result, UCG does not know it. Let the scanner send its results itself, not the build job.

A check result or a signature of more than 16 KiB that was saved before task 3.3 must be made and sent again.

### A Cosign signature of the file

Cosign says who made the file, with your own key. First make the key, where the build job cannot use it: `cosign generate-key-pair`. Add `cosign.pub` to `evidence_keys` with a check name of its own, and require it:

```json
"checks": {
  "signature": { "kind": "cosign_file" }
}
```

For a container image, write `cosign_image`. A key for files must be ECDSA P-256, as Cosign makes it.
Only `not_for` and `self_attested` can be added here. Use one key for files, another for images, and another for the results of scanners. Then sign with Cosign 3 without the public Sigstore, and send the bundle:

```sh
echo '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}' > signing.json
cosign sign-blob --yes --key cosign.key --signing-config signing.json --bundle app.sigstore.json app.tar   # a file
cosign sign --yes --key cosign.key --signing-config signing.json --bundle app.sigstore.json <image>@sha256:...   # or an image
ucg evidence send -project payments app.sigstore.json
```

With Cosign 2.6, a file works with `--tlog-upload=false --new-bundle-format --bundle app.sigstore.json`. For an image, use Cosign 3.

The states are `VERIFIED`, `NOT_APPLICABLE`, `MISSING` (nobody signed this file) and `UNTRUSTED` (only the build job signed it, or the key is not valid any more). A signature does not get old.
To stop believing a key, remove it from the policy. More in [ADR-0042](adr/0042-cosign-signatures.md).

## 5. What people see

Open a release (`GET /api/v1/release-requests/<id>`): `evidence` lists what is known about its file. An empty `problems` is good.

| Problem | Meaning |
|---|---|
| `SELF_ATTESTED` | only the build job signed it |
| `KEY_NOT_VALID` | the policy does not have this key any more, for this project or check. For a Cosign signature also: no environment needs one of this key. Also for every key when the policy has expired |
| `OTHER_COMMIT`, `OTHER_RUN` | it is about the same file, but from another commit or run |
| `COMMIT_UNKNOWN`, `RUN_UNKNOWN` | the evidence or the release does not say it |
| `PARTS_INCOMPLETE` | the list of parts is empty, or its tool says that it is not complete |
| `TYPE_NOT_READ` | the signature is good, but UCG cannot read this kind of evidence yet |

`problems` does not say that the check passed: look at `status`, too. The audit record has a line "evidence received" for each one.

## When it is refused

| Code | Meaning |
|---|---|
| `EVIDENCE_NOT_TRUSTED` (403) | no key of the policy signed it for this project and check, or it was changed |
| `INVALID_EVIDENCE` (400) | the format is wrong, or it says something impossible. The message says what |
| `POLICY_EXPIRED` (403) | sign the policy again |
| `TOO_LARGE` (413) | more than 1.5 MiB. A statement of more than 1 MiB, or a check result or signature of more than 16 KiB, is `INVALID_EVIDENCE` |
| `TOO_MUCH_EVIDENCE` (429) | this pipeline or key already sent 100 pieces, or 20 MiB, in this hour |

If a key was stolen, remove it from the policy, sign, and start the server again. More in [ADR-0040](adr/0040-signed-evidence.md).
