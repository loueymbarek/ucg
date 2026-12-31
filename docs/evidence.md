# Signed evidence

A scanner checks a file and signs the result. UCG checks the signature and keeps the result with the release. **Evidence does not block a release yet**;
that comes with task 3.2.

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

`status` is `passed`, `failed`, `skipped` or `incomplete`. `send` uses `UCG_SERVER`, `UCG_CA` and `UCG_TOKEN` or `UCG_KEY`, as `ucg release request` does. The build job can send
the file: it cannot change it. `sign` needs no server.

Another tool can make the same: an in-toto statement (version 1 or 0.1) with the `predicateType` `urn:ucg:check-result:v1`, in a DSSE envelope.

## 4. What people see

Open a release (`GET /api/v1/release-requests/<id>`): `evidence` lists what is known about its file. An empty `problems` is good.

| Problem | Meaning |
|---|---|
| `SELF_ATTESTED` | only the build job signed it |
| `KEY_NOT_VALID` | the policy does not have this key any more, for this project or check. Also for every key when the policy has expired |
| `OTHER_COMMIT`, `OTHER_RUN` | it is about the same file, but from another commit or run |
| `COMMIT_UNKNOWN`, `RUN_UNKNOWN` | the evidence or the release does not say it |
| `TYPE_NOT_READ` | the signature is good, but UCG cannot read this kind of evidence yet |

`problems` does not say that the check passed: look at `status`, too. The audit record has a line "evidence received" for each one.

## When it is refused

| Code | Meaning |
|---|---|
| `EVIDENCE_NOT_TRUSTED` (403) | no key of the policy signed it for this project and check, or it was changed |
| `INVALID_EVIDENCE` (400) | the format is wrong, or it says something impossible. The message says what |
| `POLICY_EXPIRED` (403) | sign the policy again |
| `TOO_LARGE` (413) | more than 1.5 MiB. A statement of more than 1 MiB is `INVALID_EVIDENCE` |
| `TOO_MUCH_EVIDENCE` (429) | this pipeline or key already sent 100 pieces, or 20 MiB, in this hour |

If a key was stolen, remove it from the policy, sign, and start the server again. More in [ADR-0040](adr/0040-signed-evidence.md).
