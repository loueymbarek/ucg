# The policy

UCG decides with [OPA](https://www.openpolicyagent.org). There are two parts:

- **The rules** are written in Rego and built into the server: `internal/policyfile/release.rego`.
- **Your settings** are in `policy.json`: environments, projects, levels and modes. You sign them, and the
  server uses only the signed file, `organisations/<name>/policy.signed.json`.

```json
{"environments": {
  "production": {"gateway": "gateway-1", "projects": ["payments"], "min_level": 2, "mode": "enforce"}
}}
```

## Modes: watch first, block later

The mode says what happens to a release whose level is too low, or that needs [approvals](approvals.md):

| Mode | The release | Who sees the problem |
|---|---|---|
| `observe` | is allowed | the audit record, the release and the server's log. `ucg` shows nothing in the job log |
| `warn` | is allowed | also the job log: `WARNING: enforce mode would block this release` |
| `canary` | is blocked, or waits for approvals, for the projects in `canary`, and is allowed for the others | as in `warn` |
| `enforce` | is blocked, or waits for approvals | everybody |

```json
"production": {"gateway": "gateway-1", "projects": ["payments", "website"], "min_level": 2,
               "mode": "canary", "canary": ["website"]}
```

Start with `observe`, look for `allowed only by` in the audit record, and go one step further when nothing surprising is left. A mode only
relaxes the level and the approvals: an unknown environment, or a project that is not listed, is blocked in every mode.
**Until the mode is `enforce`, a stolen key can still deploy to the projects that are not blocked.**

`ci_systems` and `pipelines` say which pipelines can prove who they are: [identity.md](identity.md).

## Change and sign a policy

Do this on the machine that keeps the policy key, not on the server:

```sh
ucg-server policy sign -policy policy.json -key policy-signing.key -organisation my-company \
  -out policy.signed.json -days 90
```

The command refuses mistakes, such as an unknown field or the same setting twice, and shows who may deploy
where. Read that. Then copy the signed file to the server and restart the server. The gateways need no copy:
the server sends them the signed file together with the grants.

| The policy is | What happens |
|---|---|
| missing, unsigned, changed, for another organisation, or signed with another key | the organisation is refused with 503, and the log says `POLICY REFUSED`. The others continue |
| older than one that was already used | the same. See "going back" below |
| expired | new releases are denied with `POLICY_EXPIRED`, and there are no new grants. Gateways can still report results |

`checks` in an environment lists the security checks that a release needs, and `evidence_keys` the keys of scanners that UCG believes: see [evidence.md](evidence.md).

## Policy history, and going back

The audit record keeps every signed policy that the server used:

```sh
ucg-server policy history -config server.json                            # when, version, key
ucg-server policy show -config server.json -version sha256:...           # the text
ucg-server policy show -config server.json -version sha256:... -out old.signed.json
```

To go back, copy `old.signed.json` to the machine with the policy key, and sign it again:

```sh
ucg-server policy sign -again old.signed.json -key policy-signing.key -organisation my-company -out policy.signed.json
```

**Use `-again`, not `-policy`:** the command then checks first that this key signed the old policy. Then it shows what the policy allows: **read that**. Copy the new file
to the server and restart it. The old file itself is always refused. After a change of the policy key, add
`-old-key` with your own copy of the old `policy-signing.pub`, not with one from the server. The text that `policy show` prints is for reading: its
signature is not checked. Policies from before task 2.2 are in the history without their text.

A policy is valid for 90 days, or up to 366 with `-days`. The log warns from 14 days before the end.

## The policy key

`init` and `organisation init` make one for each organisation, next to the CA key. The server gets only
`policy-signing.pub`, and so does each gateway. **Never copy `policy-signing.key` to the server, a gateway or a CI job.**

To replace it, run `ucg-server policy key -out <new folder>` and sign the policy again. Stop the gateways of the
organisation, copy the new `.pub` file to the server and to each gateway, and restart all of them. A gateway with
the old key refuses every release. The audit record shows which key signed each policy.

## What the gateway checks

The gateway does not believe the server. Before it deploys, it checks with its own copy of `policy-signing.pub`:

- the signature, the organisation and the end date of the policy;
- that the policy is not older than one it used before. It remembers that in its ledger, also in a new epoch;
- that the grant names exactly this policy version;
- that the policy gives this environment to this gateway, lists the project, and accepts the level.

Otherwise nothing is deployed, the release fails, and the reason is in the release and the audit record.

After a lost, empty or damaged ledger, or after a restore from a backup, the gateway may know only an older policy, or
none. The log or `new-epoch` warns when it knows none. Then sign the policy again: the gateway learns the new one with the next grant.

The gateway also refuses a level above L1 for a registered key, or for a project without a pipeline in the policy.

What stays: the gateway believes the server that the identity token was checked, and that people approved. A server that an attacker
controls can also hide a new policy until the old one expires, or until the gateway gets a grant with the new one.

## The decision

| Field | Meaning |
|---|---|
| `allow` | true or false |
| `reasons` | why not, for people. The text can change |
| `reason_codes` | the same reasons for programs. These do not change |
| `would_deny` | true when only the mode allowed it, and enforce mode would deny it or wait for approvals |
| `mode`, `min_level` | the mode of the environment and the level that it needs. Left out for an unknown environment |
| `obligations` | what must also be done: `HUMAN_APPROVAL`, or left out |
| `checks` | the state of each required check, why, and the ID of the evidence that decided it |
| `approvals`, `approval_minutes` | how many people must approve, and how long the release waits. Left out when nobody must |
| `policy_version` | hash of the rules and your settings together |

| Code | Meaning |
|---|---|
| `ENVIRONMENT_UNKNOWN` | the environment is not in `policy.json` |
| `PROJECT_NOT_ALLOWED` | the project is not listed for this environment |
| `LEVEL_TOO_LOW` | the pipeline proved less than the environment needs |
| `CHECK_NOT_VERIFIED` | a required check is not good. The reason has its state ([evidence.md](evidence.md)). Once for each check |
| `APPROVAL_MISSING` | people should approve this, but the mode does not wait for them |
| `POLICY_EXPIRED` | the policy is too old and must be signed again |
| `POLICY_ERROR` | the rules could not be evaluated. Look for `POLICY ERROR` in the server's log |

`reasons` and `reason_codes` are left out when there is no reason.

## Safety

- After a change of the policy, releases that were allowed before and are not deployed yet are refused by the
  gateway. Ask for them again. Signing the same content again changes nothing.
- An error, no answer, an incomplete answer or more than one second means "denied".
- The rules cannot use the network, the clock, random numbers or the server's environment.
- A grant never lives longer than its policy. The gateway accepts it for 60 seconds more, because clocks differ.
- After an upgrade that changes the built-in rules, the policy version is different, and the signed file stays valid.
  Upgrade the server and its gateways together: with different rules the gateway refuses.
- Someone who can change every file on the server can also replace the public key. The audit record then
  shows another key, but nothing stops it. The signature also does not say which person signed.

## From a version before task 1.6

1. For each organisation, run `ucg-server policy key -out <folder>` on another machine.
2. Move `policy.json` from the server to that folder, and sign it.
3. Copy `policy-signing.pub` and `policy.signed.json` to `organisations/<name>/` on the server.
4. Start the new version. There is no database step.

## From a version before task 1.9c

1. Stop the gateways and the server, and install the new version on all of them.
2. Copy `policy-signing.pub` from the folder with the policy key, on the administrator's machine, to the folder of each gateway of
   that organisation. Do not take it from the server: the gateway must not depend on it.
3. Add `"policy_key": "policy-signing.pub"` to each `gateway.json`.
4. Start the server, then the gateways. There is no database step.

To go back to the older version, remove `"policy_key"` from `gateway.json`, and run the older `ucg-gateway new-epoch`: it
cannot read the new entry in the ledger. The older version forgets the newest policy, so sign the policy again when you
upgrade the next time.
