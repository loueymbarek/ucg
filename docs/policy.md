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
| older than one that was already used | the same. To go back, sign the old content again |
| expired | new releases are denied with `POLICY_EXPIRED`, and there are no new grants. Gateways can still report results |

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

What stays: the gateway believes the server that the identity token was checked. A server that an attacker
controls can also hide a new policy until the old one expires, or until the gateway gets a grant with the new one.

## The decision

| Field | Meaning |
|---|---|
| `allow` | true or false |
| `reasons` | why not, for people. The text can change |
| `reason_codes` | the same reasons for programs. These do not change |
| `would_deny` | true when observe mode allowed what enforce mode denies |
| `obligations` | what must also be done. None exist yet, so it is left out |
| `policy_version` | hash of the rules and your settings together |

| Code | Meaning |
|---|---|
| `ENVIRONMENT_UNKNOWN` | the environment is not in `policy.json` |
| `PROJECT_NOT_ALLOWED` | the project is not listed for this environment |
| `LEVEL_TOO_LOW` | the pipeline proved less than the environment needs |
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
