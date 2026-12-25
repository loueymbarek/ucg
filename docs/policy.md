# The policy

UCG decides with [OPA](https://www.openpolicyagent.org). There are two parts:

- **The rules** are written in Rego and built into the server: `internal/policy/release.rego`.
- **Your settings** are in `policy.json`: environments, projects, levels and modes. You sign them, and the
  server uses only the signed file, `organisations/<name>/policy.signed.json`.

```json
{"environments": {
  "production": {"gateway": "gateway-1", "projects": ["payments"], "min_level": 2, "mode": "enforce"}
}}
```

## Change and sign a policy

Do this on the machine that keeps the policy key, not on the server:

```sh
ucg-server policy sign -policy policy.json -key policy-signing.key -organisation my-company \
  -out policy.signed.json -days 90
```

The command refuses mistakes, such as an unknown field or the same setting twice, and shows who may deploy
where. Read that. Then copy the signed file to the server and restart the server.

| The policy is | What happens |
|---|---|
| missing, unsigned, changed, for another organisation, or signed with another key | the organisation is refused with 503, and the log says `POLICY REFUSED`. The others continue |
| older than one that was already used | the same. To go back, sign the old content again |
| expired | new releases are denied with `POLICY_EXPIRED`, and there are no new grants. Gateways can still report results |

A policy is valid for 90 days, or up to 366 with `-days`. The log warns from 14 days before the end.

## The policy key

`init` and `organisation init` make one for each organisation, next to the CA key. The server gets only
`policy-signing.pub`. **Never copy `policy-signing.key` to the server, a gateway or a CI job.** To replace it, run
`ucg-server policy key -out <new folder>`, copy the new `.pub` file to the server, sign the policy again and
restart. The audit record shows which key signed each policy.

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

- A release that was allowed before a restart with a stricter policy can still be deployed, for up to
  about 20 minutes: 10 until a gateway collects it, and 10 while its grant is valid. The audit record names the old policy version.
- An error, no answer, an incomplete answer or more than one second means "denied".
- The rules cannot use the network, the clock, random numbers or the server's environment.
- A grant never lives longer than its policy. The gateway accepts it for 60 seconds more, because clocks differ.
- After an upgrade that changes the built-in rules, the policy version is different, and the signed file stays valid.
- Someone who can change every file on the server can also replace the public key. The audit record then
  shows another key, but nothing stops it. The signature also does not say which person signed.

## From a version before task 1.6

1. For each organisation, run `ucg-server policy key -out <folder>` on another machine.
2. Move `policy.json` from the server to that folder, and sign it.
3. Copy `policy-signing.pub` and `policy.signed.json` to `organisations/<name>/` on the server.
4. Start the new version. There is no database step.
