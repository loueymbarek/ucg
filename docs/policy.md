# The policy

UCG decides with [OPA](https://www.openpolicyagent.org). There are two parts:

- **The rules** are written in Rego and built into the server: `internal/policy/release.rego`.
- **Your settings** are in `organisations/<name>/policy.json`: environments, projects, levels and modes.

```json
{"environments": {
  "production": {"gateway": "gateway-1", "projects": ["payments"], "min_level": 2, "mode": "enforce"}
}}
```

A mistake in this file, such as an unknown field or the same setting twice, stops the server at its start. After a change, restart it.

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
| `POLICY_ERROR` | the rules could not be evaluated. Look for `POLICY ERROR` in the server's log |

`reasons` and `reason_codes` are left out when there is no reason.

## Safety

- A release that was allowed before a restart with a stricter policy can still be deployed, for up to
  about 20 minutes: 10 until a gateway collects it, and 10 while its grant is valid. The audit record names the old policy version.
- An error, no answer, an incomplete answer or more than one second means "denied".
- The rules cannot use the network, the clock, random numbers or the server's environment.
- After an upgrade from task 1.4, the policy version is different once, also for the same `policy.json`.
- The upgrade needs no database step, and going back to task 1.4 works with the same database.
