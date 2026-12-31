# Approvals

A release can wait until one or two people approve it. When the CI system says who started the run, that person cannot
approve it. When it does not say so, UCG asks for two people, and one of them can be the requester.

## 1. Ask for approvals in the policy

```json
"production": {"gateway": "gateway-1", "projects": ["payments"], "min_level": 2, "mode": "enforce",
               "approvals": 1, "approval_minutes": 60}
```

- `approvals`: 0, 1 or 2 different people. Without it, nobody is asked.
- `approval_minutes`: how long the release waits. 60 if you leave it out, at most 1440 (one day).

Then tell UCG which claim of the identity token says **who started the run**, in `claims` of the CI system ([identity.md](identity.md)):

| | GitLab | GitHub Actions | Jenkins |
|---|---|---|---|
| `starter` | `user_id` | `actor_id` | its tokens do not say it |

Use the number, not the name: a name can change, and then belong to somebody else.

**When UCG does not know who started the run** (a registered key, Jenkins, or no `starter`), the release always needs **two** different
people, also with `"approvals": 1`. So at least one of them is not the requester. With `"approvals": 2` it is the same: two people, and
only one of them is surely not the requester. Where you need two independent people, use a CI system that says who started the run.

## 2. Give people the right

A tenant owner, a security admin or a platform engineer can approve, but only in the environments that an owner gives them. With
[the API](roles.md):

```json
PUT /api/v1/members/<ID>
{"role": "platform-engineer", "projects": ["payments"], "approves": ["production"],
 "accounts": {"https://gitlab.example.tn": "user_id:42"}}
```

- `accounts` says who the person is in each CI system: the `issuer` from the policy, then the claim and its value. UCG compares it with who
  started the run. A person without the right account is refused with `NO_ACCOUNT`.
- **Check each number well.** With a wrong one, UCG cannot notice that somebody approves their own release. In GitLab, the number is on
  the profile page. For GitHub, open `https://api.github.com/users/<name>`.
- `PUT` replaces everything about the member. Send `approves` and `accounts` each time.
- **Nobody changes their own `approves` and `accounts`**, not even an owner (`OWN_APPROVALS`). Another owner does it. With one owner, stop the server
  and use the command:

```sh
ucg-server member add -config server.json -organisation demo -owner <ID> \
  -approves production -account https://gitlab.example.tn=user_id:42
```

## 3. Approve or reject

Use the page **Approvals** ([web.md](web.md)). UCG sends no message to people. `ucg` writes the ID of the release into the job log.
With the API, read the release first, with the session cookie of the browser:

| Call | Meaning |
|---|---|
| `GET /api/v1/release-requests/<release>` | the file, the environment, who started it, and the answers |
| `POST /api/v1/release-requests/<release>/approvals` | `{"decision": "approve"}` or `{"decision": "reject", "comment": "wrong version"}` |

| Answer | Meaning |
|---|---|
| 200 | saved. `status` is `pending` when it was the last approval, and still `waiting_approval` when another one is needed |
| 403 `OWN_RELEASE` | you started this run |
| 403 `NO_ACCOUNT` | an owner must save your account of this CI system |
| 403 `NOT_ALLOWED` | your role, or your list `approves`, does not have it |
| 409 `NOT_WAITING` | it was approved, rejected, or waited too long |

- One rejection ends the release. The person who started it can also reject it. The pipeline sees the comment, not the name.
- An approval is for exactly this request: this file, environment and policy. When the policy changes, ask again: the server ends those that have no grant yet when it starts with the new policy. That is also so
  for a release that needed no approval before, when the new policy asks for one.
- After the last approval, the gateway has 10 minutes to collect the release.
- If a person loses the right before the deployment starts, their approval does not count any more. A gateway that already has the permission can still deploy.

## What the pipeline sees

`ucg` prints `waiting for approval` and waits up to 15 minutes, or as long as `-timeout` says. Then it ends with code 11.
**The release still waits, and is deployed when it is approved later.** Reject it if you do not want that. A rejection gives code 10.

Waiting releases count for the limit of 20 unfinished releases of a pipeline.

## Modes

`observe` and `warn` do not wait for approvals. The release goes on, and the audit record says `APPROVAL_MISSING`. `canary` waits only for its
projects, `enforce` for all.

## Limits

- **The gateway cannot check that people approved.** It believes the server. A server that an attacker controls can skip approvals.
- UCG knows who started the *run*, not who wrote the code. Somebody can push code and approve when a colleague starts the run.
- In GitHub, a person who runs a job *again* is not in the token: it names the one who started it first. Somebody can restart the run of
  a colleague and approve it.
- A run that a robot or a schedule started names the robot. A person who controls the robot can approve it.
- One person with two logins at the identity provider counts as two people, unless an owner saved the same CI account for both. The audit
  record shows who gave the rights.
