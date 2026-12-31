# Connections to CI systems

A connection lets UCG ask GitLab or GitHub about projects and runs. It needs a token, or for GitHub an App, that **can only read**.

**GitLab was tested with GitLab CE 19.7.0. GitHub was not yet tested with the real GitHub.** **Decisions about releases never use the copies.** For [level L3](identity.md#4-level-l3-ucg-asks-gitlab-itself), UCG asks GitLab itself through the connection.

## Add one

1. The CI system must be in `ci_systems` of the [signed policy](identity.md), with `"type": "gitlab"` or `"type": "github"`. The policy alone decides where the token goes:
   to the `issuer` of a GitLab, or to `api.github.com`. Somebody who steals the session of an owner cannot send it elsewhere.
2. In GitLab, make an access token: only the scope `read_api`, only the projects that UCG needs, and with an end date. With the role Reporter UCG sees everything
   but the runners; those need Maintainer. For GitHub see [below](#an-app-for-github).
3. An owner adds it on the page **Connections** ([web.md](web.md)), or sends it with the session cookie of the browser.

| Call | Who | Meaning |
|---|---|---|
| `POST /api/v1/integrations` | owner | `{"name":"main","ci_system":"<name in the policy>","token":"..."}`, for GitHub `"app"` in place of `"token"` |
| `GET /api/v1/integrations` | owner, security admin | List them. The token is never shown |
| `PUT /api/v1/integrations/<ID>/token` | owner | `{"token":"..."}` or `{"app":{...}}` replaces it |
| `DELETE /api/v1/integrations/<ID>` | owner | Disconnect |
| `POST /api/v1/integrations/<ID>/sync` | owner | Copy soon, but at most once in a minute |
| `GET /api/v1/integrations/<ID>/repositories` | owner, security admin | The projects that the token can see |
| `GET /api/v1/integrations/<ID>/repositories/<project ID>` | owner, security admin | Pipeline file, branch rules and runners |
| `GET /api/v1/integrations/<ID>/repositories/<project ID>/runs` | owner, security admin | The runs with their jobs |
| `POST /api/v1/integrations/<ID>/webhook` | owner | Make a secret for messages (see below) |
| `DELETE /api/v1/integrations/<ID>/webhook` | owner | Accept no messages any more |
| `GET /api/v1/integrations/<ID>/messages` | owner, security admin | The last messages, the newest first |
| `GET /api/v1/capabilities` | everybody who is signed in | What UCG can do with each CI system, what is missing, and when it was tested |

The two lists give the highest ID first. `?limit=` is 1 to 100, and `?before=<ID>` gives the next part.

### An App for GitHub

1. In GitHub: Settings (of your organisation, or your own), Developer settings, GitHub Apps, New GitHub App. Give it a name and any homepage address. Turn off "Active" under Webhook for now.
2. Repository permissions: **Actions: read-only** and **Administration: read-only**. GitHub adds Metadata: read-only. Nothing else. Without Administration, UCG does not see runners
   and branch protection. Choose "Only on this account", and create it. Note the **App ID**.
3. Under "Private keys", generate one. The browser saves a file. It is a password: give it only to UCG, then delete the file.
4. "Install App": choose **only the repositories that UCG needs**. The number at the end of the address of the next page is the **installation ID**.
5. An owner sends `{"name":"main","ci_system":"<name>","app":{"app_id":"...","installation_id":"...","private_key":"<the whole file>"}}`. In JSON each line break of the file is `\n`;
   `jq -Rs . <file>` writes it so.

To replace the key: generate a second one, send it with `PUT .../token`, and delete the old one in GitHub. More in [ADR-0037](adr/0037-github-connection.md).

What follows is the same for GitHub, unless it says something else.

UCG asks GitLab about a new token before it saves it. A token that GitLab refuses, or that can write, is not saved (`TOKEN_REFUSED`). When
GitLab does not answer in 10 seconds or has a problem, the token is saved without this check. UCG then checks it before it copies anything. If it can
write, UCG does not use it, but it stays saved, encrypted, until you replace it or disconnect.

| Status | Meaning |
|---|---|
| `working` | The last try worked. `detail` says what the copy does not have, or that there is no copy yet |
| `token_refused` | GitLab refuses the token, or the token can write now. Enter another one |
| `not_reachable` | GitLab did not answer, or not in a way that UCG understands. UCG tries again |
| `needs_token` | See below |
| `policy_expired` | UCG asks nothing until somebody signs the policy again |
| `not_checked` | UCG did not ask yet |
| `removed` | Disconnected |

`checked` is the time of the last try, and `copied` the time of the last copy that worked with this token.

`needs_token` means that the saved token is not used: the CI system in the policy has no `type` (add the line; a new token does not
help), the address in the policy changed, the CI system is no longer in the
policy, or the server has another key. An owner enters a token again. When the policy has expired, UCG takes no new token.

## What UCG copies

Every 15 minutes, or when an owner asks:

- the ID, name, main branch and visibility of each project that the token can see (at most 5000),
- only for projects in `pipelines` of the signed policy: the runs that changed in the last 30 days (at most 1000), their jobs (at most 200 of each run),
  the runners, the pipeline files, and the rules of the main branch and of the branches in the policy.

No code, no job logs and no variables. The states are `waiting`, `running`, `succeeded`, `failed`, `cancelled`, `skipped` and
`unknown`. A word that UCG does not know is `unknown`, never `succeeded`. `native_state` has the word of GitLab.

A copy that stops leaves the old one of the project it was reading. A problem of one project does not stop the others. The first copy of a large project needs several turns: 200 new runs in each. A copy stops after 10 minutes. One project can
have 8 MB of data; then the oldest runs are missing. `detail` says what is not there.
When the policy has expired, UCG asks nothing.

For GitHub: a run that was made more than 30 days ago and started again since is missing. Only the runners of the repository itself are there, not those of an
organisation. `fork` is true for a run with the code of a copy of the repository: a stranger can own it, and its branch can have any name.
`rules_known` is false when only a ruleset protects a branch, because GitHub does not show UCG who can go around it. `force_push` is never
false, because GitHub does not show who may do it.

## Messages from the CI system

With messages, UCG knows about a run some seconds after it begins or ends. Without them it still copies every 15 minutes.

1. An owner calls `POST /api/v1/integrations/<ID>/webhook`. The answer has an address and a secret. **UCG shows the secret only this one time.**
2. In GitLab: project, Settings, Webhooks, new webhook. Enter the address. Enter the secret as the **signing token**, not as the "secret token". Choose
   **pipeline events** and **job events**. GitLab must trust the certificate of UCG, and may need the permission to send to your network.

   In GitHub: the settings of the App. Under Webhook, turn on "Active", and enter the address and the secret. Under "Permissions & events", choose the events
   **workflow run** and **workflow job**. One App has one address, so use one App for each connection.

UCG refuses a message (`MESSAGE_REFUSED`) without a good signature, with the secret of another connection, or with a time more than 5 minutes away from
its own. So both computers need the right time. GitHub signs no time: there UCG checks only the signature, and knows a repeated message by its content. The same message again gets the answer `known`, and nothing happens.

UCG believes nothing in a message. It takes the number of the run and asks GitLab. More than 300 messages of a connection in a minute (`TOO_MANY_MESSAGES`), or
one with more than 1 MB (`TOO_LARGE`), or with a body that needs more than 5 seconds, are refused; the next copy has their runs.

| Status of a message | Meaning |
|---|---|
| `waiting` | UCG asks soon, or again at `next_try` |
| `done` | UCG has the run as GitLab shows it. `detail` says when jobs are missing |
| `ignored` | Another kind of message, a project that is not in the policy or not copied yet, a run that did not change for 30 days, or a project with too much data |
| `failed` | It did not work 5 times; `detail` says why. The next copy tries again |
| `not_understood` | The signature is good, but UCG cannot read it |

The list has the last 7 days, and at most about 5000 messages. When UCG was not reachable, GitLab waits before it sends again, up to a day after many failures.

Somebody who has the secret of a connection cannot change what UCG says about a run. But with many messages they can make GitLab answer "too many
requests", and then L3 fails for some time, because UCG asks with the same token. Make a new secret then.

A new secret ends the old one at once: enter it in GitLab, too. Disconnecting deletes the secret.

## Disconnect

UCG stops copying at once. A question for level L3 that runs already can need up to 10 seconds more; its answer does not count. The copied data stays readable until the rest of the connection is deleted (see below).

UCG deletes the encrypted token at once. **Delete the token in GitLab or GitHub too.** Only that stops every copy.
The rest (name, address, times) is deleted after 90 days, or after `"keep_removed_connections_days"` (1 to 3650) in `policy.json`. The server looks
every six hours. An organisation
can have 100 connections, and 1000 with the removed ones. The [audit record](audit.md) stays; it has the name and the address, never the token.

## The key

Each organisation has a key in `connection-tokens.key`, encrypted with the [passphrase of the server](keys.md). New
installations have it. For an older one, as the server's user:

```sh
ucg-server connection key -config server.json -organisation demo
```

Then restart the server. Without this key releases still work, but nobody can add a connection.

To replace the key: move the file away, run the command, restart, enter each token again, and make each secret for messages again. `messages_since` is missing for a connection whose secret does not open.

## What this does not protect

- **Somebody who controls the running server can read the tokens.** UCG must be able to use them. No person can read one
  through UCG.
- A backup of the database has the encrypted tokens of its time. Together with the key and its passphrase it opens them. Keep the
  three apart. A restored backup also brings back connections that were removed since.
- PostgreSQL can keep a deleted row on the disk for some time, until it cleans up.
- **The copied data is not in the audit record.** Somebody who can change the database can change it without notice, so
  no decision uses it.
- Everything that GitLab says is believed. A person who controls that GitLab can tell UCG anything.
- UCG refuses an answer that repeats the token, but a hostile GitLab could hide it in another form, and it would be saved.
- Branch rules were tested with GitLab CE only. When UCG cannot be sure, `rules_known` is false, or it says that somebody can push.
- Somebody who has the secret for messages can make UCG ask GitLab more often, up to the limit. They cannot change what UCG says about a run.
- The list of messages is not in the audit record, like the copies.
- UCG checks the scopes of a token, not what its person can do in GitLab.
- Somebody with the private key of a GitHub App can read what the App can read, until you delete the key in GitHub.
