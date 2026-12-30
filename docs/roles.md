# Roles

A person who [signs in](sign-in.md) can do nothing until an owner gives them a role. A role belongs to one
organisation, and comes with a list of projects or with all projects.

| Role | Members | Connections | Audit record | Releases | Can approve |
|---|---|---|---|---|---|
| `tenant-owner` | yes | yes | yes | all projects | yes |
| `security-admin` | – | see them | yes | all projects | yes |
| `auditor` | – | – | only with all projects | own projects | – |
| `platform-engineer` | – | – | – | own projects | own projects |
| `security-analyst`, `developer` | – | – | – | own projects | – |
| `billing-viewer` | – | – | – | – (costs come in step 7) | – |

"Releases" means reading them. "Can approve" also needs a list of environments, which an owner gives: [approvals.md](approvals.md).
"Connections" are those to [CI systems](connections.md).

## The first owner

1. The person signs in. The page shows their ID.
2. Stop the server, and run this as the server's user:

```sh
ucg-server member add -config server.json -organisation demo -owner <ID>
```

3. Start the server. The same command helps when no owner can sign in any more.

## Give, change and take away a role

Owners use the API with the session cookie of their browser. There is no page for members yet.

| Call | Meaning |
|---|---|
| `GET /api/v1/members` | List the members |
| `PUT /api/v1/members/<ID>` | `{"role":"developer","projects":["payments"]}` or `{"role":"auditor","all_projects":true}` |
| `POST /api/v1/release-requests/<release>/approvals` | [Approve or reject](approvals.md) |
| `DELETE /api/v1/members/<ID>` | Take the role away and end all sessions of the person |
| `GET /api/v1/release-requests?limit=50&before=<release>` | Newest releases of the person's projects |
| `GET /api/v1/release-requests/<release>` | One release |
| `GET /api/v1/audit?limit=50&before=<number>` | Newest audit events. `next_before` leads to the older ones, and is 0 at the end |

## Good to know

- **Always use the ID, not a name or an e-mail.** A name can be changed at the provider. Ask the person for the ID
  on their page, over a way that you trust. A wrong ID gives the role to somebody else.
- A change works at the next request. The last owner cannot be removed or get another role.
- A person who lost their role can still sign in, but sees only their own name. To stop that too, block them
  at the provider.
- If the organisation gets another `issuer`, all roles stay with the old one and nobody has a role. Make a first owner
  again. **If the old issuer comes back, its roles count again.**
- A release of another project looks the same as one that does not exist.
- Changes of members are in the [audit record](audit.md). So are requests that were refused because of the
  role, or for a release that the person cannot see: up to 60 an hour for each person, refused
  sign-ins included. The log of the server has all of them,
  with the person's ID.
- `GET /api/v1/audit` checks the events that it shows. `ucg-server audit verify` checks all of them.
- A role that was changed in the database, and not through UCG, gives no right. UCG then refuses the
  members it concerns, and the whole organisation at the next start.
