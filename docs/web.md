# The web pages

Open `https://<your server>/` and enter the name of your organisation, or use the address `/auth/login/<organisation>`. People need a role ([roles.md](roles.md)),
and the server needs a certificate that browsers accept ([sign-in.md](sign-in.md)).

| Page | Who | What |
|---|---|---|
| Releases | everybody with a project | The releases of your projects, and the way of each one: asked, proof, policy, approval, gateway |
| Approvals | who may approve | What waits for you. Open one to see exactly what it is, with all warnings, and approve or reject it ([approvals.md](approvals.md)) |
| Connections | owners; security admins only read | Add, synchronise, change the token, remove ([connections.md](connections.md)) |
| Audit record | owners, security admins, auditors for all projects | Read and search. The search looks only at the events that are loaded: load older ones first |
| Your account | everybody | Your ID, role and rights. Click your name |

- The pages do not refresh by themselves: use **Refresh**. A session ends after 30 minutes without use.
- **"It may have done this"** means that the answer was lost. Refresh and look before you try again.
- Text such as `[U+202E]` in a name is a hidden character. Somebody may want to make it look like another name.
- A brown diamond and "against the policy" mean: UCG would refuse it, and only the mode of the environment let it through ([policy.md](policy.md)).
- You started the run, or approved already? You can still reject the release.
- If the browser offers to save the token of a connection, say no.
- Members and messages of CI systems have no pages yet: use the API.

## Change the pages

The sources are in `web/src`, and the finished files in `web/dist`. You need Node.js 22 or newer, and Chrome or Chromium.

```sh
./scripts/web-check.sh    # builds, checks the types, and tests every page in a real browser
```

Commit `web/dist` and `web/src/contract.ts` together with the sources.
