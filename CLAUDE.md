# Universal CI/CD Security Guardian (UCG)

A gate between any CI/CD pipeline and production. Go everywhere, React for the web app.
One person builds this with a Claude Pro plan, so every token matters.

## Find things without reading everything

- State of the work: `docs/handoff.md`. Read it first in every session.
- Tasks of the current step: `docs/plan/step-1.md`
- One requirement: `grep FR-104 docs/spec/requirements.md`. One test: `grep AT-018 docs/spec/tests.md`.
  Security rules: `grep SEC-022 docs/spec/rules.md`. Never read these files in full.
- What works and what does not: `docs/status.md`
- The project book: `docs/book.md`. List its headings with `grep -n '^#' docs/book.md` and read only
  the section you need.
- Test database: `./scripts/db.sh start`, address from `./scripts/db.sh url`. Never use another one.

## Work

- One task at a time. Do not start the next one, and do not add features that were not asked for.
- Write the failing test first, then the code.
- Run `./scripts/check.sh` before saying that a task is done. Report what it printed.
- Ask before adding a dependency, changing the API, or changing a design decision in `docs/adr/`.
- If a rule here conflicts with a request, stop and ask.

## Rules that never change

1. The pipeline never sees a grant or a production credential.
2. The gateway checks everything itself and trusts nothing the server says without a check.
3. A grant is written to the ledger before any credential is read, and works once.
4. When something is missing or fails, refuse. Never continue with less safety.
5. Never weaken, skip or delete a security test to make it pass.
6. Never put secrets in logs, errors, tests or commits.
7. Never claim that something works unless you ran it.

## Sensitive folders

`internal/grant`, `internal/ledger`, `internal/journal`, `internal/gateway`, `internal/pki`,
`internal/policy`, `internal/server`, and later sign-in, roles, tenancy and the sensor.
Changes here need the `attack-tester` and then the `security-reviewer` agent, and the owner reads
every line. Do not send these folders to `module-builder`.

## Agents

Start one agent at a time and wait for it. Give it the task, the file names and the requirement
numbers, because it does not see this conversation. Do not start agents for small questions.

## Skills

`./scripts/get-skills.sh core security` installs the reviewed skills. Never install a skill in another
way, and never change the commits in that script without asking the owner.

When a skill and this file disagree, this file wins:

- A skill may ask for several agents at once. Do the work yourself, one part after another.
- A skill may name a library or tool (`testify`, `samber/oops`, `gosec`). Use the standard library and
  ask before adding anything.
- A skill may say to delete code that was written before its test. Ask first.
- Isolation between organisations needs row-level security, whatever a general guide says about it.
- Use at most two skills for one task.
