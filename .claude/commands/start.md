---
description: Start or continue the development of UCG at the next task
---
Continue the development of UCG. Speak simple English and keep messages short.

1. Read `docs/handoff.md`. If it says the computer is not prepared, or `go` or `.claude/skills` is
   missing, run `./scripts/setup.sh` and follow what it prints.
2. Run `./scripts/db.sh start`, then `git status`. If work is unfinished, continue that work.
3. Find the next task in `docs/plan/`. Look up its requirements and tests with grep. For background,
   `grep -n '^#' docs/book.md` and read only the section you need. Never read the whole book.
4. Give the owner a plan of at most 30 lines: what the task gives, files, tests to write first, new
   libraries with the reason, risks. End with one question: approve the plan and the libraries?
   Wait for the answer. Write no code before it.
5. After the yes, create the branch `task-<number>`, write the failing tests, then the code, until
   `./scripts/check.sh` passes.
6. In a sensitive folder: use `attack-tester`, repair, run the check again. Then `git add -A`, save
   `git diff --cached main` to `.review.diff` and use `security-reviewer`. Show the owner the report.
7. When the owner accepts the change, use `scribe` for `docs/status.md` and `docs/handoff.md`, and
   propose the commit. Then say: type `/clear`, then `/start` for the next task.

When every task of a step is finished, write the plan of the next step in `docs/plan/step-N.md`, in
the same form, from `grep '| N |' docs/spec/requirements.md` and section 12.1 of the book. Name the
skill group to add with `./scripts/get-skills.sh`. The owner approves it before work starts.
