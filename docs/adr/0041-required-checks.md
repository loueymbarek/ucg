# ADR-0041: Required checks

Date: 31 December 2026. Status: accepted by the owner (plan of step 3, task 3.2).

The policy says for each environment which security checks a release needs (FR-060, 062, 063, 064). Each check gets one of six states, and only `VERIFIED` and
`NOT_APPLICABLE` are good. In enforce mode every other state means: no release.

**Only signed evidence counts**, never the name or the colour of a job in the CI system.

**The newest result decides, by its signed time.** Anybody can send an old result again, so the time of arrival says nothing. A newer failed result for the same
file counts also when another run or commit made it: the file is the same. With the same time, the worse result counts.
After a failure only a newer result that passed helps: "skipped" and "incomplete" say nothing about the file. A failure of a tool version that is not in the list counts, too.

**Same file, commit and run.** `other_run` in the policy also accepts another run, for a scanner that works at night. There is no such setting for the commit.

**The tool is in the policy.** A result of another tool or version is `UNTRUSTED`.

**Checked three times:** at the request, before the grant, and by the gateway. People may need an hour to approve, and a result can get too old or a new one can be bad.
The server sends the signed evidence with the grant. The gateway checks its signatures with the signed policy, and judges with the same code. So a server that an attacker controls
cannot invent a good result for a file. It can hide a newer bad one, and it can name another commit or run in the grant, so that a real result of the same file from there fits. The gateway cannot know that.

**Who says the commit and the run.** An identity token of the CI system does (L2, when the policy names these claims). With a registered key (L1) the pipeline says it, so there these two
comparisons find mistakes, not attackers. The file is always compared by its digest.

**A mistake is refused early.** A policy with a check that no evidence key can sign for one of the projects does not load.

**A missing check is refused at once.** The pipeline sends the evidence first, and then asks. UCG does not wait for it.

**Cancelled runs.** When GitLab says that somebody cancelled the run, there is no release at any level (before, only L3 stopped). Without an answer, a release with L2 goes on,
because L2 does not promise that UCG asked. When UCG had no time to ask, the release waits until it could.
A cancel in the last 30 seconds before the grant can be too late, because an answer is good for that long.

A result can have 16 KiB, because it travels with the grant. An environment can have 20 checks.
