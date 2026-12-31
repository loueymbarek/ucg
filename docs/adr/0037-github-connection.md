# ADR-0037: The connection to GitHub

Date: 30 December 2026. Status: accepted by the owner (plan of task 2.7).

UCG reads projects, workflow files, runs, jobs, runners and branch rules from GitHub (FR-021), in the same form as from GitLab.

**A GitHub App, no personal token.** GitHub tells what an App may do, so UCG refuses one that can write: the App itself, its installation, and each
pass. UCG does not know a way to ask the same about a fine-grained personal token. The private key of the App is encrypted like each token (ADR-0034).
With it UCG gets passes that end after one hour, and asks for them only `actions`, `metadata` and `administration`, and only to read. A pass stays in memory.

**The ID and the installation are entered, not searched.** Otherwise somebody else who installs the App could change what UCG reads.

**No code.** UCG does not ask for the right `contents`.

**Repositories by ID.** A name can move to another repository, an ID cannot. UCG uses `/repositories/<ID>/...`. GitHub uses these addresses in its own answers,
but its list of addresses does not name them. If they ever end, the copy stops with an error, and nothing becomes less safe.

**Branch rules are never better than what GitHub tells.** GitHub has two kinds: branch protection, and rulesets. Only people who can change a ruleset see who can go
around it. So when only a ruleset forbids something, `rules_known` is false. In branch protection, administrators go around the rules unless "do not allow bypassing" is on;
then UCG says that somebody can push. Without the right `administration` UCG does not guess.
Both kinds of rules can name people who may force-push, and the answers do not show them. So for GitHub `force_push` is never false.

**A run for a fork is marked.** A stranger can call the branch of a fork `main`. `fork` is true when the code comes from another repository, or when GitHub does not say from where.

**Messages.** GitHub signs only the body (HMAC-SHA256), and no time, ID or kind. UCG looks only at the body, and uses its SHA-256 as the ID. So the same message counts
once, whatever its headers say. After 7 days, or 5000 newer messages, UCG forgets IDs. An old message that comes then costs some questions to GitHub, and changes nothing, because UCG
believes only what GitHub answers.

**"Too many requests".** GitHub says it with 403 or 429. UCG waits as long as GitHub wants, if that is up to a minute, and asks at most three times. Otherwise the copy stops until the next one, and messages rest for a minute.

**The CA of the policy counts here too.** `ca` of a CI system in the signed policy replaces the CAs of the computer, for its identity tokens and for `api.github.com`. GitHub needs none.

**No new library.** The signature of the App is made with the standard library of Go.

Not chosen: following the addresses for the next page (a pass could go elsewhere); searching runs by date (GitHub then shows at most 1000).
