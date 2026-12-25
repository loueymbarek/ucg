#!/usr/bin/env bash
# Installs reviewed Claude Code skills into .claude/skills.
#
#   ./scripts/get-skills.sh core security     what step 1 needs
#   ./scripts/get-skills.sh web               from step 2
#   ./scripts/get-skills.sh ai                from step 3
#   ./scripts/get-skills.sh launch            step 9
#   ./scripts/get-skills.sh list
#
# A skill is a set of instructions for an agent that can run commands, so it is
# treated like a dependency: each one comes from an exact commit that was read
# first. To update, read the difference and then change the commit here.
# The skills keep their own licences and are not part of this repository.
set -euo pipefail
cd "$(dirname "$0")/.."

# group  skill  repository  commit  folder
SKILLS='
core      test-driven-development          obra/superpowers           522986dabe61efd8bee711a6ffe30df679cf6195  skills/test-driven-development
core      systematic-debugging             obra/superpowers           522986dabe61efd8bee711a6ffe30df679cf6195  skills/systematic-debugging
core      verification-before-completion   obra/superpowers           522986dabe61efd8bee711a6ffe30df679cf6195  skills/verification-before-completion
core      golang-testing                   samber/cc-skills-golang    545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf  skills/golang-testing
core      golang-concurrency               samber/cc-skills-golang    545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf  skills/golang-concurrency
core      golang-error-handling            samber/cc-skills-golang    545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf  skills/golang-error-handling
core      supabase-postgres-best-practices supabase/agent-skills      c9be0e931b7930f7d02126d04774d904c381e7d7  skills/supabase-postgres-best-practices
security  golang-security                  samber/cc-skills-golang    545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf  skills/golang-security
security  differential-review              trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/differential-review/skills/differential-review
security  sharp-edges                      trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/sharp-edges/skills/sharp-edges
security  variant-analysis                 trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/variant-analysis/skills/variant-analysis
security  property-based-testing           trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/property-based-testing/skills/property-based-testing
security  supply-chain-risk-auditor        trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/supply-chain-risk-auditor/skills/supply-chain-risk-auditor
web       frontend-design                  anthropics/skills          719bc4d770751e89b8937629f83a2f87bcdef070  skills/frontend-design
web       web-design-guidelines            vercel-labs/agent-skills   18e8440f8e9eebe072fe1617bf19af957e942a97  skills/web-design-guidelines
web       webapp-testing                   anthropics/skills          719bc4d770751e89b8937629f83a2f87bcdef070  skills/webapp-testing
ai        agentic-actions-auditor          trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/agentic-actions-auditor/skills/agentic-actions-auditor
launch    open-sourcing                    trailofbits/skills         c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5  plugins/open-sourcing/skills/open-sourcing
'

[ $# -gt 0 ] || { sed -n '4,9p' "$0" | cut -c3-; exit 2; }
if [ "$1" = list ]; then awk 'NF {printf "%-9s %-33s %s\n", $1, $2, $3}' <<<"$SKILLS"; exit; fi
for g in "$@"; do
  awk -v g="$g" '$1 == g {f = 1} END {exit !f}' <<<"$SKILLS" || { echo "unknown group: $g" >&2; exit 2; }
done

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p .claude/skills
while read -r group name repo commit path; do
  [ -n "$group" ] || continue
  case " $* " in *" $group "*) ;; *) continue ;; esac
  src="$tmp/${repo//\//_}"
  if [ ! -d "$src" ]; then
    git init -q "$src"
    git -C "$src" -c core.symlinks=false fetch -q --depth 1 "https://github.com/$repo" "$commit"
    git -C "$src" -c core.symlinks=false checkout -q FETCH_HEAD
  fi
  [ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { echo "$repo is not at the reviewed commit" >&2; exit 1; }
  [ -f "$src/$path/SKILL.md" ] || { echo "$name was not found in $repo" >&2; exit 1; }
  new="$tmp/new-$name"
  cp -R "$src/$path" "$new"
  # Test material and settings for other tools are not needed.
  rm -rf "$new/evals" "$new/tests" "$new/agents" "$new/assets"
  # A skill can give itself permission to run commands without asking. Remove
  # that, so that only .claude/settings.json decides.
  awk 'NR == 1 && /^---/ {head = 1; print; next}
       head && /^---/ {head = 0; skip = 0}
       head && /^allowed-tools:/ {skip = 1; next}
       head && skip && /^([ \t]|-)/ {next}
       {skip = 0; print}' "$new/SKILL.md" > "$tmp/s"
  cat "$tmp/s" > "$new/SKILL.md"
  for l in LICENSE LICENSE.txt LICENSE.md; do
    if [ -f "$src/$l" ] && [ ! -e "$new/LICENSE.txt" ]; then cp "$src/$l" "$new/LICENSE.txt"; fi
  done
  printf '%s %s %s\n' "$repo" "$commit" "$path" > "$new/SOURCE"
  rm -rf ".claude/skills/$name"
  mv "$new" ".claude/skills/$name"
  echo "ok    $name"
done <<<"$SKILLS"
