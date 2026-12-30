#!/usr/bin/env bash
# Copies from the real GitHub with an App that can only read. Only for the job "github" of
# .github/workflows/check.yml, which has its key. Not a part of check.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
missing=
for name in KEY APP INSTALLATION REPOSITORY; do
  value=UCG_REAL_GITHUB_$name
  [ -n "${!value:-}" ] || missing+=" $value"
done
[ -z "$missing" ] || { echo "not set:$missing (see .github/workflows/check.yml for their names in the settings)" >&2; exit 1; }
[ -n "${UCG_TEST_DATABASE:-}" ] || { ./scripts/db.sh start; UCG_TEST_DATABASE=$(./scripts/db.sh url); export UCG_TEST_DATABASE; }
go test -count=1 -v -run '^TestRealGitHub$' ./internal/lab | tee /dev/stderr | grep '^--- PASS: TestRealGitHub' >/dev/null # to the end, so that go test can finish
