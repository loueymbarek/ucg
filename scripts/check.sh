#!/usr/bin/env bash
# Runs every check and prints little, so that an agent does not spend tokens on
# passing tests. Only failures are shown in detail.
set -uo pipefail
cd "$(dirname "$0")/.."
bad=0
step() { # name, command...
  local name=$1 out; shift
  if out=$("$@" 2>&1); then echo "ok    $name"; else
    echo "FAIL  $name"; echo "$out" | grep -v 'no test files' | grep -vE '^ok ' | tail -n 60; bad=1; fi
}
format() { local f; f=$(gofmt -l cmd internal scripts web/*.go) || return 1; [ -z "$f" ] || { echo "run gofmt -w on: $f"; return 1; }; }
if db=$(./scripts/db.sh start 2>&1); then UCG_TEST_DATABASE=$(./scripts/db.sh url); export UCG_TEST_DATABASE; else echo "FAIL  database"; echo "$db"; bad=1; fi
step "format" format
step "vet" go vet ./...
step "tests" go test -race ./...
step "attack lab" go run ./cmd/attack-lab
if [ "${1:-}" = all ]; then
  step "end to end" ./scripts/e2e.sh
  step "real vaults" ./scripts/vault-e2e.sh
fi
exit $bad
