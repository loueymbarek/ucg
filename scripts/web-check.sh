#!/usr/bin/env bash
# Checks the pages for people: types, that dist/ is what the sources make, and every page in a real browser.
# Needs Node.js 22 or newer, and Chrome or Chromium (UCG_CHROME says where it is).
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${UCG_CHROME:-}" ]; then
  for c in /opt/pw-browsers/chromium google-chrome chromium chromium-browser; do
    if UCG_CHROME=$(command -v "$c"); then break; fi
  done
fi
[ -n "${UCG_CHROME:-}" ] || { echo "Chrome or Chromium was not found; set UCG_CHROME" >&2; exit 1; }
export UCG_CHROME
(cd web && npm ci --silent && npm run --silent build && npm run --silent types)
echo "ok    types"
changed=$(git status --porcelain -- web/dist web/src/contract.ts)
if [ -n "$changed" ] && [ -n "${CI:-}" ]; then
  echo "web/dist is not what the sources make. Run ./scripts/web-check.sh and commit it:"; echo "$changed"; exit 1
fi
echo "ok    web/dist"
./scripts/db.sh start >/dev/null
UCG_TEST_DATABASE=$(./scripts/db.sh url); export UCG_TEST_DATABASE
out=$(UCG_BROWSER=1 go test -count=1 -run '^TestBrowser$' -v ./internal/lab 2>&1) || { echo "$out" | grep -v 'level=' | tail -n 150; exit 1; }
grep -q -- '--- PASS: TestBrowser' <<<"$out" || { echo "the browser test did not run" >&2; exit 1; }
echo "ok    pages in a real browser"
