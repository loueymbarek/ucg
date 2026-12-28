#!/bin/sh
# A release from any system, with curl and jq only.
# Usage: UCG_KEY=... UCG_SERVER=https://... UCG_CA=ca.crt ./release.sh payments production app.tar
set -eu
project=$1 environment=$2 file=$3
digest="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
call() { curl -sS --fail-with-body --cacert "$UCG_CA" -H "Authorization: Bearer $UCG_KEY" "$@"; }

refused() {
  message=$(printf '%s\n' "$answer" | jq -r '.error | select(.code != "OUTCOME_UNKNOWN") | .message // empty' 2>/dev/null) || message=
  # Without a clear answer from UCG, the release may exist.
  [ -n "$message" ] && echo "refused: $message" >&2 || echo "result not known: check production before you ask again" >&2
  exit 1
}

answer=$(jq -n --arg p "$project" --arg e "$environment" --arg a "file:$(basename "$file")@$digest" \
  '{project:$p, environment:$e, artifact:$a}' | call -d @- "$UCG_SERVER/api/v1/release-requests") || refused
id=$(printf %s "$answer" | jq -r .id) failed=0
while :; do
  # The release was accepted. An error from now on says nothing about it.
  if ! answer=$(call "$UCG_SERVER/api/v1/release-requests/$id"); then
    failed=$((failed + 1))
    [ $failed -ge 5 ] || { sleep 2; continue; }
    echo "result not known: check production before you ask again. Release: $id" >&2
    exit 1
  fi
  failed=0
  status=$(printf %s "$answer" | jq -r .status)
  case $status in
    succeeded) echo deployed; exit 0 ;;
    pending|deploying) sleep 1 ;;
    *) printf '%s\n' "$answer" | jq -r '"\(.status): \(.reason // (.decision.reasons | join("; ")))"' >&2; exit 1 ;;
  esac
done
