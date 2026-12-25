#!/bin/sh
# A release from any system, with curl and jq only.
# Usage: UCG_KEY=... UCG_SERVER=https://... UCG_CA=ca.crt ./release.sh payments production app.tar
set -eu
project=$1 environment=$2 file=$3
digest="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
call() { curl -sS --fail-with-body --cacert "$UCG_CA" -H "Authorization: Bearer $UCG_KEY" "$@"; }

id=$(jq -n --arg p "$project" --arg e "$environment" --arg a "file:$(basename "$file")@$digest" \
  '{project:$p, environment:$e, artifact:$a}' | call -d @- "$UCG_SERVER/api/v1/release-requests" | jq -r .id)
while :; do
  answer=$(call "$UCG_SERVER/api/v1/release-requests/$id")
  status=$(printf %s "$answer" | jq -r .status)
  case $status in
    succeeded) echo deployed; exit 0 ;;
    pending|deploying) sleep 1 ;;
    *) printf '%s\n' "$answer" | jq -r '"\(.status): \(.reason // (.decision.reasons | join("; ")))"' >&2; exit 1 ;;
  esac
done
