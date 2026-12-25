#!/usr/bin/env bash
# Runs the three real programs together, as an administrator would install them.
# One release uses the ucg command and one uses plain curl.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d); pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; "${sql[@]}" "drop database if exists $db with (force)" || true; rm -rf "$work"; }
[ -n "${UCG_TEST_DATABASE:-}" ] || { ./scripts/db.sh start; UCG_TEST_DATABASE=$(./scripts/db.sh url); }
sql=(psql "$UCG_TEST_DATABASE" -Atqc); db=ucg_e2e_$$
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; cat "$work"/*.log >&2 || true; exit 1; }
port=${UCG_TEST_PORT:-18443}

for u in ucg_test_owner ucg_test_server; do
  "${sql[@]}" "do \$\$ begin create role $u login; exception when duplicate_object or unique_violation then null; end \$\$"
done
"${sql[@]}" "create database $db owner ucg_test_owner"
admin="${UCG_TEST_DATABASE/ucg_test/$db}"; owner="${admin/user=ucg/user=ucg_test_owner}"
go build -o "$work/bin/" ./cmd/ucg ./cmd/ucg-server ./cmd/ucg-gateway
PATH="$work/bin:$PATH"
i="$work/install"
ucg-server init -dir "$i" -gateway site-1 -organisation demo -listen "127.0.0.1:$port" -database "${admin/user=ucg/user=ucg_test_server}" >/dev/null
no() { if timeout 10 ucg-server "${@:2}" >/dev/null 2>"$work/out"; then fail "accepted: $1"; fi; grep -q "$1" "$work/out" || fail "$1: $(cat "$work/out")"; }
no "migrate" run -config "$i/server/server.json"
ucg-server migrate -config "$i/server/server.json" -owner "$owner" >/dev/null
ucg-server organisation add -owner "$owner" -name client-b
[ "$(ucg-server organisation list -owner "$owner" | xargs)" = "client-b demo" ] || fail "organisations"
jq --arg d "$owner" '.database=$d' "$i/server/server.json" > "$i/server/owner.json"
no "own database user" run -config "$i/server/owner.json"
echo "ok: two organisations, and the server refuses a powerful database user"
[ ! -e "$i/gateway/grant-signing.key" ] && [ ! -e "$i/server/gateway.key" ] || fail "server and gateway share a secret"

mkdir -p "$i/gateway/artifacts" "$i/gateway/secrets" "$work/prod"
echo "s3cret" > "$i/gateway/secrets/prod"; chmod 600 "$i/gateway/secrets/prod"
cat > "$work/deploy.sh" <<'S'
#!/bin/sh
set -eu
[ -s "$UCG_CREDENTIAL_FILE" ]
echo "password is $(cat "$UCG_CREDENTIAL_FILE")"
install -m 644 "$1" "$2/app"
S
chmod 700 "$work/deploy.sh"
cat > "$i/server/policy.json" <<J
{"environments":{"production":{"gateway":"site-1","projects":["payments"],"min_level":1,"mode":"enforce"}}}
J
jq --arg s "$work/deploy.sh" --arg p "$work/prod" '.commands=[{project:"payments",environment:"production",artifact:"file",repository:"app.tar",argv:[$s,"{artifact}",$p],credential:"prod",timeout_seconds:30}]' \
  "$i/gateway/gateway.json" > "$work/g" && cat "$work/g" > "$i/gateway/gateway.json"

UCG_KEY=$(ucg-server key create -config "$i/server/server.json" -project payments -name script 2>/dev/null)
export UCG_KEY UCG_SERVER="https://localhost:$port" UCG_CA="$i/server/ca.crt"
ucg-server run -config "$i/server/server.json" 2>"$work/server.log" & pids+=($!)
for _ in $(seq 50); do curl -s --cacert "$UCG_CA" "$UCG_SERVER/healthz" >/dev/null && break; sleep 0.1; done
ucg-gateway -config "$i/gateway/gateway.json" -every 200ms run 2>"$work/gateway.log" & pids+=($!)

echo "release 1" > "$i/gateway/artifacts/app.tar"
art="file:app.tar@$(ucg digest "$i/gateway/artifacts/app.tar")"

ucg release request -project payments -environment production -artifact "$art" || fail "valid release"
[ "$(cat "$work/prod/app")" = "release 1" ] || fail "wrong content in production"
echo "ok: valid release with the ucg command"

echo "release 1 + backdoor" > "$i/gateway/artifacts/app.tar"
code=0; ucg release request -project payments -environment production -artifact "$art" 2>"$work/out" || code=$?
[ $code = 12 ] && grep -q "artifact swapped" "$work/out" && [ "$(cat "$work/prod/app")" = "release 1" ] || fail "swapped artifact, code $code"
echo "ok: swapped artifact blocked, exit code 12"

echo "release 2" > "$i/gateway/artifacts/app.tar"
art="file:app.tar@$(ucg digest "$i/gateway/artifacts/app.tar")"
ask() { curl -sS --cacert "$UCG_CA" -H "Authorization: Bearer $UCG_KEY" -H "Idempotency-Key: job-42" -d "$1" "$UCG_SERVER/api/v1/release-requests"; }
body="{\"project\":\"payments\",\"environment\":\"production\",\"artifact\":\"$art\"}"
id=$(ask "$body" | jq -r .id); again=$(ask "$body" | jq -r .id)
[ "$id" = "$again" ] && [ "$id" != null ] || fail "a repeated request made a second release"
[ "$(ask "${body/payments/payment5}" | jq -r .error.code)" = WRONG_PROJECT ] || fail "other project accepted"
for _ in $(seq 50); do s=$(curl -sS --cacert "$UCG_CA" -H "Authorization: Bearer $UCG_KEY" "$UCG_SERVER/api/v1/release-requests/$id" | jq -r .status); [ "$s" = succeeded ] && break; sleep 0.2; done
[ "$s" = succeeded ] && [ "$(cat "$work/prod/app")" = "release 2" ] || fail "curl release is $s"
echo "ok: valid release with plain curl, and a repeated request deploys once"

cp "$i/gateway/artifacts/app.tar" "$work/app.tar"
[ "$(examples/plain-script/release.sh payments production "$work/app.tar")" = deployed ] || fail "plain script example"
echo "ok: the plain script example works"

code=0; ucg release request -project payments -environment staging -artifact "$art" 2>/dev/null >&2 || code=$?
[ $code = 10 ] || fail "unknown environment gave $code"
code=0; UCG_KEY=ucgk_x_y ucg release request -project payments -environment production -artifact "$art" 2>/dev/null >&2 || code=$?
[ $code = 10 ] || fail "bad key gave $code"
code=0; ucg release request -project payments -environment production -artifact "app:latest" 2>/dev/null >&2 || code=$?
[ $code = 2 ] || fail "tag gave $code"
echo "ok: unknown environment, bad key and tag refused"

! grep -rq "s3cret" "$work/server.log" "$work/gateway.log" "$i/server" "$i/gateway/state" || fail "the production password leaked"
! grep -rqF "$UCG_KEY" "$work/server.log" "$work/gateway.log" "$i/server" || fail "the pipeline key leaked"
[ -z "$(find "$i/gateway/state" -name credential)" ] || fail "a credential copy was left behind"
echo "ok: no password or key in any log or record"

kill "${pids[0]}"; wait "${pids[0]}" 2>/dev/null || true
code=0; ucg release request -project payments -environment production -artifact "$art" 2>/dev/null >&2 || code=$?
[ $code = 20 ] || fail "server down gave $code"
echo "ok: server down, nothing authorized, exit code 20"
touch "$i/server/state/audit.jsonl"
no "not imported" run -config "$i/server/server.json"
echo "ok: records of an earlier version are not silently ignored"
echo "ALL END-TO-END CHECKS PASSED"
