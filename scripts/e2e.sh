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
admin="${UCG_TEST_DATABASE/ucg_test/$db}"; owner="${admin/user=ucg/user=ucg_test_owner}"; admin_sql=(psql "$admin" -Atqc)
go build -o "$work/bin/" ./cmd/ucg ./cmd/ucg-server ./cmd/ucg-gateway
PATH="$work/bin:$PATH"
i="$work/install"
echo "a passphrase for tests" > "$work/pass"; chmod 600 "$work/pass"; P=(-passphrase-file "$work/pass")
ucg-server init "${P[@]}" -dir "$i" -gateway site-1 -organisation demo -listen "127.0.0.1:$port" -database "${admin/user=ucg/user=ucg_test_server}" >/dev/null
no() { if timeout 10 ucg-server "${@:2}" >/dev/null 2>"$work/out"; then fail "accepted: $1"; fi; grep -q "$1" "$work/out" || fail "$1: $(cat "$work/out")"; }
no "migrate" run -config "$i/server/server.json"
ucg-server migrate -config "$i/server/server.json" -owner "$owner" >/dev/null
ucg-server organisation add -owner "$owner" -name client-b
[ "$(ucg-server organisation list -owner "$owner" | xargs)" = "client-b demo" ] || fail "organisations"
jq --arg d "$owner" '.database=$d' "$i/server/server.json" > "$i/server/owner.json"
ucg-server organisation init "${P[@]}" -config "$i/server/server.json" -name client-b -gateway site-1 -ca-key "$i/offline/ca.key" -out "$i/gateway-b" -server "https://localhost:$port" >/dev/null
no "exists already" organisation init "${P[@]}" -config "$i/server/server.json" -name client-b -ca-key "$i/offline/ca.key" -out "$i/again" -server "https://localhost:$port"
[ ! -e "$i/again" ] || fail "files left by a refused command"
jq '.organisations+=["client-b"]' "$i/server/server.json" > "$work/s" && cat "$work/s" > "$i/server/server.json"
no "own database user" run -config "$i/server/owner.json"
echo "ok: two organisations, and the server refuses a powerful database user"
[ ! -e "$i/gateway/grant-signing.key" ] && [ ! -e "$i/server/gateway.key" ] || fail "server and gateway share a secret"

[ -z "$(find "$i/server" "$i/gateway" "$i/gateway-b" -name policy-signing.key)" ] || fail "the policy key is on the server or a gateway"
no "valid policy" run -config "$i/server/server.json"
echo "ok: nothing starts without a signed policy, and its key is only offline"
[ "$(find "$i" -name '*signing.key' -o -name ca.key | xargs grep -L 'BEGIN UCG ENCRYPTED PRIVATE KEY')" = "" ] || fail "a signing key is not encrypted"
[ ! -e "$i/server/passphrase" ] || fail "the passphrase is next to the key"
mv "$i/server-passphrase" "$i/away"; no "no such file" run -config "$i/server/server.json"; mv "$i/away" "$i/server-passphrase"
if setsid ucg-server policy key -out "$work/new" </dev/null 2>"$work/out"; then fail "no passphrase"; fi; grep -q "no terminal" "$work/out" || fail "passphrase: $(cat "$work/out")"
echo "ok: signing keys are encrypted, and the server does not start without the passphrase"

cat > "$work/deploy.sh" <<'S'
#!/bin/sh
set -eu
[ -s "$UCG_CREDENTIAL_FILE" ]
echo "password is $(cat "$UCG_CREDENTIAL_FILE")"
install -m 644 "$1" "$2/app"
S
chmod 700 "$work/deploy.sh"
setup() { # organisation, gateway folder, production folder
mkdir -p "$2/artifacts" "$2/secrets" "$3"
echo "s3cret" > "$2/secrets/prod"; chmod 600 "$2/secrets/prod"
cat > "$i/offline/$1/policy.json" <<J
{"environments":{"production":{"gateway":"site-1","projects":["payments"],"min_level":1,"mode":"enforce"}}}
J
ucg-server policy sign "${P[@]}" -policy "$i/offline/$1/policy.json" -key "$i/offline/$1/policy-signing.key" -organisation "$1" -out "$i/server/organisations/$1/policy.signed.json" >/dev/null
jq --arg s "$work/deploy.sh" --arg p "$3" '.commands=[{project:"payments",environment:"production",artifact:"file",repository:"app.tar",argv:[$s,"{artifact}",$p],credential:"prod",timeout_seconds:30}]' \
  "$2/gateway.json" > "$work/g" && cat "$work/g" > "$2/gateway.json"
}
setup demo "$i/gateway" "$work/prod"
setup client-b "$i/gateway-b" "$work/prod-b"
cp "$i/server/organisations/demo/policy.signed.json" "$work/first.json"
setup demo "$i/gateway" "$work/prod" # signed again: the newer one is used below

UCG_KEY=$(ucg-server key create -config "$i/server/server.json" -organisation demo -project payments -name script 2>/dev/null)
key_b=$(ucg-server key create -config "$i/server/server.json" -organisation client-b -project payments -name script 2>/dev/null)
no "must be one of" key create -config "$i/server/server.json" -project payments -name script
export UCG_KEY UCG_SERVER="https://localhost:$port" UCG_CA="$i/server/ca.crt"
ucg-server run -config "$i/server/server.json" 2>"$work/server.log" & pids+=($!)
for _ in $(seq 50); do curl -s --cacert "$UCG_CA" "$UCG_SERVER/healthz" >/dev/null && break; sleep 0.1; done
cmp -s "$i/gateway/policy-signing.pub" "$i/offline/demo/policy-signing.pub" || fail "the gateway does not have the policy key"
sed 's/"policy_key": *"[^"]*",//' "$i/gateway/gateway.json" > "$i/gateway/no-policy.json"
if ucg-gateway -config "$i/gateway/no-policy.json" run 2>"$work/out"; then fail "a gateway without policy key"; fi; grep -q policy_key "$work/out" || fail "$(cat "$work/out")"
echo "ok: a gateway does not start without the key for policies"
ucg-gateway -config "$i/gateway/gateway.json" -every 200ms run 2>"$work/gateway.log" & pids+=($!)
ucg-gateway -config "$i/gateway-b/gateway.json" -every 200ms run 2>"$work/gateway-b.log" & pids+=($!)

echo "release 1" > "$i/gateway/artifacts/app.tar"
art="file:app.tar@$(ucg digest "$i/gateway/artifacts/app.tar")"

ucg release request -project payments -environment production -artifact "$art" || fail "valid release"
[ "$(cat "$work/prod/app")" = "release 1" ] || fail "wrong content in production"
echo "ok: valid release with the ucg command"

cp "$i/gateway/artifacts/app.tar" "$i/gateway-b/artifacts/app.tar"
[ ! -e "$work/prod-b/app" ] || fail "a release of demo reached client-b"
UCG_KEY=$key_b ucg release request -project payments -environment production -artifact "$art" >/dev/null || fail "release of client-b"
[ "$(cat "$work/prod-b/app")" = "release 1" ] || fail "wrong content at client-b"
echo "ok: one server, two organisations with the same names, two productions"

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

ucg-server audit timeline -config "$i/server/server.json" -organisation demo -id "$id" > "$work/timeline"
for w in "requested" "allowed" "grant issued" "deployment succeeded"; do [ "$(grep -c "  $w  " "$work/timeline")" = 1 ] || fail "timeline: $w: $(cat "$work/timeline")"; done
no "not found" audit timeline -config "$i/server/server.json" -organisation client-b -id "$id"
ucg-server audit verify -config "$i/server/server.json" -organisation demo | grep "no damage found" >/dev/null || fail "audit verify"
echo "ok: timeline of a release, for its own organisation only, while the server runs"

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

! grep -rq "s3cret" "$work/server.log" "$work/gateway.log" "$work/gateway-b.log" "$i/server" "$i/gateway/state" "$i/gateway-b/state" || fail "the production password leaked"
! grep -rqF "$UCG_KEY" "$work/server.log" "$work/gateway.log" "$i/server" || fail "the pipeline key leaked"
[ -z "$(find "$i/gateway/state" -name credential)" ] || fail "a credential copy was left behind"
echo "ok: no password or key in any log or record"

kill "${pids[0]}"; wait "${pids[0]}" 2>/dev/null || true
code=0; ucg release request -project payments -environment production -artifact "$art" 2>/dev/null >&2 || code=$?
[ $code = 20 ] || fail "server down gave $code"
echo "ok: server down, nothing authorized, exit code 20"
kill "${pids[2]}"; wait "${pids[2]}" 2>/dev/null || true # client-b's gateway is not needed any more
cp "$i/server/organisations/demo/policy.signed.json" "$work/newest.json"
start() { ucg-server run -config "$i/server/server.json" 2>"$work/server.log" & pids[0]=$!; for _ in $(seq 50); do curl -s --cacert "$UCG_CA" "$UCG_SERVER/healthz" >/dev/null && break; sleep 0.1; done; }
stop() { kill "${pids[0]}"; wait "${pids[0]}" 2>/dev/null || true; }
for f in first client-b; do
  [ $f = first ] && cat "$work/first.json" > "$i/server/organisations/demo/policy.signed.json" || cat "$i/server/organisations/client-b/policy.signed.json" > "$i/server/organisations/demo/policy.signed.json"
  start
  code=0; ucg release request -project payments -environment production -artifact "$art" 2>/dev/null >&2 || code=$?
  [ $code = 20 ] && grep -q "POLICY REFUSED.*demo" "$work/server.log" || fail "policy $f gave $code"
  stop
done
cat "$work/newest.json" > "$i/server/organisations/demo/policy.signed.json"
echo "ok: an older policy and the policy of another organisation are refused"
"${admin_sql[@]}" "alter table ucg.audit_events disable trigger all; update ucg.audit_events set data = replace(data::text, 'payments', 'website')::json where tenant_id = 'demo' and data->>'type' = 'requested'; alter table ucg.audit_events enable trigger all"
no "damaged, edited" audit timeline -config "$i/server/server.json" -organisation demo -id "$id"
no "damaged, edited" audit verify -config "$i/server/server.json" -organisation demo
echo "ok: an edited audit record shows no timeline"
touch "$i/server/state/audit.jsonl"
no "not imported" run -config "$i/server/server.json"
echo "ok: records of an earlier version are not silently ignored"
echo "ALL END-TO-END CHECKS PASSED"
