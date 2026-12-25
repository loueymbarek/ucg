#!/usr/bin/env bash
# Runs the three real programs with the real HashiCorp Vault and OpenBao, set up
# as docs/vault.md says. The first run downloads them, only for this test, with
# fixed versions and checksums. UCG does not ship them.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ $# = 0 ]; then # both at the same time
  [ -n "${UCG_TEST_DATABASE:-}" ] || { ./scripts/db.sh start; UCG_TEST_DATABASE=$(./scripts/db.sh url); export UCG_TEST_DATABASE; }
  UCG_TEST_PORT=18460 "$0" vault & a=$!; UCG_TEST_PORT=18470 "$0" bao & b=$!
  bad=0; wait $a || bad=1; wait $b || bad=1; exit $bad
fi
kind=$1; port=${UCG_TEST_PORT:-18460}; vport=$((port + 1))
work=$(mktemp -d); pids=(); db=ucg_vault_$$; sql=(psql "$UCG_TEST_DATABASE" -Atqc)
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; "${sql[@]}" "drop database if exists $db with (force)" || true; rm -rf "$work"; }
trap cleanup EXIT
fail() { echo "FAILED ($kind): $*" >&2; tail -n 30 "$work"/*.log >&2 || true; exit 1; }
ok() { echo "ok: $kind: $*"; }

# 1. The program
case $(uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) fail "no test program for this computer" ;; esac
case $kind-$arch in
  vault-amd64) sum=20510e55f84c231b78d216539fa0fc8e0116ce1e67ddd6b0f6d57eb730fc3216 ;;
  vault-arm64) sum=1bb6a68dfd5fb237048c5214efd47456b91ab77783cadcf6e7f71495b5ed5eef ;;
  bao-amd64) sum=07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4 ;;
  bao-arm64) sum=983ce6e4c9bc431d2f8767f72286bb4989859c3526ecc30c529d2c36a7c098b8 ;;
esac
if [ $kind = vault ]; then url=https://releases.hashicorp.com/vault/2.2.3/vault_2.2.3_linux_$arch.zip
else url=https://github.com/openbao/openbao/releases/download/v2.7.4/openbao_2.7.4_linux_$arch.tar.gz; fi
file=.dev/$(basename "$url"); mkdir -p .dev
[ -f "$file" ] || { curl -fsSL -o "$work/download" "$url"; mv "$work/download" "$file"; }
echo "$sum  $file" | sha256sum -c --quiet || fail "the checksum of $file is wrong"
if [ $kind = vault ]; then python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract("vault", sys.argv[2])' "$file" "$work"; else tar -xzf "$file" -C "$work" bao; fi
chmod 700 "$work/$kind"

# 2. UCG with two organisations
"${sql[@]}" "do \$\$ begin create role ucg_test_owner login; exception when duplicate_object or unique_violation then null; end \$\$"
"${sql[@]}" "do \$\$ begin create role ucg_test_server login; exception when duplicate_object or unique_violation then null; end \$\$"
"${sql[@]}" "create database $db owner ucg_test_owner"
admin="${UCG_TEST_DATABASE/ucg_test/$db}"; owner="${admin/user=ucg/user=ucg_test_owner}"
go build -o "$work/bin/" ./cmd/ucg ./cmd/ucg-server ./cmd/ucg-gateway
PATH="$work/bin:$PATH"; i="$work/install"; g="$i/gateway"
echo "a passphrase for tests" > "$work/pass"; chmod 600 "$work/pass"; P=(-passphrase-file "$work/pass")
ucg-server init "${P[@]}" -dir "$i" -gateway site-1 -organisation demo -listen "127.0.0.1:$port" -database "${admin/user=ucg/user=ucg_test_server}" >/dev/null
ucg-server migrate -config "$i/server/server.json" -owner "$owner" >/dev/null
ucg-server organisation init "${P[@]}" -config "$i/server/server.json" -name client-b -gateway site-1 -ca-key "$i/offline/ca.key" -out "$i/gateway-b" -server "https://localhost:$port" >/dev/null
echo '{"environments":{"production":{"gateway":"site-1","projects":["payments"],"min_level":1,"mode":"enforce"}}}' > "$i/offline/demo/policy.json"
ucg-server policy sign "${P[@]}" -policy "$i/offline/demo/policy.json" -key "$i/offline/demo/policy-signing.key" -organisation demo -out "$i/server/organisations/demo/policy.signed.json" >/dev/null

# 3. The vault, with a certificate of its own CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=vault-ca -keyout "$work/ca.pem" -out "$work/vault-ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout "$work/v.pem" -out "$work/v.csr" 2>/dev/null
openssl x509 -req -in "$work/v.csr" -CA "$work/vault-ca.crt" -CAkey "$work/ca.pem" -CAcreateserial -days 2 -extfile <(echo "subjectAltName=DNS:localhost") -out "$work/v.crt" 2>/dev/null
cat > "$work/vault.hcl" <<H
storage "inmem" {}
listener "tcp" {
  address = "127.0.0.1:$vport"
  tls_cert_file = "$work/v.crt"
  tls_key_file = "$work/v.pem"
}
api_addr = "https://localhost:$vport"
disable_mlock = true
H
[ $kind = vault ] || { sed -i /disable_mlock/d "$work/vault.hcl"; echo "audit \"file\" \"log\" { options { file_path = \"$work/audit.txt\" } }" >> "$work/vault.hcl"; }
export VAULT_ADDR="https://localhost:$vport" VAULT_CACERT="$work/vault-ca.crt" HOME="$work"; export BAO_ADDR=$VAULT_ADDR BAO_CACERT=$VAULT_CACERT
"$work/$kind" server -config "$work/vault.hcl" > "$work/vault.log" 2>&1 & pids+=($!)
v() { "$work/$kind" "$@"; }
for _ in $(seq 100); do code=0; v status >/dev/null 2>&1 || code=$?; [ $code = 2 ] && break; sleep 0.1; done
v operator init -key-shares=1 -key-threshold=1 -format=json > "$work/init.json" || fail "vault init"
v operator unseal "$(jq -r '.unseal_keys_b64[0]' "$work/init.json")" >/dev/null
VAULT_TOKEN=$(jq -r .root_token "$work/init.json"); export VAULT_TOKEN BAO_TOKEN=$VAULT_TOKEN
for _ in $(seq 50); do v token lookup >/dev/null 2>&1 && break; sleep 0.1; done
[ $kind = bao ] || v audit enable file file_path="$work/audit.txt" >/dev/null

# The commands of docs/vault.md
{
  v secrets enable -path=secret -version=2 kv
  v auth enable cert
  v policy write ucg-demo-site-1 - <<P
path "secret/data/ucg/demo/site-1/*" { capabilities = ["read"] }
P
  v write auth/cert/certs/ucg-demo-site-1 certificate=@"$i/server/ca.crt" allowed_uri_sans=ucg://gateway/demo/site-1 token_policies=ucg-demo-site-1 token_ttl=60s token_max_ttl=60s
  printf %s "s3cret-in-the-vault" | v kv put secret/ucg/demo/site-1/prod value=-
} >/dev/null || fail "set up the vault"

# 4. A gateway that uses it
mkdir -p "$g/artifacts" "$work/prod"
cat > "$work/deploy.sh" <<'D'
#!/bin/sh
set -eu
[ "$(cat "$UCG_CREDENTIAL_FILE")" = "s3cret-in-the-vault" ]
echo "password is $(cat "$UCG_CREDENTIAL_FILE")"
install -m 644 "$1" "$2/app"
D
chmod 700 "$work/deploy.sh"
jq --arg s "$work/deploy.sh" --arg p "$work/prod" --arg a "$VAULT_ADDR" --arg c "$VAULT_CACERT" 'del(.secret_dir) | .vault={address:$a,ca:$c,role:"ucg-demo-site-1",path:"ucg/demo/site-1"} | .commands=[{project:"payments",environment:"production",artifact:"file",repository:"app.tar",argv:[$s,"{artifact}",$p],credential:"prod",timeout_seconds:30}]' "$g/gateway.json" > "$work/g" && cat "$work/g" > "$g/gateway.json"
UCG_KEY=$(ucg-server key create -config "$i/server/server.json" -project payments -name script 2>/dev/null)
export UCG_KEY UCG_SERVER="https://localhost:$port" UCG_CA="$i/server/ca.crt"
ucg-server run -config "$i/server/server.json" 2>"$work/server.log" & pids+=($!)
for _ in $(seq 50); do curl -s --cacert "$UCG_CA" "$UCG_SERVER/healthz" >/dev/null && break; sleep 0.1; done
ucg-gateway -config "$g/gateway.json" -every 200ms run 2>"$work/gateway.log" & pids+=($!)
release() { # content, expected exit code
  echo "$1" > "$g/artifacts/app.tar"; local code=0
  ucg release request -project payments -environment production -artifact "file:app.tar@$(ucg digest "$g/artifacts/app.tar")" >"$work/out" 2>&1 || code=$?
  cat "$work/out" >> "$work/pipeline.txt"
  [ $code = "$2" ] || fail "release \"$1\" gave $code, not $2: $(cat "$work/out")"
}
count() { jq -rs --arg p "$1" '[.[] | select(.type=="response" and .request.operation!="create" and .request.path==$p and (.error//"")=="")] | length' "$work/audit.txt"; }

release one 0
[ "$(cat "$work/prod/app")" = one ] || fail "wrong content in production"
[ "$(count auth/cert/login)" = 1 ] && [ "$(count secret/data/ucg/demo/site-1/prod)" = 1 ] && [ "$(count auth/token/revoke-self)" = 1 ] || fail "calls in the vault log: $(jq -c "[.type,.request.operation,.request.path,.error]" "$work/audit.txt" | tail -12)"
[ "$(v list -format=json auth/token/accessors | jq length)" = 1 ] || fail "a token of the gateway is still valid"
ok "deployed with a password from the vault: one sign-in, one read, and the token is gone"

login() { curl -sS -o "$work/login" -w '%{http_code}' --cacert "$VAULT_CACERT" "${@}" -d '{"name":"ucg-demo-site-1"}' "$VAULT_ADDR/v1/auth/cert/login"; }
[ "$(login --cert "$g/gateway.crt" --key "$g/gateway.key")" = 200 ] || fail "control: the right certificate was refused"
printf %s "of another gateway" | v kv put secret/ucg/demo/site-2/prod value=- >/dev/null
token=$(jq -r .auth.client_token "$work/login")
reads() { curl -sS -o /dev/null -w '%{http_code}' --cacert "$VAULT_CACERT" -H "X-Vault-Token: $token" "$VAULT_ADDR/v1/secret/data/ucg/demo/$1/prod"; }
[ "$(reads site-1)" = 200 ] && [ "$(reads site-2)" = 403 ] || fail "the policy opens the password of another gateway"
for c in "$i/gateway-b/gateway" "$i/server/server"; do
  code=$(login --cert "$c.crt" --key "$c.key"); [ "$code" != 200 ] && ! grep -q client_token "$work/login" || fail "the vault accepted $c"
done
code=$(login); [ "$code" != 200 ] || fail "the vault accepted no certificate"
ok "another organisation's gateway, the server and no certificate are refused, and so is the password of another gateway"

v kv delete secret/ucg/demo/site-1/prod >/dev/null
release two 12
grep -q "the production credential is not available" "$work/out" && [ "$(cat "$work/prod/app")" = one ] || fail "deleted password: $(cat "$work/out")"
grep -q "read prod: the vault answered 404" "$work/gateway.log" || fail "the log does not say why"
printf %s "s3cret-in-the-vault" | v kv put secret/ucg/demo/site-1/prod value=- >/dev/null
release three 0
ok "deleted password: nothing deployed; a new one works without a restart"

v operator seal >/dev/null
release four 12
[ "$(cat "$work/prod/app")" = three ] || fail "deployed with a sealed vault"
grep -q "answered 503 (sealed" "$work/gateway.log" || fail "the log does not say why"
ok "sealed vault: nothing deployed"
psql "$admin" -Atqc "select data from ucg.audit_events" > "$work/records.txt"
grep -q requested "$work/records.txt" && grep -q deployed "$work/pipeline.txt" || fail "control: nothing to search in"
! grep -rqE "s3cret-in-the-vault|hvs\.|s\.[A-Za-z0-9]{20}" "$work/server.log" "$work/gateway.log" "$work/pipeline.txt" "$work/records.txt" "$i" || fail "the password or a token is in a log or a record"
ok "no password or vault token in any log, record or answer to the pipeline"
