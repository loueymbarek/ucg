#!/usr/bin/env bash
# People sign in through a real Keycloak, set up as docs/sign-in.md says. Needs
# Java 21. The first run downloads Keycloak (170 MB), only for this test, with a
# fixed version and checksum. UCG does not ship it. Not a part of check.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -n "${UCG_TEST_DATABASE:-}" ] || { ./scripts/db.sh start; UCG_TEST_DATABASE=$(./scripts/db.sh url); }
port=${UCG_TEST_PORT:-18480}; kport=$((port + 1)); work=$(mktemp -d); pids=(); db=ucg_keycloak_$$; sql=(psql "$UCG_TEST_DATABASE" -Atqc)
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; "${sql[@]}" "drop database if exists $db with (force)" || true; rm -rf "$work"; }
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; tail -n 30 "$work"/*.log >&2 || true; exit 1; }

file=.dev/keycloak-26.8.4.tar.gz; mkdir -p .dev
[ -f $file ] || { curl -fsSL -o "$work/download" https://github.com/keycloak/keycloak/releases/download/26.8.4/keycloak-26.8.4.tar.gz; mv "$work/download" $file; }
echo "2668ac3b86df262d3ee1356ab90610606d2648ef7f0cce7b718d62be52e9f9cd  $file" | sha256sum -c --quiet || fail "the checksum of $file is wrong"
mkdir "$work/kc"; tar -xzf $file -C "$work/kc" --strip-components=1

# 1. UCG with two organisations
for u in ucg_test_owner ucg_test_server; do
  "${sql[@]}" "do \$\$ begin create role $u login; exception when duplicate_object or unique_violation then null; end \$\$"
done
"${sql[@]}" "create database $db owner ucg_test_owner"
admin="${UCG_TEST_DATABASE/ucg_test/$db}"; owner="${admin/user=ucg/user=ucg_test_owner}"
go build -o "$work/bin/" ./cmd/ucg-server
PATH="$work/bin:$PATH"; i="$work/install"
echo "a passphrase for tests" > "$work/pass"; chmod 600 "$work/pass"; P=(-passphrase-file "$work/pass")
ucg-server init "${P[@]}" -dir "$i" -gateway site-1 -organisation demo -listen "127.0.0.1:$port" -database "${admin/user=ucg/user=ucg_test_server}" >/dev/null
ucg-server migrate -config "$i/server/server.json" -owner "$owner" >/dev/null
ucg-server organisation add -owner "$owner" -name client-b
ucg-server organisation init "${P[@]}" -config "$i/server/server.json" -name client-b -gateway site-1 -ca-key "$i/offline/ca.key" -out "$i/gateway-b" -server "https://localhost:$port" >/dev/null
# One CA of the company, for UCG and for Keycloak
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=company-ca -keyout "$work/ca.pem" -out "$work/company-ca.crt" 2>/dev/null
# A normal certificate, because browsers do not accept the one of UCG
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout "$i/server/web.key" -out "$work/w.csr" 2>/dev/null
openssl x509 -req -in "$work/w.csr" -CA "$work/company-ca.crt" -CAkey "$work/ca.pem" -CAcreateserial -days 2 -extfile <(echo "subjectAltName=DNS:localhost") -out "$i/server/web.crt" 2>/dev/null
jq --arg a "https://localhost:$port" '.organisations+=["client-b"] | .public_address=$a | .cert="web.crt" | .key="web.key"' "$i/server/server.json" > "$work/s"; cat "$work/s" > "$i/server/server.json"
for o in demo client-b; do
  echo '{"environments":{"production":{"gateway":"site-1","projects":["payments"],"min_level":1,"mode":"enforce","approvals":1}}}' > "$i/offline/$o/policy.json"
  ucg-server policy sign "${P[@]}" -policy "$i/offline/$o/policy.json" -key "$i/offline/$o/policy-signing.key" -organisation $o -out "$i/server/organisations/$o/policy.signed.json" >/dev/null
done

# 2. Keycloak with a realm for each organisation
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout "$work/k.pem" -out "$work/k.csr" 2>/dev/null
openssl x509 -req -in "$work/k.csr" -CA "$work/company-ca.crt" -CAkey "$work/ca.pem" -CAcreateserial -days 2 -extfile <(echo "subjectAltName=DNS:localhost") -out "$work/k.crt" 2>/dev/null
mkdir -p "$work/kc/data/import"
for o in demo client-b; do
  secret=$(openssl rand -hex 24)
  jq -n --arg o $o --arg s "$secret" --arg r "https://localhost:$port/auth/callback/$o" '{realm:$o,enabled:true,sslRequired:"all",
    clients:[{clientId:"ucg",secret:$s,publicClient:false,standardFlowEnabled:true,directAccessGrantsEnabled:false,redirectUris:[$r],attributes:{"pkce.code.challenge.method":"S256"}}],
    users:[{username:"amira",enabled:true,emailVerified:true,email:"amira@\($o).example",firstName:"Amira",lastName:$o,credentials:[{type:"password",value:"pass-of-\($o)"}]},
      {username:"karim",enabled:true,emailVerified:true,email:"karim@\($o).example",firstName:"Karim",lastName:$o,credentials:[{type:"password",value:"pass-of-karim"}]}]}' > "$work/kc/data/import/$o.json"
  (umask 077; echo "$secret" > "$i/server/organisations/$o/sign-in.secret")
  cp "$work/company-ca.crt" "$i/server/organisations/$o/"
  jq -n --arg i "https://localhost:$kport/realms/$o" '{issuer:$i,client_id:"ucg",ca:"company-ca.crt",acr_values:["1"]}' > "$i/server/organisations/$o/sign-in.json"
done
"$work/kc/bin/kc.sh" start-dev --import-realm --http-host=127.0.0.1 --http-port=$((port + 2)) --https-port=$kport --hostname="https://localhost:$kport" \
  --https-certificate-file="$work/k.crt" --https-certificate-key-file="$work/k.pem" > "$work/keycloak.log" 2>&1 & pids+=($!)
start() { ucg-server run -config "$i/server/server.json" 2>>"$work/server.log" & pids[1]=$!; for _ in $(seq 50); do curl -s --cacert "$work/company-ca.crt" "https://localhost:$port/healthz" >/dev/null && break; sleep 0.1; done; }
start
for _ in $(seq 240); do curl -sf --cacert "$work/company-ca.crt" "https://localhost:$kport/realms/client-b/.well-known/openid-configuration" >/dev/null && break; sleep 0.5; done

# 3. A person with a browser
web() { local jar=$1; shift; curl -sSL --cacert "$work/company-ca.crt" -b "$work/$jar" -c "$work/$jar" "$@"; }
login() { # cookie jar, organisation, password, user
  local form; form=$(web "$1" "https://localhost:$port/auth/login/$2" | grep -oE 'action="[^"]+"' | head -1 | cut -d'"' -f2 | sed 's/&amp;/\&/g')
  [ -n "$form" ] || fail "no sign-in page for $2"
  web "$1" --data-urlencode "username=${4:-amira}" --data-urlencode "password=$3" "$form"
}
me() { web "$1" "https://localhost:$port/api/v1/me"; }
login a demo pass-of-demo | grep 'id="app"' >/dev/null && [ "$(me a | jq -r .name)" = "Amira demo" ] || fail "sign-in"
login b client-b pass-of-client-b | grep 'id="app"' >/dev/null && [ "$(me b | jq -r .name)" = "Amira client-b" ] || fail "sign-in of client-b"
[ "$(me a | jq -r '.organisation+" "+.issuer')" = "demo https://localhost:$kport/realms/demo" ] || fail "me: $(me a)"
[ "$(me a | jq -r .subject)" != "$(me b | jq -r .subject)" ] || fail "two people with the same ID"
echo "ok: people of two organisations sign in, each at their own provider"
no() { if "${@:2}" >/dev/null 2>"$work/out"; then fail "accepted: $1"; fi; grep -q "$1" "$work/out" || fail "$1: $(cat "$work/out")"; }
stop() { kill "${pids[1]}"; wait "${pids[1]}" 2>/dev/null || true; }
code() { web "$1" -o /dev/null -w '%{http_code}' "https://localhost:$port$2"; }
id=$(me a | jq -r .subject)
[ "$(code a /api/v1/members)" = 403 ] || fail "a person without a role manages members"
no "stop the server first" ucg-server member add -config "$i/server/server.json" -organisation demo -owner "$id"
stop; ucg-server member add -config "$i/server/server.json" -organisation demo -owner "$id" >/dev/null; start
[ "$(me a | jq -r .role)" = tenant-owner ] && [ "$(code a /api/v1/members)" = 200 ] && [ "$(code b /api/v1/members)" = 403 ] || fail "the first owner"
web a -X PUT -d '{"role":"developer","projects":["payments"]}' "https://localhost:$port/api/v1/members/somebody" | grep -q '"developer"' || fail "add a member"
web a "https://localhost:$port/api/v1/audit" | jq -e --arg p "person $id" '[.events[] | select(.actor == $p and .action == "member changed")] | length == 1' >/dev/null || fail "audit of members"
echo "ok: the first owner is made on the server, and adds others through the API"
login k demo pass-of-karim karim | grep 'id="app"' >/dev/null && [ "$(me k | jq -r .name)" = "Karim demo" ] || fail "sign-in of karim"
key=$(ucg-server key create -config "$i/server/server.json" -organisation demo -project payments -name e2e 2>/dev/null)
release() { curl -sS --cacert "$work/company-ca.crt" -H "Authorization: Bearer $key" -d "{\"project\":\"payments\",\"environment\":\"production\",\"artifact\":\"file:app.tar@sha256:$(printf '%064d' 1)\"}" "https://localhost:$port/api/v1/release-requests"; }
r=$(release); rel=$(jq -r .id <<< "$r")
[ "$(jq -r '.status+" "+(.decision.approvals|tostring)' <<< "$r")" = "waiting_approval 2" ] || fail "a key needs two approvals: $r"
approve() { web "$1" -d '{"decision":"approve"}' "https://localhost:$port/api/v1/release-requests/$rel/approvals" | jq -r '.status // .error.code'; }
may='"role":"platform-engineer","all_projects":true,"approves":["production"]'
[ "$(approve a) $(approve k)" = "NOT_ALLOWED NOT_ALLOWED" ] || fail "approved without the right"
web a -X PUT -d "{$may}" "https://localhost:$port/api/v1/members/$(me k | jq -r .subject)" | grep -q approves || fail "give karim the right"
web a -X PUT -d '{"role":"tenant-owner","all_projects":true,"approves":["production"]}' "https://localhost:$port/api/v1/members/$id" | grep -q OWN_APPROVALS || fail "an owner took the right alone"
stop; ucg-server member add -config "$i/server/server.json" -organisation demo -owner "$id" -approves production >/dev/null; start
[ "$(approve k) $(approve k) $(approve a)" = "waiting_approval waiting_approval pending" ] || fail "two people approve"
ucg-server audit timeline -config "$i/server/server.json" -organisation demo -id "$rel" | grep "person $id .*approved.*enough approvals" >/dev/null || fail "approvals in the audit record"
echo "ok: a release waits until two different people approve"
login c demo pass-of-client-b >/dev/null; [ "$(me c | jq -r .error.code)" = UNAUTHENTICATED ] || fail "a wrong password"
echo "ok: a person of client-b cannot sign in at demo"
stop; start
[ "$(me a | jq -r .organisation)" = demo ] || fail "after a restart"
grep __Host-ucg_session "$work/a" > "$work/stolen" || fail "no session cookie"
web a -X POST "https://localhost:$port/auth/logout" | grep -q "signed out" || fail "sign out"
[ "$(curl -s --cacert "$work/company-ca.crt" -b "$(awk '{print $6"="$7}' "$work/stolen")" "https://localhost:$port/api/v1/me" | jq -r .error.code)" = UNAUTHENTICATED ] || fail "an old cookie works"
[ "$(me b | jq -r .organisation)" = client-b ] || fail "the other person was signed out"
echo "ok: a session continues after a restart, and its cookie is useless after sign-out"
jq '.acr_values=["2"]' "$i/server/organisations/demo/sign-in.json" > "$work/s"; cat "$work/s" > "$i/server/organisations/demo/sign-in.json"
stop; start
login d demo pass-of-demo | grep -q "not strong enough" || fail "a password alone was accepted"
[ "$(me d | jq -r .error.code)" = UNAUTHENTICATED ] || fail "a password alone gave a session"
echo "ok: without the required strength nobody signs in"
ucg-server audit verify -config "$i/server/server.json" -organisation demo | grep "no damage found" >/dev/null || fail "audit"
for w in signed_in signed_out; do [ "$(psql "$admin" -Atqc "select count(*) from ucg.audit_events where tenant_id = 'demo' and data->>'type' = '$w' and data->'person'->>'subject' = '$id'")" = 1 ] || fail "audit: $w"; done
for o in demo client-b; do ! grep -qF "$(cat "$i/server/organisations/$o/sign-in.secret")" "$work/server.log" || fail "the client secret is in the log"; done
! grep -qE 'eyJ|pass-of|ucg_session' "$work/server.log" || fail "a secret is in the log"
echo "ALL SIGN-IN CHECKS WITH KEYCLOAK PASSED"
