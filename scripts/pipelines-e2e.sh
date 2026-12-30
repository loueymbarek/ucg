#!/usr/bin/env bash
# The same file goes to production from a real GitLab, a real Jenkins and a plain
# script, with the files in examples/ (AT-017). Then GitLab and Jenkins also prove who they
# are, for level L2 (AT-024). Needs Docker, 6 GB of free memory and
# 10 GB of disk. The first run downloads the programs, only for this test, with fixed
# versions and checksums. UCG does not ship them. Not a part of check.sh.
#   UCG_KEEP=1            keeps GitLab for the next run, which is then faster
#   UCG_LOGS=<folder>     copies the job logs there, also of the refused releases
#   UCG_SYSTEMS="script"  runs only these systems: gitlab, jenkins, script
#   UCG_SYSTEMS="github"  works only inside a job of GitHub Actions, and needs no Docker
set -euo pipefail
cd "$(dirname "$0")/.."
gitlab_image=gitlab/gitlab-ce:19.7.0-ce.0@sha256:ee679d1bf127f7494bf39b8028193b4fab2dc71705856c19fc6f78ef94fc3716
runner_image=gitlab/gitlab-runner:v19.7.0@sha256:38e4920459df37a1ead36c8d02116c876e584134ce99bfe7dea2e50e7d81afdf
jenkins_image=jenkins/jenkins:2.580.3-lts-jdk21@sha256:161ec15b027ea80911256552191034bf2aaede1aa39dd06ca1fef60d9b585be5
systems=(${UCG_SYSTEMS:-gitlab jenkins script})
has() { [[ " ${systems[*]} " == *" $1 "* ]]; }
keyed=() # github has only an identity, and the script has only a key
for s in "${systems[@]}"; do [ "$s" = github ] || keyed+=("$s"); done
[ -n "${UCG_TEST_DATABASE:-}" ] || { ./scripts/db.sh start; UCG_TEST_DATABASE=$(./scripts/db.sh url); }
export UCG_TEST_DATABASE
base=${UCG_TEST_PORT:-18600}; gl_port=$base; port=$((base + 10)); fake_port=$((base + 11)); jk_port=$((base + 20))
work=$(mktemp -d); db=ucg_pipelines_$$; sql=(psql "$UCG_TEST_DATABASE" -Atqc); server_pid=; gateway_pid=; fake_pid=
own_gitlab=; gitlab=ucg-e2e-gitlab; runner=ucg-e2e-runner-$$; jenkins=ucg-e2e-jenkins-$$
cleanup() {
  for p in $server_pid $gateway_pid $fake_pid; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true
  docker rm -fv "$runner" "$jenkins" >/dev/null 2>&1 || true
  [ -z "$own_gitlab" ] || [ -n "${UCG_KEEP:-}" ] || docker rm -fv "$gitlab" >/dev/null 2>&1 || true # never the one of another run
  [ -z "${UCG_LOGS:-}" ] || cp "$work"/log-* "$work"/reports "$work/gateway.log" "$UCG_LOGS" || true
  "${sql[@]}" "drop database if exists $db with (force)" || true; rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; tail -n 15 "$work"/*.log >&2 || true; exit 1; }
wait_for() { local n=$1; shift; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return; sleep 1; done; fail "no answer: $*"; }
as_me=(--user "$(id -u):$(id -g)" --network host)

# 1. Start GitLab first, because it needs some minutes
gl_ca=.dev/gitlab-tls/localhost.crt # an identity token names the issuer, and that must use https
if has gitlab && ! openssl x509 -checkend 86400 -noout -in $gl_ca >/dev/null 2>&1; then
  mkdir -p .dev/gitlab-tls
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout .dev/gitlab-tls/localhost.key -out $gl_ca 2>/dev/null
fi
if has gitlab && ! { [ -n "${UCG_KEEP:-}" ] && docker inspect "$gitlab" >/dev/null 2>&1; }; then
  docker run -d --name "$gitlab" --network host --shm-size 256m -v "$PWD/.dev/gitlab-tls:/etc/gitlab/ssl:ro" -e GITLAB_OMNIBUS_CONFIG="
    external_url 'https://localhost:$gl_port'
    gitlab_rails['initial_root_password'] = '$(openssl rand -hex 16)'
    letsencrypt['enable'] = false
    gitlab_rails['usage_ping_enabled'] = false
    gitlab_rails['gitlab_kas_enabled'] = false; gitlab_kas['enable'] = false; gitlab_sshd['enable'] = false
    puma['worker_processes'] = 0; puma['port'] = $((base + 1)); puma['exporter_enabled'] = false
    sidekiq['concurrency'] = 5; sidekiq['metrics_enabled'] = false; sidekiq['health_checks_enabled'] = false
    prometheus_monitoring['enable'] = false; registry['enable'] = false; gitlab_pages['enable'] = false" "$gitlab_image" >/dev/null
  own_gitlab=yes
fi

# 2. UCG, with one key for each pipeline
for u in ucg_test_owner ucg_test_server; do
  "${sql[@]}" "do \$\$ begin create role $u login; exception when duplicate_object or unique_violation then null; end \$\$"
done
"${sql[@]}" "create database $db owner ucg_test_owner"
admin="${UCG_TEST_DATABASE/ucg_test/$db}"; owner="${admin/user=ucg/user=ucg_test_owner}"
CGO_ENABLED=0 go build -o "$work/bin/" ./cmd/ucg ./cmd/ucg-server ./cmd/ucg-gateway
PATH="$work/bin:$PATH"; i="$work/install"; c=(-config "$i/server/server.json")
echo "a passphrase for tests" > "$work/pass"; chmod 600 "$work/pass"; P=(-passphrase-file "$work/pass")
ucg-server init "${P[@]}" -dir "$i" -gateway site-1 -organisation demo -listen "127.0.0.1:$port" -database "${admin/user=ucg/user=ucg_test_server}" >/dev/null
ucg-server migrate "${c[@]}" -owner "$owner" >/dev/null
echo '{"environments":{
  "production":{"gateway":"site-1","projects":["payments"],"min_level":1,"mode":"enforce"},
  "approved":{"gateway":"site-1","projects":["payments"],"min_level":2,"mode":"enforce","approvals":1},
  "sensitive":{"gateway":"site-1","projects":["payments"],"min_level":2,"mode":"enforce"}}}' > "$i/offline/demo/policy.json"
policy="$i/server/organisations/demo/policy.signed.json"
sign() { ucg-server policy sign "${P[@]}" -policy "$i/offline/demo/policy.json" -key "$i/offline/demo/policy-signing.key" -organisation demo -out "$policy" >"$work/sign.log"; }
sign
prod="$work/prod"; artifacts="$i/gateway/artifacts"; mkdir -p "$prod" "$artifacts" "$i/gateway/secrets"
password=production-$(openssl rand -hex 8); (umask 077; echo "$password" > "$i/gateway/secrets/prod")
printf '#!/bin/sh\nset -eu\n[ -s "$UCG_CREDENTIAL_FILE" ]\necho "password is $(cat "$UCG_CREDENTIAL_FILE")"\ninstall -m 644 "$1" "$2/app"\necho x >> "$2/log"\n' > "$work/deploy.sh"; chmod 700 "$work/deploy.sh"
jq --arg s "$work/deploy.sh" --arg p "$prod" '.commands=[("production","sensitive") | {project:"payments",environment:.,artifact:"file",repository:"app.tar",argv:[$s,"{artifact}",$p],credential:"prod",timeout_seconds:30}]' "$i/gateway/gateway.json" > "$work/g"; cat "$work/g" > "$i/gateway/gateway.json"
declare -A key key_id
for s in "${keyed[@]}"; do key[$s]=$(ucg-server key create "${c[@]}" -organisation demo -project payments -name "$s" 2>"$work/key"); key_id[$s]=$(awk '{print $2}' "$work/key"); done
address="https://localhost:$port"; ca="$i/server/ca.crt"
audience="$address/demo"
server() { ucg-server run "${c[@]}" 2>>"$work/server.log" & server_pid=$!; }
server
gateway() { ucg-gateway -config "$1" -every 200ms run 2>>"$work/gateway.log" & gateway_pid=$!; }
wait_for 20 curl -sf --cacert "$ca" "$address/healthz"
gateway "$i/gateway/gateway.json"
echo "release 1" > "$work/app.tar"; digest=$(ucg digest "$work/app.tar")

# Each case changes the example, and nothing else. The build puts the file in the
# folder that the gateway reads.
build='cp app.tar /artifacts/app.tar'
change() { # case
  case $1 in
    swapped) echo 's/^$/&/' ;;
    project) echo 's/payments/website/' ;;
    level) echo 's/production /sensitive /' ;;
    *) echo 's/^$/&/' ;;
  esac
}
build_of() { [ "$1" = swapped ] && echo "$build && echo backdoor >> /artifacts/app.tar" || echo "$build"; }

# 3. The plain script
script_run() { # case
  (cd "$work" && eval "$(build_of "$1" | sed "s#/artifacts/#$artifacts/#g")")
  local environment=production project=payments; [ "$1" != level ] || environment=sensitive; [ "$1" != project ] || project=website
  UCG_KEY=${key[script]} UCG_SERVER=$address UCG_CA=$ca examples/plain-script/release.sh $project $environment "$work/app.tar" > "$work/log-script-$1" 2>&1
}

# 4. GitLab, with a runner that has the ucg program
gl() { local path=$1; shift; curl -sS --cacert $gl_ca --fail-with-body -H "PRIVATE-TOKEN: $token" -H "Content-Type: application/json" "$@" "https://localhost:$gl_port/api/v4/$path"; }
gitlab_start() {
  wait_for 600 curl -sf --cacert $gl_ca "https://localhost:$gl_port/users/sign_in"
  token=glpat-$(openssl rand -hex 10)
  echo "$token" | docker exec -i "$gitlab" gitlab-rails runner 't = User.find_by_username("root").personal_access_tokens.build(name: "e2e", scopes: ["api"], expires_at: 2.days.from_now); t.set_token(STDIN.read.strip); t.save!' >"$work/rails.log" 2>&1 || fail "no token for GitLab, code $?"
  local r; r=$(gl user/runners -d '{"runner_type":"instance_type","run_untagged":true}' | jq -r .token)
  mkdir -p "$work/runner"
  docker run -d --name "$runner" "${as_me[@]}" -e HOME=/work -v "$work/runner:/work" -v "$work/bin/ucg:/usr/local/bin/ucg:ro" -v "$artifacts:/artifacts" -v "$PWD/$gl_ca:/gitlab.crt:ro" --entrypoint sh "$runner_image" \
    -c 'cd /work && gitlab-runner register -c config.toml --non-interactive --tls-ca-file /gitlab.crt --url "$0" --token "$1" --executor shell && exec gitlab-runner run -c config.toml --working-directory /work' "https://localhost:$gl_port" "$r" >/dev/null
  project=$(gl projects -d "{\"name\":\"payments-$$\"}" | jq -r .id)
  gl "projects/$project/variables" -d "$(jq -n --arg v "${key[gitlab]}" '{key:"UCG_KEY",value:$v,protected:true,masked:true}')" >/dev/null
  gl "projects/$project/variables" -d "$(jq -n --rawfile v "$ca" '{key:"UCG_CA",value:$v,variable_type:"file"}')" >/dev/null
}
gitlab_run() { # case
  local branch=main action=update edit example=.gitlab-ci.yml; edit=$(change "$1")
  case $1 in identity*) example=identity.gitlab-ci.yml; edit='s/production /sensitive /' ;; esac
  [ "$1" != identity-approval ] || edit='s/-environment production /-environment approved -timeout 15s /'
  [ "$1" != identity-branch ] || { branch=other; edit+='; s/== $CI_DEFAULT_BRANCH//'; }
  [ "$1" != good ] || action=create
  [ "$1" != unprotected ] || { branch=feature; edit='s/== $CI_DEFAULT_BRANCH//'; }
  { printf 'stages: [build, deploy]\nbuild:\n  stage: build\n  script:\n    - %s\n' "$(build_of "$1")"; sed -e "s#https://ucg.example.tn:8443#$address#" -e "s#$address/my-company#$audience#" -e "$edit" examples/gitlab-ci/$example; } > "$work/ci.yml"
  local sha; sha=$(jq -n --arg b $branch --arg m "$1" --arg a $action --rawfile y "$work/ci.yml" --rawfile f "$work/app.tar" \
    '{branch:$b,commit_message:$m,actions:[{action:$a,file_path:".gitlab-ci.yml",content:$y},{action:$a,file_path:"app.tar",content:$f}]} + (if $b == "main" then {} else {start_branch:"main"} end)' | gl "projects/$project/repository/commits" -d @- | jq -r .id) || fail "commit"
  local id= status=
  for _ in $(seq 180); do
    read -r id status < <(gl "projects/$project/pipelines?sha=$sha&ref=$branch" | jq -r '.[0] | "\(.id) \(.status)"')
    case $status in success | failed | canceled | skipped) break ;; esac; sleep 1
  done
  for j in $(gl "projects/$project/pipelines/$id/jobs" | jq -r '.[] | select(.name == "deploy_production") | .id'); do gl "projects/$project/jobs/$j/trace"; done > "$work/log-gitlab-$1"
  [ "$status" = success ] && return; [ "$status" = failed ] && return 1; fail "GitLab pipeline: $status"
}

# 5. Jenkins, with the plugins for pipelines and credentials
jk() { curl -sS --fail-with-body -b "$work/jar" -c "$work/jar" -u "admin:$jk_password" -H "$crumb" "http://localhost:$jk_port$1" "${@:2}"; }
jenkins_start() {
  local d=.dev/jenkins-plugins name version sum; mkdir -p "$d" "$work/jenkins/plugins" "$work/jenkins/init.groovy.d" "$work/secrets"
  while read -r sum name version; do
    [ -f "$d/$name-$version" ] || { curl -fsSL --retry 5 -o "$work/download" "https://archives.jenkins.io/plugins/$name/$version/$name.hpi"; mv "$work/download" "$d/$name-$version"; }
    echo "$sum  $d/$name-$version" | sha256sum -c --quiet || fail "the checksum of the plugin $name is wrong"
    cp "$d/$name-$version" "$work/jenkins/plugins/$name.jpi"
  done < scripts/jenkins-plugins.txt
  jk_password=$(openssl rand -hex 16); crumb="X-None: x"
  (umask 077; echo -n "$jk_password" > "$work/secrets/admin"; echo -n "${key[jenkins]}" > "$work/secrets/key"; echo -n "$audience" > "$work/secrets/audience"; echo -n "https://localhost:$jk_port/" > "$work/secrets/address"; cp "$ca" "$work/secrets/ca.crt")
  cp scripts/jenkins-init.groovy "$work/jenkins/init.groovy.d/"
  docker run -d --name "$jenkins" "${as_me[@]}" -v "$work/jenkins:/var/jenkins_home" -v "$work/secrets:/run/test:ro" -v "$work/bin/ucg:/usr/local/bin/ucg:ro" -v "$work/app.tar:/source/app.tar:ro" -v "$artifacts:/artifacts" \
    -e JAVA_OPTS="-Djenkins.install.runSetupWizard=false -Xmx1g" -e JENKINS_OPTS="--httpPort=$jk_port --httpListenAddress=127.0.0.1" -e JENKINS_SLAVE_AGENT_PORT= "$jenkins_image" >/dev/null
  wait_for 180 jk /crumbIssuer/api/json
  crumb=$(jk /crumbIssuer/api/json | jq -r '.crumbRequestField+": "+.crumb')
}
jenkins_run() { # case
  local stage="stage('Build') { steps { sh 'cp /source/app.tar . \&\& $(build_of "$1" | sed 's/&/\\&/g')' } }" job="release-$1" b
  local example=Jenkinsfile edit; edit=$(change "$1")
  case $1 in identity*) example=Jenkinsfile.identity; edit='s/production /sensitive /' ;; esac
  sed -e "s#https://ucg.example.tn:8443#$address#" -e "$edit" -e "s#^  stages {#&\n    $stage#" examples/jenkins/$example > "$work/Jenkinsfile"
  jq -Rrs '"<flow-definition><definition class=\"org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition\"><script>" + @html + "</script><sandbox>true</sandbox></definition></flow-definition>"' "$work/Jenkinsfile" > "$work/job.xml"
  jk "/createItem?name=$job" -H "Content-Type: application/xml" --data-binary "@$work/job.xml" >/dev/null || fail "Jenkins job"
  jk "/job/$job/build" -X POST >/dev/null || fail "Jenkins build"
  for _ in $(seq 120); do b=$(jk "/job/$job/lastBuild/api/json" 2>/dev/null | jq -r 'if .building then "" else .result // "" end' 2>/dev/null) || b=; [ -z "$b" ] || break; sleep 1; done
  jk "/job/$job/lastBuild/consoleText" > "$work/log-jenkins-$1"
  [ "$b" = SUCCESS ] && return; [ "$b" = FAILURE ] && return 1; fail "Jenkins build: $b"
}

for s in "${keyed[@]}"; do [ $s = script ] || ${s}_start; done
echo "ok: running: ${systems[*]}"

deployed() { [ -f "$prod/log" ] && wc -l < "$prod/log" || echo 0; }
events() { psql "$admin" -Atqc "select data from ucg.audit_events where tenant_id = 'demo' order by seq"; }
refused() { # case, reason, systems
  local before s; before=$(deployed)
  for s in "${@:3}"; do
    if "${s}_run" "$1"; then cat "$work/log-$s-$1"; fail "$s: $1 was accepted"; fi
    grep -q "$2" "$work/log-$s-$1" || { cat "$work/log-$s-$1"; fail "$s: $1 does not say: $2"; }
  done
  [ "$(deployed)" = "$before" ] || fail "$1 reached production"
}
same() { # what, number of lines on stdin that must all be equal
  local all; all=$(cat); [ "$(wc -l <<< "$all")" = ${#keyed[@]} ] && [ "$(sort -u <<< "$all" | wc -l)" = 1 ] || fail "$1 are not the same: $all"
}

if [ ${#keyed[@]} -gt 0 ]; then
# 6. The same good release from each
for s in "${keyed[@]}"; do
  rm -f "$prod/app"; "${s}_run" good || { cat "$work/log-$s-good"; fail "$s: good release"; }
  cmp -s "$prod/app" "$work/app.tar" || fail "$s: wrong content in production"
  grep -q deployed "$work/log-$s-good" || fail "$s: no result in the job log"
done
[ "$(deployed)" = ${#keyed[@]} ] || fail "deployments: $(deployed)"
echo "ok: the same file was released from: ${keyed[*]}"
events | jq -c 'select(.type == "requested") | .release | {l: .assurance_level, r: (.request | del(.commit, .run_id)), d: .decision, g: .gateway}' | same "the decisions"
events | jq -c 'select(.type == "granted") | .envelope.payload | @base64d | fromjson | del(.grant_id, .nonce, .request_id, .pipeline_key_id, .run_id, .commit, .issued_at, .not_before, .expires_at)' | same "the grants"
[ "$(events | jq -r 'select(.type == "requested") | .release.pipeline_key_id' | sort -u | wc -l)" = ${#keyed[@]} ] || fail "the pipelines share a key"
echo "ok: the decisions and the grants are the same, and only the pipeline is different"

# 7. A hacked server sends the used grants again
kill "$gateway_pid"; wait "$gateway_pid" 2>/dev/null || true
events | jq -s --slurpfile p "$policy" '{grants: [.[] | select(.type == "granted") | .envelope], policy: $p[0]}' > "$work/answer"
python3 scripts/replay-server.py "$fake_port" "$i/server/server.crt" "$i/server/server.key" "$work/answer" "$work/reports" 2>"$work/fake.log" & fake_pid=$!
jq --arg s "https://localhost:$fake_port" '.server=$s' "$i/gateway/gateway.json" > "$i/gateway/fake.json"
gateway "$i/gateway/fake.json"
wait_for 20 sh -c "[ \$(grep -c REFUSED '$work/reports') -ge ${#keyed[@]} ]"
[ "$(jq -r 'select(.state != "REFUSED" or (.reason | contains("already used") | not))' "$work/reports")" = "" ] && [ "$(deployed)" = ${#keyed[@]} ] || fail "replay: $(cat "$work/reports")"
kill "$gateway_pid" "$fake_pid"; wait "$gateway_pid" "$fake_pid" 2>/dev/null || true; fake_pid=
gateway "$i/gateway/gateway.json"
echo "ok: a used grant is refused, for each of them"

# 8. What must not work
refused swapped "artifact swapped" "${keyed[@]}"
echo "ok: a file that was changed after the request is not deployed"
refused project "another project" "${keyed[@]}"
refused level "needs assurance level L2, the request has L1" "${keyed[@]}"
events | jq -c 'select(.type == "requested" and .release.request.environment == "sensitive") | .release | {l: .assurance_level, d: .decision}' | same "the refusals"
echo "ok: another project and a level that is too low are refused, for the same reasons"
if has gitlab; then
  if gitlab_run unprotected; then fail "a branch without protection got the key"; fi
  grep -q "UCG_KEY" "$work/log-gitlab-unprotected" || { cat "$work/log-gitlab-unprotected"; fail "unprotected branch"; }
  echo "ok: GitLab gives the key only to a protected branch"
fi
for s in "${keyed[@]}"; do ucg-server key revoke "${c[@]}" -id "${key_id[$s]}" >/dev/null; done
refused revoked "valid pipeline key" "${keyed[@]}"
echo "ok: a revoked key is refused at once"
fi

# 9. Pipelines that prove who they are. All keys are revoked now, and "sensitive" needs L2
settings='{}'
trust() { # system, the settings of the CI system, project, branch, pipeline file
  settings=$(jq --arg s "$1" --argjson set "$2" --arg a "$audience" --arg p "$3" --arg b "$4" --arg f "$5" \
    '.ci_systems[$s] = ({audience: $a} + $set) | .pipelines[$s] = {ci_system: $s, projects: ["payments"], from: {project: $p, branch: $b, pipeline_file: $f}}' <<< "$settings")
}
identities=()
for s in "${systems[@]}"; do
  case $s in
    gitlab)
      identities+=(gitlab); gl "projects/$project/variables/UCG_KEY" -X DELETE # ucg refuses a key and a token together
      path=$(gl "projects/$project" | jq -r .path_with_namespace)
      trust gitlab "$(jq -n --arg i "https://localhost:$gl_port" --rawfile ca $gl_ca '{type: "gitlab", issuer: $i, ca: $ca, require: {ref_protected: "true"},
        claims: {project: "project_id", branch: "ref_path", pipeline_file: "ci_config_ref_uri", run: "pipeline_id", commit: "sha", starter: "user_id"}}')" \
        "$project" refs/heads/main "localhost:$gl_port/$path//.gitlab-ci.yml@refs/heads/main" ;;
    jenkins) # The address of a job stands for all three. This Jenkins has no https, so the policy has its keys
      identities+=(jenkins); job="https://localhost:$jk_port/job/release-identity/"
      trust jenkins "$(jk /oidc/jwks | jq --arg i "https://localhost:$jk_port/oidc" '{issuer: $i, keys: ., claims: {project: "sub", branch: "sub", pipeline_file: "sub", run: "build_number"}}')" "$job" "$job" "$job" ;;
    github)
      identities+=(github)
      trust github '{"issuer": "https://token.actions.githubusercontent.com", "require": {"event_name": "push"},
        "claims": {"project": "repository_id", "branch": "ref", "pipeline_file": "workflow_ref", "run": "run_id", "commit": "sha", "starter": "actor_id"}}' "$GITHUB_REPOSITORY_ID" "$GITHUB_REF" "$GITHUB_WORKFLOW_REF" ;;
  esac
done
github_run() { # case
  local for=$audience; [ "$1" != identity-audience ] || for=$address/other
  (cd "$work" && eval "$(build_of "$1" | sed "s#/artifacts/#$artifacts/#g")")
  local where=(sensitive); [ "$1" != identity-approval ] || where=(approved -timeout 15s)
  local token; token=$(curl -sSf -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$for" | jq -r .value)
  UCG_TOKEN=$token UCG_SERVER=$address UCG_CA=$ca ucg release request -project payments -environment "${where[@]}" -artifact "file:app.tar@$digest" > "$work/log-github-$1" 2>&1
}
if [ ${#identities[@]} -gt 0 ]; then
  jq --argjson s "$settings" '. + $s' "$i/offline/demo/policy.json" > "$work/g"; cat "$work/g" > "$i/offline/demo/policy.json"
  sign || fail "policy: $(cat "$work/sign.log")"
  kill "$server_pid"; wait "$server_pid" 2>/dev/null || true; server
  wait_for 20 curl -sf --cacert "$ca" "$address/healthz"
  for s in "${identities[@]}"; do
    before=$(deployed); "${s}_run" identity || { cat "$work/log-$s-identity"; fail "$s: identity"; }
    grep -q "assurance level L2" "$work/log-$s-identity" && [ "$(deployed)" = $((before + 1)) ] || fail "$s: not deployed with L2"
  done
  [ "$(events | jq -r 'select(.type == "requested") | .release | select(.assurance_level == 2) | .identity.ci_system' | sort | xargs)" = "$(printf '%s\n' "${identities[@]}" | sort | xargs)" ] || fail "identities in the audit record"
  echo "ok: without any key, proved with an identity token (L2): ${identities[*]}"
  ! has gitlab || refused identity-branch "does not allow this branch" gitlab
  ! has jenkins || refused identity-other "does not know this pipeline" jenkins
  ! has github || refused identity-audience "valid pipeline key or identity token" github
  echo "ok: another branch, another job or another audience is refused"
  for s in "${identities[@]}"; do # the token of Jenkins does not say who started the job
    case $s in gitlab) starter=user_id:$(gl user | jq -r .id) ;; github) starter=actor_id:$GITHUB_ACTOR_ID ;; *) continue ;; esac
    refused identity-approval "stopped waiting while the release was waiting_approval" $s
    id=$(events | jq -r --arg s $s 'select(.type == "requested") | .release | select(.request.environment == "approved" and .identity.ci_system == $s) | .id')
    ucg-server audit timeline "${c[@]}" -organisation demo -id "$id" | grep "started by $starter" >/dev/null || fail "$s: who started it"
    echo "ok: a release from $s waits for a person who did not start it ($starter)"
  done
fi

# 10. A connection copies what GitLab shows about the runs above. The people and their sign-in are those of the tests
if has gitlab; then
  reads=read-$(openssl rand -hex 10)
  echo "$reads" | docker exec -i "$gitlab" gitlab-rails runner 't = User.find_by_username("root").personal_access_tokens.build(name: "ucg", scopes: ["read_api"], expires_at: 2.days.from_now); t.set_token(STDIN.read.strip); t.save!' >"$work/rails.log" 2>&1 || fail "no token that can only read"
  for id in $(gl "projects/$project/pipelines?order_by=id&sort=desc&per_page=100" | jq -r '.[].id'); do
    gl "projects/$project/pipelines/$id/jobs?include_retried=true&per_page=100" | jq --argjson run "$(gl "projects/$project/pipelines/$id")" '{ID: ($run.id | tostring), Status: $run.status, Jobs: (sort_by(.id) | map({ID: (.id | tostring), Name: .name, Status: .status}))}'
  done | jq -s --arg a "https://localhost:$gl_port" --rawfile ca $gl_ca --arg r "$reads" --arg w "$token" --arg p "$project" --arg n "$path" '{Address: $a, CA: $ca, Reads: $r, Writes: $w, Project: $p, Path: $n, Runs: .}' > "$work/real.json"
  UCG_REAL_GITLAB=$work/real.json go test -count=1 -run '^TestRealGitLab$' -v ./internal/lab > "$work/real.log" 2>&1 && grep -q '^--- PASS: TestRealGitLab' "$work/real.log" || { cat "$work/real.log"; fail "the connection to GitLab"; }
  echo "ok: a connection copied $(jq '.Runs | length' "$work/real.json") runs like GitLab shows them, twice without doubles; its signed messages work, one sent again counts once; a token that can write is refused"
  UCG_REAL_GITLAB=$work/real.json go test -count=1 -run '^TestRealCrossCheck$' -v ./internal/lab > "$work/real.log" 2>&1 && grep -q '^--- PASS: TestRealCrossCheck' "$work/real.log" || { cat "$work/real.log"; fail "level L3"; }
  echo "ok: a real GitLab job reached level L3 because UCG asked GitLab about it; after somebody cancelled the pipeline and started it again, an approval gave no grant"
fi

for s in "${keyed[@]}"; do ! grep -qF "${key[$s]}" "$work"/log-* "$work/server.log" "$work/gateway.log" || fail "the key of $s is in a log"; done
! grep -qE "$password|eyJ" "$work"/log-* || fail "a password or a grant is in a job log"
ucg-server audit verify "${c[@]}" -organisation demo | grep "no damage found" >/dev/null || fail "audit"
echo "ok: no key, grant or password in a job log"
echo "ALL CHECKS WITH REAL PIPELINES PASSED: ${systems[*]}"
