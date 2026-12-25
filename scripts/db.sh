#!/usr/bin/env bash
# A private PostgreSQL for tests, in .dev, without network access or
# administrator rights. Usage: db.sh start | stop | url | reset
set -euo pipefail
cd "$(dirname "$0")/.."
data=$PWD/.dev/pg; sock=/tmp/ucg-dev-$(id -u)-$(pwd -P | cksum | cut -d' ' -f1)
bin=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1 || true)
[ -n "$bin" ] || bin=$(dirname "$(command -v initdb)") || { echo "PostgreSQL is not installed" >&2; exit 1; }
url="postgres:///ucg_test?host=$sock&user=ucg"
stop() { if [ -d "$data" ]; then "$bin/pg_ctl" -D "$data" -m fast stop >/dev/null 2>&1 || true; fi; }
case ${1:-} in
  start)
    # Only this user may enter the socket folder; that is the access control.
    mkdir -p -m 700 "$sock"; [ -O "$sock" ] && [ ! -L "$sock" ] || { echo "$sock belongs to someone else" >&2; exit 1; }
    chmod 700 "$sock"; mkdir -p .dev
    [ -f "$data/PG_VERSION" ] || "$bin/initdb" -D "$data" -U ucg -A trust -E UTF8 --no-locale >/dev/null
    "$bin/pg_ctl" -D "$data" status >/dev/null ||
      "$bin/pg_ctl" -D "$data" -w -l .dev/pg.log -o "-c listen_addresses='' -k '$sock'" start >/dev/null </dev/null ||
      { tail -5 .dev/pg.log >&2; exit 1; }
    "$bin/psql" "postgres:///postgres?host=$sock&user=ucg" -Atqc "select 1 from pg_database where datname='ucg_test'" | grep -q 1 ||
      "$bin/createdb" -h "$sock" -U ucg ucg_test
    echo "ok    database $("$bin/psql" "$url" -Atqc 'show server_version')" ;;
  stop) stop; echo "ok    database stopped" ;;
  url) echo "$url" ;;
  reset) stop; rm -rf "$data"; exec "$PWD/scripts/db.sh" start ;;
  *) sed -n '2,3p' "$0" | cut -c3-; exit 2 ;;
esac
