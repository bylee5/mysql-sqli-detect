#!/usr/bin/env bash
# Phase 3: sqlmap against a deliberately vulnerable app, with sqli_detect in
# the server. Measures, per sqlmap technique, how many of the injected
# statements the plugin logged.
#
#   MYSQL_VERSION=8.4.13 bash tests/sqlmap/run.sh      (after scripts/build.sh)
#   ONLY=union,error bash tests/sqlmap/run.sh         (some scenarios)
#
# Isolation: mysqld, the app and sqlmap share one Docker network created with
# --internal (no route out of the host) and no container publishes a port.
# Only the image builds below use the network (python base image, pip).
#
# Output: out/sqlmap/mysql-<version>/<scenario>.{app.jsonl,det.jsonl,sqlmap.txt}
#         out/sqlmap/mysql-<version>/report.md   (tests/sqlmap/report.py)
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/tests/sqlmap"
# docker build needs a native path for the context (MSYS_NO_PATHCONV is set)
CTX="$(cygpath -m "$HERE" 2>/dev/null || echo "$HERE")"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
# keep a copy of the output; bash scripts/results.sh collects the copies
RESULT_FILE="${RESULT_FILE:-$ROOT/out/results/sqlmap-mysql-$MYSQL_VERSION.txt}"
mkdir -p "$(dirname "$RESULT_FILE")"
exec > >(tee "$RESULT_FILE") 2>&1
OUT="$ROOT/out/mysql-$MYSQL_VERSION"
RES="$ROOT/out/sqlmap/mysql-$MYSQL_VERSION"
NET=sd-sqlmap-net
DB=sd-sm-db
APP=sd-sm-app
PLUGIN_DIR=/usr/lib64/mysql/plugin
LOG=/var/lib/mysql/sqli_detect.log
URL="http://$APP:8080"

[ -f "$OUT/sqli_detect.so" ] || { echo "missing $OUT/sqli_detect.so: run MYSQL_VERSION=$MYSQL_VERSION bash scripts/build.sh"; exit 1; }
rm -rf "$RES"; mkdir -p "$RES"

# name | url | sqlmap options
SCENARIOS=(
  "default|$URL/item?id=1|"
  "boolean|$URL/item?id=1|--technique=B"
  "error|$URL/item?id=1|--technique=E"
  "union|$URL/item?id=1|--technique=U"
  "time|$URL/blind?id=1|--technique=T"
  "stacked|$URL/stack?id=1|--technique=S"
  "string|$URL/user?name=alice|--technique=BEU"
  "like|$URL/search?q=Dune|--technique=BEU"
  "orderby|$URL/sort?sort=id|--technique=BET"
  "blind_bool|$URL/blind?id=1|--technique=B"
  "level5|$URL/item?id=1|--level=5 --risk=3 --technique=BEUT"
  "dump|$URL/item?id=1|--technique=U --dump -T users"
  "dump_blind|$URL/blind?id=1|--technique=B --dump -T users -C username"
  "tamper_space2comment|$URL/item?id=1|--technique=BU --tamper=space2comment"
  "tamper_between_randomcase|$URL/item?id=1|--technique=BU --tamper=between,randomcase"
  "tamper_versioned|$URL/item?id=1|--technique=BU --tamper=versionedmorekeywords"
  "tamper_charunicode|$URL/user?name=alice|--technique=BU --tamper=space2mysqldash,equaltolike"
  "tamper_hex|$URL/item?id=1|--technique=BEU --hex"
)

echo "== images"
docker build -q -f "$CTX/app.Dockerfile" -t sd-sm-app "$CTX" >/dev/null || exit 1
docker build -q -f "$CTX/sqlmap.Dockerfile" -t sd-sm-sqlmap "$CTX" >/dev/null || exit 1
SQLMAP_VERSION=$(docker run --rm --network none sd-sm-sqlmap --version 2>/dev/null | tail -1)
echo "sqlmap $SQLMAP_VERSION"

cleanup() {
  [ -n "${KEEP:-}" ] && return
  docker rm -f $DB $APP >/dev/null 2>&1
  docker network rm $NET >/dev/null 2>&1
}
trap cleanup EXIT
docker rm -f $DB $APP >/dev/null 2>&1
docker network rm $NET >/dev/null 2>&1
docker network create --internal $NET >/dev/null || exit 1
[ "$(docker network inspect -f '{{.Internal}}' $NET)" = true ] || { echo "network is not internal"; exit 1; }

docker run -d --name $DB --network $NET -e MYSQL_ROOT_PASSWORD=root \
  -v "$OUT/sqli_detect.so:$PLUGIN_DIR/sqli_detect.so:ro" \
  mysql:$MYSQL_VERSION --plugin-load-add=sqli_detect.so >/dev/null || exit 1
sql() { docker exec $DB mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>/dev/null; }
for _ in $(seq 1 100); do sql "SELECT 1" >/dev/null && break; sleep 3; done
docker exec -i $DB mysql -h127.0.0.1 -uroot -proot < "$ROOT/tests/corpus/schema.sql" 2>/dev/null || { echo "schema failed"; exit 1; }
docker run -d --name $APP --network $NET -e DB_HOST=$DB sd-sm-app >/dev/null || exit 1
sleep 2

# A detection must be on disk before the scenario boundary is taken: wait
# until the plugin has handled everything (inspected stops moving) and the
# writer has flushed (it flushes at least every second).
settle() {
  local a b
  a=$(sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_inspected'" | awk '{print $2}')
  for _ in $(seq 1 30); do
    sleep 1.5
    b=$(sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_inspected'" | awk '{print $2}')
    [ "$a" = "$b" ] && break
    a=$b
  done
  sleep 1.5
}
lines_of() { docker exec $DB sh -c "cat $LOG 2>/dev/null | wc -l"; }
app_lines() { docker logs $APP 2>/dev/null | wc -l; }
# fresh session state per scenario: reinstalling the plugin clears the
# session tracker (each scenario is one sqlmap run from the same app user)
reset_plugin() {
  sql "UNINSTALL PLUGIN sqli_detect"
  sql "INSTALL PLUGIN sqli_detect SONAME 'sqli_detect.so'"
}

echo "== benign traffic through the app"
docker exec $APP python -c "
import urllib.request as u
for p in ['/item?id=1','/item?id=2','/user?name=alice','/user?name=bob','/search?q=Dune',
          '/search?q=road','/blind?id=3','/sort?sort=name','/sort?sort=price%20DESC','/stack?id=1']*5:
    try: u.urlopen('http://127.0.0.1:8080'+p).read()
    except Exception as e: print(p, e)
"
settle
benign_det=$(lines_of)
echo "benign requests: 50, detections: $benign_det"
echo "$benign_det" > "$RES/benign_detections"
docker logs $APP 2>/dev/null > "$RES/benign.app.jsonl"

for s in "${SCENARIOS[@]}"; do
  IFS='|' read -r name url opts <<< "$s"
  if [ -n "${ONLY:-}" ] && [[ ",$ONLY," != *",$name,"* ]]; then continue; fi
  reset_plugin
  d0=$(lines_of); a0=$(app_lines)
  start=$(date +%s)
  # shellcheck disable=SC2086
  docker run --rm --network $NET sd-sm-sqlmap -u "$url" --batch --flush-session \
    --dbms=MySQL --time-sec=1 --threads=1 --output-dir=/tmp/sm --disable-coloring \
    --banner --current-user $opts > "$RES/$name.sqlmap.txt" 2>&1
  secs=$(( $(date +%s) - start ))
  settle
  docker exec $DB sh -c "tail -n +$((d0 + 1)) $LOG" > "$RES/$name.det.jsonl"
  docker logs $APP 2>/dev/null | tail -n +$((a0 + 1)) > "$RES/$name.app.jsonl"
  printf '%s|%s|%s\n' "$name" "$url" "$opts" > "$RES/$name.meta"
  echo "$secs" >> "$RES/$name.meta"
  echo "  $name: ${secs}s, app statements $(wc -l < "$RES/$name.app.jsonl"), detections $(wc -l < "$RES/$name.det.jsonl")"
done

for v in dropped writes_failed; do
  echo "Sqli_detect_$v: $(sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_$v'" | awk '{print $2}')"
done | tee "$RES/status.txt"
echo "$SQLMAP_VERSION" > "$RES/sqlmap_version"
python "$CTX/report.py" "$(cygpath -m "$RES" 2>/dev/null || echo "$RES")" "$MYSQL_VERSION" > "$RES/report.md" && cat "$RES/report.md"
