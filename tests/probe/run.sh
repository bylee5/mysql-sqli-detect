#!/usr/bin/env bash
# Phase 0 investigation: what does the server hand to an audit plugin?
#
#   MYSQL_VERSION=8.4.13 bash tests/probe/run.sh     (after scripts/build.sh)
#
# Starts mysql:<version> with sqli_detect.so and sqli_probe.so, checks that
# sqli_detect loads (plugin-load-add and INSTALL PLUGIN), runs the scenarios
# below and saves the raw GENERAL events to out/probe/mysql-<version>.log.
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
OUT="$ROOT/out/mysql-$MYSQL_VERSION"
LOG_OUT="$ROOT/out/probe"
C="${PROBE_CONTAINER:-sd-probe}"
CLIENT_IMAGE="sd-client"
PLUGIN_DIR=/usr/lib64/mysql/plugin
PASS=0
FAIL=0

for f in sqli_detect.so sqli_probe.so; do
  [ -f "$OUT/$f" ] || { echo "missing $OUT/$f: run MYSQL_VERSION=$MYSQL_VERSION bash scripts/build.sh"; exit 1; }
done
mkdir -p "$LOG_OUT"

ok()  { PASS=$((PASS+1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL $1"; }
sql() { docker exec $C mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>/dev/null; }
# app user, comments kept so that the server sees them
app() { docker exec $C mysql -h127.0.0.1 -uapp -pApp#123 --comments -N -e "$1" >/dev/null 2>&1; }
mark() { app "SELECT 'MARK:$1'"; }
inspected() { sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_inspected'" | awk '{print $2}'; }

if ! docker image inspect $CLIENT_IMAGE >/dev/null 2>&1; then
  docker build -q -f "$ROOT/docker/client.Dockerfile" -t $CLIENT_IMAGE "$ROOT/tests/client" >/dev/null || exit 1
fi

docker rm -f $C >/dev/null 2>&1
docker run -d --name $C -e MYSQL_ROOT_PASSWORD=root \
  -v "$OUT/sqli_detect.so:$PLUGIN_DIR/sqli_detect.so:ro" \
  -v "$OUT/sqli_probe.so:$PLUGIN_DIR/sqli_probe.so:ro" \
  mysql:$MYSQL_VERSION --log-error-verbosity=3 \
  --plugin-load-add=sqli_detect.so --plugin-load-add=sqli_probe.so >/dev/null
cleanup() {
  if [ "$(docker inspect -f '{{.State.Running}}' $C 2>/dev/null)" != true ]; then
    echo "!! mysqld container is not running; last error log lines:"
    docker logs $C 2>&1 | tail -60
  fi
  # KEEP=1 keeps the container for inspection (docker logs sd-probe)
  [ -n "${KEEP:-}" ] || docker rm -f $C >/dev/null 2>&1
}
trap cleanup EXIT

for _ in $(seq 1 100); do sql "SELECT 1" >/dev/null && break; sleep 3; done
sql "SELECT 1" >/dev/null || { echo "server did not start"; docker logs $C 2>&1 | tail -20; exit 1; }

echo "== loading (MySQL $MYSQL_VERSION)"
active() { sql "SELECT COUNT(*) FROM information_schema.plugins WHERE plugin_name='$1' AND plugin_status='ACTIVE'"; }
[ "$(active sqli_detect)" = 1 ] && ok "sqli_detect active (plugin-load-add)" || bad "sqli_detect not active"
[ "$(active sqli_probe)" = 1 ] && ok "sqli_probe active" || bad "sqli_probe not active"
sql "UNINSTALL PLUGIN sqli_detect"
[ "$(active sqli_detect)" = 0 ] && ok "UNINSTALL PLUGIN" || bad "UNINSTALL PLUGIN"
sql "INSTALL PLUGIN sqli_detect SONAME 'sqli_detect.so'"
[ "$(active sqli_detect)" = 1 ] && ok "INSTALL PLUGIN" || bad "INSTALL PLUGIN"
[ "$(sql "SELECT @@global.sqli_detect_enabled")" = 1 ] && ok "sqli_detect_enabled = ON" || bad "sqli_detect_enabled"
# read the whole log first: 'docker logs | grep -q' fails under pipefail (SIGPIPE)
errlog=$(docker logs $C 2>&1)
grep -q "sqli_detect plugin 0.1.0 initialized" <<< "$errlog" && ok "init message in error log" || bad "init message"

sql "CREATE DATABASE shop; CREATE TABLE shop.t (id INT PRIMARY KEY, name VARCHAR(100));
     INSERT INTO shop.t VALUES (1,'a'),(2,'b');
     CREATE PROCEDURE shop.p() SELECT name FROM shop.t WHERE id=1;
     CREATE USER app@'%' IDENTIFIED BY 'App#123'; GRANT ALL ON shop.* TO app@'%'"

echo "== counter"
before=$(inspected)
for _ in 1 2 3 4 5; do app "SELECT 1"; done
after=$(inspected)
# each mysql CLI connection also sends 'select @@version_comment limit 1'
[ $((after - before)) -ge 5 ] && ok "Sqli_detect_inspected counts COM_QUERY ($before -> $after)" || bad "counter ($before -> $after)"
sql "SET GLOBAL sqli_detect_enabled=OFF"
before=$(inspected); app "SELECT 1"; after=$(inspected)
[ "$before" = "$after" ] && ok "enabled=OFF: not counted" || bad "enabled=OFF ($before -> $after)"
sql "SET GLOBAL sqli_detect_enabled=ON"

echo "== text protocol scenarios"
LONG=$(head -c 5000 /dev/zero | tr '\0' 'x')
mark S01_normal;        app "SELECT name FROM shop.t WHERE id=1"
mark S02_parse_error;   app "SELECT name FROM shop.t WHERE id='1''"
mark S03_union_cols;    app "SELECT name FROM shop.t WHERE id=1 UNION SELECT 1,2"
mark S04_order_by;      app "SELECT name FROM shop.t ORDER BY 5"
mark S05_extractvalue;  app "SELECT EXTRACTVALUE(1, CONCAT(0x7e, VERSION()))"
mark S06_exp_overflow;  app "SELECT EXP(~(SELECT * FROM (SELECT USER()) x))"
mark S07_sleep;         app "SELECT SLEEP(0)"
mark S08_sql_prepare;   app "PREPARE s FROM 'SELECT name FROM shop.t WHERE id=?'; SET @a=1; EXECUTE s USING @a"
mark S09_call;          app "CALL shop.p()"
mark S10_long;          app "SELECT '$LONG'"
mark S11_no_table;      app "SELECT * FROM shop.nope"
mark S12_comments;      app "SELECT /* c1 */ name FROM shop.t WHERE id=1 -- tail"
mark S13_hash_comment;  app "SELECT name FROM shop.t WHERE id=1 # tail"
mark S14_multibyte;     app "SELECT name FROM shop.t WHERE name='한글'"
mark S15_union_ok;      app "SELECT name FROM shop.t WHERE id=1 UNION SELECT @@version"

echo "== multi-statement and binary protocol scenarios"
client_out=$(docker run --rm -i --network container:$C $CLIENT_IMAGE <<'EOF'
connect app App#123 shop
query SELECT 'MARK:C01_multi'
query SELECT 1; SELECT name FROM shop.t WHERE id=1
query SELECT 'MARK:C02_multi_error'
query SELECT 1; SELEC 2; SELECT 3
query SELECT 'MARK:C03_binary_string'
prepare SELECT name FROM shop.t WHERE id=?
exec 1' OR '1'='1
query SELECT 'MARK:C04_binary_failed_prepare'
prepare SELEC ?
query SELECT 'MARK:C05_binary_int'
prepare SELECT name FROM shop.t WHERE id=?
exec 2
quit
EOF
)
echo "$client_out" | sed 's/^/  client: /'

docker exec $C sh -c 'cat /var/lib/mysql/sqli_probe.log' > "$LOG_OUT/mysql-$MYSQL_VERSION.log"
echo "== probe log: $LOG_OUT/mysql-$MYSQL_VERSION.log ($(wc -l < "$LOG_OUT/mysql-$MYSQL_VERSION.log") lines)"
echo "== result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
