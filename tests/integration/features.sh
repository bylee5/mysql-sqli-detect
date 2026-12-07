#!/usr/bin/env bash
# Phase 2 integration test: sqli_detect loaded into the real server.
#
#   MYSQL_VERSION=8.4.13 bash tests/integration/features.sh   (after scripts/build.sh)
#
# Starts mysql:<version> with sqli_detect.so and checks loading, every system
# and status variable, the JSON detection record, user filters, disabled
# rules, noise, the text/binary protocol split, multi-statement packets,
# error codes, session correlation, masking, query_limit and log rotation.
#
# Negative checks ("not logged") send a sentinel detection afterwards and
# wait for it: the single worker writes in order, so once the sentinel is in
# the log everything sent before it has been handled.
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
# keep a copy of the output; bash scripts/results.sh collects the copies
RESULT_FILE="${RESULT_FILE:-$ROOT/out/results/integration-mysql-$MYSQL_VERSION.txt}"
mkdir -p "$(dirname "$RESULT_FILE")"
exec > >(tee "$RESULT_FILE") 2>&1
OUT="$ROOT/out/mysql-$MYSQL_VERSION"
C="${IT_CONTAINER:-sd-it}"
CLIENT_IMAGE="sd-client"
PLUGIN_DIR=/usr/lib64/mysql/plugin
DATADIR=/var/lib/mysql
LOG=$DATADIR/sqli_detect.log
PASS=0
FAIL=0
SEQ=0

# SO, DOCKER_RUN_ARGS, MYSQL_ENTRYPOINT_ARGS, WAIT_ROUNDS: used by
# tests/integration/sanitize.sh to run an instrumented plugin
SO="${SO:-$OUT/sqli_detect.so}"
WAIT_ROUNDS="${WAIT_ROUNDS:-100}"
read -r -a RUN_ARGS <<< "${DOCKER_RUN_ARGS:-}"
read -r -a ENTRY_ARGS <<< "${MYSQL_ENTRYPOINT_ARGS:-}"
[ -f "$SO" ] || { echo "missing $SO: run MYSQL_VERSION=$MYSQL_VERSION bash scripts/build.sh"; exit 1; }

ok()  { PASS=$((PASS+1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL $1"; }
# grep that reads all its input (grep -q in a pipe fails under pipefail)
gq() { grep "$@" >/dev/null; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
sql() { docker exec $C mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>/dev/null; }
sqlerr() { docker exec $C mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>&1 >/dev/null; }
# app user; comments kept so that the server sees them
app() { docker exec $C mysql -h127.0.0.1 -uapp -pApp#123 --comments -N shop -e "$1" >/dev/null 2>&1; }
as_user() { docker exec $C mysql -h127.0.0.1 -u"$1" -p"$2" --comments -N shop -e "$3" >/dev/null 2>&1; }
var() { sql "SELECT @@global.sqli_detect_$1"; }
status() { sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_$1'" | awk '{print $2}'; }
logf() { docker exec $C cat "${1:-$LOG}" 2>/dev/null; }
# lines of the log that contain $1
lines() { logf "${2:-$LOG}" | grep -F -- "$1"; }
wait_log() {  # wait_log <text> [file]: until a line contains text (10 s)
  for _ in $(seq 1 40); do
    logf "${2:-$LOG}" | gq -F -- "$1" && return 0
    sleep 0.25
  done
  return 1
}
tag() { SEQ=$((SEQ+1)); echo "T${SEQ}x$RANDOM"; }
attack() { app "SELECT name FROM t WHERE name='$1' OR 1=1"; }
# sentinel: an attack whose line must appear; returns 1 if it does not
sentinel() { local s; s=$(tag); attack "$s"; wait_log "$s"; }
client() { docker run --rm -i --network container:$C $CLIENT_IMAGE; }

if ! docker image inspect $CLIENT_IMAGE >/dev/null 2>&1; then
  docker build -q -f "$ROOT/docker/client.Dockerfile" -t $CLIENT_IMAGE "$ROOT/tests/client" >/dev/null || exit 1
fi

docker rm -f $C >/dev/null 2>&1
docker run -d --name $C -e MYSQL_ROOT_PASSWORD=root "${RUN_ARGS[@]}" \
  -v "$SO:$PLUGIN_DIR/sqli_detect.so:ro" \
  mysql:$MYSQL_VERSION "${ENTRY_ARGS[@]}" --log-error-verbosity=3 \
  --plugin-load-add=sqli_detect.so >/dev/null
cleanup() {
  if [ "$(docker inspect -f '{{.State.Running}}' $C 2>/dev/null)" != true ]; then
    echo "!! mysqld container is not running; last error log lines:"
    docker logs $C 2>&1 | tail -60
  fi
  [ -n "${KEEP:-}" ] || docker rm -f $C >/dev/null 2>&1
}
trap cleanup EXIT

for _ in $(seq 1 "$WAIT_ROUNDS"); do sql "SELECT 1" >/dev/null && break; sleep 3; done
sql "SELECT 1" >/dev/null || { echo "server did not start"; docker logs $C 2>&1 | tail -20; exit 1; }

sql "CREATE DATABASE shop; CREATE TABLE shop.t (id INT PRIMARY KEY, name VARCHAR(100));
     INSERT INTO shop.t VALUES (1,'a'),(2,'b');
     CREATE USER app@'%' IDENTIFIED BY 'App#123'; GRANT ALL ON shop.* TO app@'%';
     CREATE USER batch@'%' IDENTIFIED BY 'Batch#123'; GRANT ALL ON shop.* TO batch@'%'"

echo "== loading (MySQL $MYSQL_VERSION)"
active() { sql "SELECT COUNT(*) FROM information_schema.plugins WHERE plugin_name='sqli_detect' AND plugin_status='ACTIVE'"; }
check "active (plugin-load-add)" '[ "$(active)" = 1 ]'
errlog=$(docker logs $C 2>&1)
check "init message 0.1.0 in error log" 'grep -q "sqli_detect plugin 0.1.0 initialized" <<< "$errlog"'
check "logging started message" 'grep -q "logging started to the file sqli_detect.log" <<< "$errlog"'
check "plugin version 0.1" '[ "$(sql "SELECT plugin_version FROM information_schema.plugins WHERE plugin_name=\"sqli_detect\"")" = 0.1 ]'

echo "== defaults"
check "enabled=1"              '[ "$(var enabled)" = 1 ]'
check "threshold=50"           '[ "$(var threshold)" = 50 ]'
check "query_limit=4096"       '[ "$(var query_limit)" = 4096 ]'
check "session_window=60"      '[ "$(var session_window)" = 60 ]'
check "session_burst=5"        '[ "$(var session_burst)" = 5 ]'
check "file_rotate_size=10000000" '[ "$(var file_rotate_size)" = 10000000 ]'
check "file_rotations=9"       '[ "$(var file_rotations)" = 9 ]'
check "file_rotate_now=0"      '[ "$(var file_rotate_now)" = 0 ]'
check "queue_size=16777216"    '[ "$(var queue_size)" = 16777216 ]'
check "file_mode=0640"         '[ "$(var file_mode)" = 0640 ]'
# capture first: 'cmd | grep -q' fails under pipefail (SIGPIPE)
e=$(sqlerr "SET GLOBAL sqli_detect_queue_size=1024")
check "queue_size read-only"   'grep -q "read only" <<< "$e"'
e=$(sqlerr "SET GLOBAL sqli_detect_file_mode='0600'")
check "file_mode read-only"    'grep -q "read only" <<< "$e"'
check "threshold range (0 clipped to 1)" 'sql "SET GLOBAL sqli_detect_threshold=0"; [ "$(var threshold)" = 1 ]'
sql "SET GLOBAL sqli_detect_threshold=50"
check "status variables present" '[ "$(sql "SHOW GLOBAL STATUS LIKE \"Sqli_detect%\"" | wc -l)" = 6 ]'
# The checks below repeat attacks from one user; session correlation would
# add session_burst to them. It is switched on for its own section only.
sql "SET GLOBAL sqli_detect_session_burst=0"

echo "== detection record"
T=$(tag)
app "SELECT name FROM t WHERE name='$T' OR 1=1"
check "tautology logged" 'wait_log "$T"'
line=$(lines "$T")
check "file mode 0640" '[ "$(docker exec $C stat -c %a $LOG)" = 640 ]'
check "one JSON object per line" 'python -c "import json,sys; [json.loads(l) for l in sys.stdin]" <<< "$(logf)"'
check "fields" 'python -c "
import json,sys
d=json.loads(sys.stdin.read())
assert list(d)==[\"ts\",\"serverhost\",\"user\",\"host\",\"ip\",\"conn_id\",\"db\",\"retcode\",\"score\",\"rules\",\"query\"], list(d)
assert d[\"user\"]==\"app\" and d[\"db\"]==\"shop\" and d[\"ip\"]==\"127.0.0.1\", d
assert d[\"retcode\"]==0 and d[\"score\"]==60 and d[\"rules\"]==[\"or_tautology\"], d
assert d[\"conn_id\"]>0 and len(d[\"ts\"])==19
" <<< "$line"'
check "Sqli_detect_detections > 0" '[ "$(status detections)" -gt 0 ]'
check "Sqli_detect_current_log" '[ "$(status current_log)" = sqli_detect.log ]'

T=$(tag)
before=$(status inspected)
app "SELECT name FROM t WHERE name='$T'"
sentinel
check "normal query: inspected, not logged" '[ "$(status inspected)" -gt "$before" ] && [ -z "$(lines "$T")" ]'

echo "== db field follows the current database"
sql "CREATE DATABASE shop2; CREATE TABLE shop2.t (id INT, name VARCHAR(100)); GRANT ALL ON shop2.* TO app@'%'"
T=$(tag)
# the mysql client sends 'use' as COM_INIT_DB
docker exec $C mysql -h127.0.0.1 -uapp -pApp#123 -N shop -e "SELECT name FROM t WHERE name='${T}a' OR 1=1; use shop2; SELECT name FROM t WHERE name='${T}b' OR 1=1" >/dev/null 2>&1
check "COM_INIT_DB: db before and after" 'wait_log "${T}b" && lines "${T}a" | gq "\"db\":\"shop\"" && lines "${T}b" | gq "\"db\":\"shop2\""'
client >/dev/null <<EOF
connect app App#123 shop
query SELECT name FROM t WHERE name='${T}c' OR 1=1
query USE shop2
query SELECT name FROM t WHERE name='${T}d' OR 1=1
quit
EOF
check "USE statement: db before and after" 'wait_log "${T}d" && lines "${T}c" | gq "\"db\":\"shop\"" && lines "${T}d" | gq "\"db\":\"shop2\""'

echo "== error codes"
T=$(tag)
app "SELECT name FROM t WHERE name='$T' UNION SELECT 1,2"
check "UNION column mismatch: retcode 1222, err_union_cols" 'wait_log "$T" && lines "$T" | gq "\"retcode\":1222.*err_union_cols"'
T=$(tag)
app "SELECT name FROM t WHERE name='$T' AND EXTRACTVALUE(1, CONCAT(0x7e, VERSION()))"
check "EXTRACTVALUE: retcode 1105, error_xpath + err_xpath" 'wait_log "$T" && lines "$T" | gq "\"retcode\":1105.*error_xpath.*err_xpath"'

echo "== threshold, disabled rules"
sql "SET GLOBAL sqli_detect_threshold=70"
T=$(tag); attack "$T"
sql "SET GLOBAL sqli_detect_threshold=50"
sentinel
check "threshold=70: score 60 not logged" '[ -z "$(lines "$T")" ]'
sql "SET GLOBAL sqli_detect_disabled_rules='tautology'"
T=$(tag); attack "$T"
sql "SET GLOBAL sqli_detect_disabled_rules=''"
sentinel
check "disabled_rules=tautology (group)" '[ -z "$(lines "$T")" ]'
sql "SET GLOBAL sqli_detect_disabled_rules='or_tautology'"
T=$(tag); attack "$T"
sql "SET GLOBAL sqli_detect_disabled_rules=''"
sentinel
check "disabled_rules=or_tautology (rule)" '[ -z "$(lines "$T")" ]'
sql "SET GLOBAL sqli_detect_disabled_rules='no_such_rule'"
sql "SET GLOBAL sqli_detect_disabled_rules=''"
check "unknown rule warned" 'docker logs $C 2>&1 | gq "unknown rule or group: no_such_rule"'

echo "== user filters"
sql "SET GLOBAL sqli_detect_excl_users='app'"
T=$(tag); attack "$T"
T2=$(tag); as_user batch 'Batch#123' "SELECT name FROM t WHERE name='$T2' OR 1=1"
check "excl_users=app: other users still logged" 'wait_log "$T2"'
check "excl_users=app: app not logged" '[ -z "$(lines "$T")" ]'
sql "SET GLOBAL sqli_detect_excl_users=''; SET GLOBAL sqli_detect_incl_users='batch'"
T=$(tag); attack "$T"
T2=$(tag); as_user batch 'Batch#123' "SELECT name FROM t WHERE name='$T2' OR 1=1"
check "incl_users=batch: batch logged" 'wait_log "$T2"'
check "incl_users=batch: app not logged" '[ -z "$(lines "$T")" ]'
sql "SET GLOBAL sqli_detect_incl_users=''"

echo "== enabled"
sql "SET GLOBAL sqli_detect_enabled=OFF"
before=$(status inspected)
T=$(tag); attack "$T"
after=$(status inspected)
sql "SET GLOBAL sqli_detect_enabled=ON"
sentinel
check "enabled=OFF: not inspected, not logged" '[ "$before" = "$after" ] && [ -z "$(lines "$T")" ]'

echo "== noise, protocols, multi-statement"
before=$(status detections)
app 'select $$'
sentinel
check "noise (select \$\$) ignored" '[ $(( $(status detections) - before )) = 1 ]'
T=$(tag); T2=$(tag); T3=$(tag)
client_out=$(client <<EOF
connect app App#123 shop
prepare SELECT name FROM t WHERE name=?
exec $T' OR '1'='1
query SELECT 1; SELECT name FROM t WHERE name='$T2'
query SELECT 1; SELECT name FROM t WHERE name='$T3' OR 1=1
quit
EOF
)
sentinel
check "binary protocol (COM_STMT_EXECUTE) not inspected" '[ -z "$(lines "$T")" ]'
check "multi-statement: benign 2nd statement not logged" '[ -z "$(lines "$T2")" ]'
l3=$(lines "$T3")
check "multi-statement: stacked rule on 2nd statement" 'grep -q "\"rules\":\[\"or_tautology\",\"stacked\"\]" <<< "$l3"'

echo "== session correlation"
sql "SET GLOBAL sqli_detect_session_burst=5"
T=$(tag)
client >/dev/null <<EOF
connect app App#123 shop
query SELECT 1; SELECT name FROM t WHERE name='${T}a'
query SELECT 1; SELECT name FROM t WHERE name='${T}b'
query SELECT 1; SELECT name FROM t WHERE name='${T}c'
query SELECT 1; SELECT name FROM t WHERE name='${T}d'
query SELECT 1; SELECT name FROM t WHERE name='${T}e'
query SELECT 1; SELECT name FROM t WHERE name='${T}f'
quit
EOF
sentinel
check "benign multi-statement packets are no session signal" '[ -z "$(lines "$T")" ]'
for i in 1 2 3 4 5; do
  as_user batch 'Batch#123' "SELECT name FROM t ORDER BY 1$i"   # err 1054, score 35
done
check "5 ORDER BY probes in the window: session_burst" 'wait_log "session_burst" && lines "session_burst" | gq "\"user\":\"batch\""'
sql "SET GLOBAL sqli_detect_session_burst=0"
for i in 1 2 3 4 5 6; do
  as_user batch 'Batch#123' "SELECT name FROM t ORDER BY 2$i"
done
sentinel
check "session_burst=0: no burst" '[ -z "$(lines "ORDER BY 2")" ]'

echo "== masking, query_limit"
T=$(tag)
sql "CREATE USER m1@'%' IDENTIFIED BY 'Mask#Secret1' /* '$T' OR 1=1 -- */"
sentinel
mline=$(lines "m1@")
if [ -n "$mline" ]; then
  check "password masked in a logged CREATE USER" '! grep -q "Mask#Secret1" <<< "$mline"'
else
  ok "CREATE USER not logged (server rewrote the statement)"
fi
check "password never in the log" '! logf | gq "Mask#Secret1"'
sql "SET GLOBAL sqli_detect_query_limit=64"
T=$(tag)
app "SELECT name FROM t WHERE name='$T' OR 1=1 AND 'padding padding padding padding padding'='x'"
sql "SET GLOBAL sqli_detect_query_limit=4096"
check "query_limit=64: query field cut to 64 bytes" 'wait_log "$T" && python -c "
import json,sys
d=json.loads(sys.stdin.read()); assert len(d[\"query\"])==64, len(d[\"query\"])
" <<< "$(lines "$T")"'
check "query_limit range (10 clipped to 64)" 'sql "SET GLOBAL sqli_detect_query_limit=10"; [ "$(var query_limit)" = 64 ]'
sql "SET GLOBAL sqli_detect_query_limit=4096"

echo "== rotation, file_path"
sql "SET GLOBAL sqli_detect_file_rotate_now=ON"
sentinel
check "file_rotate_now: sqli_detect.log.1 created" 'docker exec $C test -s $LOG.1'
check "file_rotate_now reads OFF" '[ "$(var file_rotate_now)" = 0 ]'
sql "SET GLOBAL sqli_detect_file_rotate_size=2000; SET GLOBAL sqli_detect_file_rotations=2"
for _ in $(seq 1 15); do sentinel >/dev/null; done
check "file_rotate_size=2000: rotated files, at most 2 kept" '[ "$(docker exec $C sh -c "ls $LOG.* | wc -l")" = 2 ] && ! docker exec $C test -e $LOG.3'
check "current file below ~2000 bytes + one line" '[ "$(docker exec $C stat -c %s $LOG)" -lt 3000 ]'
sql "SET GLOBAL sqli_detect_file_rotate_size=10000000; SET GLOBAL sqli_detect_file_rotations=9"
sql "SET GLOBAL sqli_detect_file_path='/tmp/sd_other.log'"
check "file_path changed" '[ "$(status current_log)" = /tmp/sd_other.log ]'
T=$(tag); attack "$T"
check "detections go to the new file" 'wait_log "$T" /tmp/sd_other.log'
check "bad file_path rejected" 'sql "SET GLOBAL sqli_detect_file_path=\"/no/such/dir/x.log\""; [ "$(status current_log)" = /tmp/sd_other.log ]'
sql "SET GLOBAL sqli_detect_file_path=''"

echo "== counters, reinstall"
check "Sqli_detect_dropped = 0" '[ "$(status dropped)" = 0 ]'
check "Sqli_detect_writes_failed = 0" '[ "$(status writes_failed)" = 0 ]'
sql "UNINSTALL PLUGIN sqli_detect"
check "UNINSTALL PLUGIN" '[ "$(active)" = 0 ]'
sql "INSTALL PLUGIN sqli_detect SONAME 'sqli_detect.so'"
check "INSTALL PLUGIN" '[ "$(active)" = 1 ]'
check "detects after reinstall" 'sentinel'
check "server still running" '[ "$(docker inspect -f "{{.State.Running}}" $C)" = true ]'

echo
echo "MySQL $MYSQL_VERSION: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]
