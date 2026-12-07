#!/usr/bin/env bash
# Queue saturation: the detection log is a FIFO drained at about 640 KB/s (a
# slow or stalled disk), the queue is the minimum (1 MiB), and 32 clients
# send only attack statements (each one becomes a detection record).
#
# Expected: the worker falls behind, the queue fills and statements are
# dropped (Sqli_detect_dropped > 0) instead of slowing the clients down:
# sessions only copy the statement and never wait for the worker. After the
# log is moved back to a normal file the plugin detects again.
#
#   MYSQL_VERSION=8.4.13 bash tests/perf/saturation.sh
# Results: out/perf/mysql-<version>/saturation.txt
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
# keep a copy of the output; bash scripts/results.sh collects the copies
RESULT_FILE="${RESULT_FILE:-$ROOT/out/results/saturation-mysql-$MYSQL_VERSION.txt}"
mkdir -p "$(dirname "$RESULT_FILE")"
exec > >(tee "$RESULT_FILE") 2>&1
SO="$ROOT/out/mysql-$MYSQL_VERSION/sqli_detect.so"
[ -f "$SO" ] || { echo "run: MYSQL_VERSION=$MYSQL_VERSION bash scripts/build.sh"; exit 1; }
OUT="$ROOT/out/perf/mysql-$MYSQL_VERSION"
DUR=${DUR:-30}
NET=sd-perf
SRV=sd-sat-mysql
mkdir -p "$OUT"
docker image inspect sd-sysbench >/dev/null 2>&1 ||
  docker build -q -t sd-sysbench -f "$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")/docker/sysbench.Dockerfile" "$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")/docker" >/dev/null

sql() { docker exec $SRV mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>/dev/null; }
status() { sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_$1'" | awk '{print $2}'; }
cleanup() { docker rm -f $SRV >/dev/null 2>&1; }
trap cleanup EXIT
PASS=0; FAIL=0
check() { if eval "$2"; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1"; fi; }
sb() { # script threads cmd
  docker run --rm --network $NET -v "$ROOT/tests/perf:/perf:ro" sd-sysbench "$1" \
    --db-driver=mysql --mysql-host=$SRV --mysql-user=sb --mysql-password=sb \
    --mysql-db=sbtest --tables=1 --table-size=10000 --threads=$2 --time=$DUR "$3"
}
tps_of() { awk '/transactions:/ {gsub(/\(/,"",$3); print $3}' "$1"; }

docker network create $NET >/dev/null 2>&1
cleanup
docker run -d --name $SRV --network $NET --memory=3g \
  --tmpfs /var/lib/mysql:rw,size=1000m,mode=0777 -e MYSQL_ROOT_PASSWORD=root \
  -v "$SO:/usr/lib64/mysql/plugin/sqli_detect.so:ro" \
  mysql:$MYSQL_VERSION --innodb-buffer-pool-size=512M --disable-log-bin \
  --plugin-load-add=sqli_detect.so --loose-sqli-detect-queue-size=1048576 \
  --loose-sqli-detect-session-burst=0 --loose-sqli-detect-file-rotations=0 >/dev/null
up=0
for _ in $(seq 1 200); do sql "SELECT 1" >/dev/null && { up=1; break; }; sleep 2; done
[ $up = 1 ] || { docker logs $SRV | tail -20; exit 1; }
sql "CREATE DATABASE sbtest; CREATE USER sb@'%' IDENTIFIED BY 'sb'; GRANT ALL ON sbtest.* TO sb@'%'"
docker exec $SRV mysql -h127.0.0.1 -usb -psb -e "SELECT 1" >/dev/null 2>&1
sb oltp_point_select 4 prepare >/dev/null

{
echo "== queue 1 MiB, log on a normal file (MySQL $MYSQL_VERSION)"
check "queue_size = 1048576" '[ "$(sql "SELECT @@sqli_detect_queue_size")" = 1048576 ]'
sb /perf/attack.lua 32 run > "$OUT/sat_file.sysbench" 2>&1
TPS_FILE=$(tps_of "$OUT/sat_file.sysbench")
echo "  tps $TPS_FILE, inspected $(status inspected), detections $(status detections), dropped $(status dropped)"

echo "== log on a FIFO drained at 640 KB/s"
docker exec $SRV sh -c 'cd /var/lib/mysql && rm -f fifo.log captured.log &&
  mkfifo fifo.log && chown mysql:mysql fifo.log'
docker exec -d $SRV sh -c 'cd /var/lib/mysql; exec 3<fifo.log;
  while :; do head -c 65536 <&3 >> captured.log || break; sleep 0.1; done'
sleep 1
sql "SET GLOBAL sqli_detect_file_path='/var/lib/mysql/fifo.log'"
check "switched to the FIFO" '[ "$(status current_log)" = /var/lib/mysql/fifo.log ]'
i0=$(status inspected); d0=$(status detections); x0=$(status dropped)
sb /perf/attack.lua 32 run > "$OUT/sat_fifo.sysbench" 2>&1
TPS_FIFO=$(tps_of "$OUT/sat_fifo.sysbench")
i1=$(status inspected); d1=$(status detections); x1=$(status dropped)
echo "  tps $TPS_FIFO, inspected $((i1 - i0)), detections $((d1 - d0)), dropped $((x1 - x0))"
echo "  writes_failed $(status writes_failed), bytes through the FIFO so far $(docker exec $SRV stat -c %s /var/lib/mysql/captured.log)"
check "statements dropped while the log is slow" '[ $((x1 - x0)) -gt 0 ]'
check "clients not slowed down (tps >= 80% of the normal file run)" \
  'awk -v a="$TPS_FIFO" -v b="$TPS_FILE" "BEGIN { exit !(a >= 0.8 * b) }"'
check "no sysbench errors" '! grep -q "FATAL" "$OUT/sat_fifo.sysbench"'

echo "== back to a normal file"
sql "SET GLOBAL sqli_detect_file_path=''"
sleep 3
d2=$(status detections)
docker exec $SRV mysql -h127.0.0.1 -usb -psb sbtest -e "SELECT c FROM sbtest1 WHERE id=1 OR 1=1 LIMIT 1" >/dev/null 2>&1
sleep 2
check "detects again after the switch" '[ "$(status detections)" -gt "$d2" ]'
check "server running" '[ "$(docker inspect -f "{{.State.Running}}" $SRV)" = true ]'
echo "passed: $PASS failed: $FAIL"
} 2>&1 | tee "$OUT/saturation.txt"
grep -q "failed: 0" "$OUT/saturation.txt"
