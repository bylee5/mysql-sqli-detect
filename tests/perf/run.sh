#!/usr/bin/env bash
# sysbench overhead of sqli_detect (Docker; MYSQL_VERSION, default 8.4.7).
#
#   bash tests/perf/run.sh                   full run (DUR=60 ROUNDS=3)
#   DUR=10 ROUNDS=1 bash tests/perf/run.sh   smoke run
#
# The server is started once; the configurations are measured in turn,
# repeated ROUNDS times (interleaved, to spread drift of the host):
#   none    plugin uninstalled
#   on      plugin installed, defaults (every COM_QUERY is inspected)
#   attack  plugin installed, and one extra client sends an attack statement
#           every 10 ms, so that the worker also writes detections
# Workloads: oltp_read_write (16 threads), oltp_point_select (32 threads).
# Target (PLAN.md 8): TPS loss of "on" against "none" <= 3 %.
#
# InnoDB data lives in tmpfs, so that the server is CPU bound (the worst case
# for the relative overhead of the plugin); the detection log is on the
# container disk. Same method as server_audit tests/perf/run.sh.
#
# Results: out/perf/mysql-<version>/results.csv and summary.txt
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.7}"
SO="$ROOT/out/mysql-$MYSQL_VERSION/sqli_detect.so"
[ -f "$SO" ] || { echo "run: MYSQL_VERSION=$MYSQL_VERSION bash scripts/build.sh"; exit 1; }
OUT="$ROOT/out/perf/mysql-$MYSQL_VERSION"
DUR=${DUR:-60}
ROUNDS=${ROUNDS:-3}
WORKLOADS=${WORKLOADS:-"oltp_read_write oltp_point_select"}
CONFIGS=${CONFIGS:-"none on attack"}
SERVER_CPUS=${SERVER_CPUS:-4}
NET=sd-perf
SRV=sd-perf-mysql
mkdir -p "$OUT"
docker image inspect sd-sysbench >/dev/null 2>&1 ||
  docker build -q -t sd-sysbench -f "$ROOT/docker/sysbench.Dockerfile" "$ROOT/docker" >/dev/null

sql() { docker exec $SRV mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>/dev/null; }
status() { sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect_$1'" | awk '{print $2}'; }
cleanup() { docker exec $SRV pkill -f attack_loop >/dev/null 2>&1; docker rm -f $SRV >/dev/null 2>&1; }
trap cleanup EXIT

docker network create $NET >/dev/null 2>&1
cleanup
docker run -d --name $SRV --network $NET --cpus="$SERVER_CPUS" --memory=3g \
  --tmpfs /var/lib/mysql:rw,size=1500m,mode=0777 -e MYSQL_ROOT_PASSWORD=root \
  -v "$SO:/usr/lib64/mysql/plugin/sqli_detect.so:ro" \
  mysql:$MYSQL_VERSION \
  --innodb-buffer-pool-size=1G --innodb-flush-log-at-trx-commit=2 \
  --disable-log-bin --max-connections=2000 \
  --plugin-load-add=sqli_detect.so \
  --loose-sqli-detect-file-path=/tmp/sqli_detect.log >/dev/null
up=0
for _ in $(seq 1 200); do sql "SELECT 1" >/dev/null && { up=1; break; }; sleep 2; done
[ $up = 1 ] || { docker logs $SRV | tail -20; exit 1; }
sql "CREATE DATABASE sbtest; CREATE USER sb@'%' IDENTIFIED BY 'sb'; GRANT ALL ON sbtest.* TO sb@'%';
     CREATE USER att@'%' IDENTIFIED BY 'att'; GRANT SELECT ON sbtest.* TO att@'%'"
docker exec $SRV mysql -h127.0.0.1 -usb -psb -e "SELECT 1" >/dev/null 2>&1
docker exec $SRV mysql -h127.0.0.1 -uatt -patt -e "SELECT 1" >/dev/null 2>&1

sb() { # workload threads cmd [extra...]
  local w=$1 t=$2 cmd=$3; shift 3
  docker run --rm --network $NET sd-sysbench $w --db-driver=mysql --mysql-host=$SRV \
    --mysql-user=sb --mysql-password=sb --mysql-db=sbtest --tables=8 --table-size=100000 \
    --threads=$t --percentile=99 "$@" $cmd
}
threads_of() { case $1 in oltp_read_write) echo 16;; oltp_point_select) echo 32;; esac; }

echo "== prepare"
sql "UNINSTALL PLUGIN sqli_detect"
sb oltp_read_write 8 prepare >/dev/null

# attacker: one connection, an attack statement every 10 ms
start_attack() {
  docker exec -d $SRV bash -c 'exec -a attack_loop bash -c "
    { while :; do echo \"SELECT c FROM sbtest1 WHERE id=1 OR 1=1 LIMIT 1;\"; sleep 0.01; done; } |
      mysql -h127.0.0.1 -uatt -patt sbtest >/dev/null 2>&1"'
}
stop_attack() { docker exec $SRV pkill -f attack_loop >/dev/null 2>&1; sleep 0.5; }

set_config() {
  local installed
  installed=$(sql "SELECT COUNT(*) FROM information_schema.plugins WHERE plugin_name='sqli_detect'")
  stop_attack
  if [ "$1" = none ]; then
    [ "$installed" = 1 ] && sql "UNINSTALL PLUGIN sqli_detect"
    return
  fi
  [ "$installed" = 0 ] && sql "INSTALL PLUGIN sqli_detect SONAME 'sqli_detect.so'"
  [ "$1" = attack ] && start_attack
}

CSV="$OUT/results.csv"
echo "workload,config,round,tps,qps,p99_ms,inspected,detections,dropped,errors" > "$CSV"
echo "== warm-up"
sb oltp_read_write 16 run --time=$((DUR / 2 + 10)) >/dev/null
for round in $(seq 1 "$ROUNDS"); do
  for w in $WORKLOADS; do
    for cfg in $CONFIGS; do
      set_config "$cfg"
      i0=$(status inspected); d0=$(status detections); x0=$(status dropped)
      res=$(sb "$w" "$(threads_of "$w")" run --time="$DUR" 2>&1)
      i1=$(status inspected); d1=$(status detections); x1=$(status dropped)
      tps=$(echo "$res" | awk '/transactions:/ {gsub(/\(/,"",$3); print $3}')
      qps=$(echo "$res" | awk '/queries:/ && /per sec/ {gsub(/\(/,"",$3); print $3}')
      p99=$(echo "$res" | awk '/99th percentile:/ {print $3}')
      err=$(echo "$res" | awk '/ignored errors:/ {print $3}')
      if [ "$cfg" = none ]; then di=0; dd=0; dx=0; else
        di=$(( ${i1:-0} - ${i0:-0} )); dd=$(( ${d1:-0} - ${d0:-0} )); dx=$(( ${x1:-0} - ${x0:-0} )); fi
      echo "$w,$cfg,$round,$tps,$qps,$p99,$di,$dd,$dx,${err:-0}" | tee -a "$CSV"
      [ -z "$tps" ] && echo "$res" | tail -20
    done
  done
done
stop_attack

awk -F, 'NR > 1 && $4 != "" {
  k = $1 SUBSEP $2; n[k]++; tps[k] += $4; p99[k] += $6; ins[k] += $7; det[k] += $8; drop[k] += $9
  if (!($1 in seen)) { seen[$1]; order[++no] = $1 }
}
END {
  printf "%-18s %-7s %4s %10s %8s %8s %12s %10s %8s\n", "workload", "config", "runs", "tps", "vs none", "p99(ms)", "inspected/s", "detections", "dropped"
  split("none on attack", cfgs, " ")
  for (i = 1; i <= no; i++) {
    b = tps[order[i] SUBSEP "none"] / (n[order[i] SUBSEP "none"] ? n[order[i] SUBSEP "none"] : 1)
    for (c = 1; c <= 3; c++) {
      k = order[i] SUBSEP cfgs[c]
      if (!(k in n)) continue
      t = tps[k] / n[k]
      d = (b > 0 && cfgs[c] != "none") ? sprintf("%+.1f%%", (t - b) / b * 100) : "-"
      printf "%-18s %-7s %4d %10.1f %8s %8.2f %12.0f %10d %8d\n", order[i], cfgs[c], n[k], t, d, p99[k] / n[k], ins[k] / n[k] / '"$DUR"', det[k], drop[k]
    }
  }
}' "$CSV" | tee "$OUT/summary.txt"
