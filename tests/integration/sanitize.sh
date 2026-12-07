#!/usr/bin/env bash
# Runs the sanitizer builds of sqli_detect (scripts/sanitize.sh) inside the
# official mysqld (Docker; MYSQL_VERSION, default 8.4.13):
#   1. tests/integration/features.sh with the instrumented plugin,
#   2. a concurrent load: sysbench oltp_read_write plus attack clients
#      (detections, session bursts) while another session keeps rotating the
#      log, switching files and changing every dynamic variable,
#   3. a clean shutdown (LeakSanitizer runs at exit).
# mysqld itself is not instrumented: the sanitizer runtime is LD_PRELOADed
# (tests/integration/san-entrypoint.sh). Only reports that involve the
# plugin count as failures; the others are listed for information.
#
# Usage: KINDS="asan tsan" MYSQL_VERSION=8.4.13 bash tests/integration/sanitize.sh
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
# keep a copy of the output; bash scripts/results.sh collects the copies
RESULT_FILE="${RESULT_FILE:-$ROOT/out/results/sanitize-mysql-$MYSQL_VERSION.txt}"
mkdir -p "$(dirname "$RESULT_FILE")"
exec > >(tee "$RESULT_FILE") 2>&1
KINDS="${KINDS:-asan tsan}"
LOAD_SECONDS="${LOAD_SECONDS:-60}"
SAN="$ROOT/out/sanitize/mysql-$MYSQL_VERSION"
[ -f "$SAN/asan/sqli_detect.so" ] ||
  { echo "run: MYSQL_VERSION=$MYSQL_VERSION bash scripts/sanitize.sh"; exit 1; }
NET=sd-san-net
C=sd-san
TOTAL_FAIL=0

lib() { ls "$SAN/lib" | grep "^lib$1\.so\." | head -1; }

docker image inspect sd-sysbench >/dev/null 2>&1 ||
  docker build -q -t sd-sysbench -f "$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")/docker/sysbench.Dockerfile" "$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")/docker" >/dev/null

for kind in $KINDS; do
  echo "################ $kind"
  LOGDIR="$SAN/logs-$kind"
  mkdir -p "$LOGDIR"
  rm -f "$LOGDIR"/*.log.* "$LOGDIR"/*.txt 2>/dev/null
  chmod 777 "$LOGDIR" 2>/dev/null || true
  if [ $kind = asan ]; then
    PRELOAD="/san/lib/$(lib asan)"
    OPTS="-e ASAN_OPTIONS=detect_leaks=1:log_path=/sanlog/asan.log:abort_on_error=0:handle_segv=0:allow_user_segv_handler=1:detect_odr_violation=0 -e UBSAN_OPTIONS=print_stacktrace=1:log_path=/sanlog/ubsan.log"
  else
    PRELOAD="/san/lib/$(lib tsan)"
    OPTS="-e TSAN_OPTIONS=exitcode=0:log_path=/sanlog/tsan.log:report_signal_unsafe=0:second_deadlock_stack=1:history_size=4 -e SAN_SETARCH=1"
  fi
  # one line: features.sh reads it with `read -a`
  RUN_ARGS="--security-opt seccomp=unconfined --stop-timeout 300 -e MYSQL_INITDB_SKIP_TZINFO=1 --entrypoint /san/entrypoint.sh -e SAN_PRELOAD=$PRELOAD $OPTS -v $ROOT/tests/integration/san-entrypoint.sh:/san/entrypoint.sh:ro -v $SAN/lib:/san/lib:ro -v $LOGDIR:/sanlog"
  IMAGE_ARGS="--basedir=/usr"

  echo "== features.sh ($kind)"
  RESULT_FILE=/dev/null IT_CONTAINER=sd-feat-$kind WAIT_ROUNDS=600 \
  SO="$SAN/$kind/sqli_detect.so" DOCKER_RUN_ARGS="$RUN_ARGS" MYSQL_ENTRYPOINT_ARGS="$IMAGE_ARGS" \
    MYSQL_VERSION=$MYSQL_VERSION bash "$ROOT/tests/integration/features.sh" > "$LOGDIR/features.txt" 2>&1
  grep -E "passed,|FAIL" "$LOGDIR/features.txt"

  echo "== concurrent load ($kind, ${LOAD_SECONDS}s)"
  docker rm -f $C >/dev/null 2>&1
  docker network create $NET >/dev/null 2>&1
  # shellcheck disable=SC2086
  docker run -d --name $C --network $NET -e MYSQL_ROOT_PASSWORD=root $RUN_ARGS \
    -v "$SAN/$kind/sqli_detect.so:/usr/lib64/mysql/plugin/sqli_detect.so:ro" \
    mysql:$MYSQL_VERSION $IMAGE_ARGS --plugin-load-add=sqli_detect.so \
    --loose-sqli-detect-file-rotate-size=200000 --max-connections=500 >/dev/null
  sql() { docker exec $C mysql -h127.0.0.1 -uroot -proot -N -e "$1" 2>/dev/null; }
  for _ in $(seq 1 600); do sql "SELECT 1" >/dev/null && break; sleep 3; done
  st=$(sql "SELECT plugin_status FROM information_schema.plugins WHERE plugin_name='sqli_detect'")
  [ "$st" = "ACTIVE" ] && echo "     instrumented plugin ACTIVE" ||
    { echo "     FAIL: plugin not active ($st)"; TOTAL_FAIL=$((TOTAL_FAIL+1)); }
  sql "CREATE DATABASE sbtest; CREATE USER sb@'%' IDENTIFIED BY 'sb'; GRANT ALL ON sbtest.* TO sb@'%'"
  docker exec $C mysql -h127.0.0.1 -usb -psb -e "SELECT 1" >/dev/null 2>&1
  sb() { # script threads cmd
    docker run --rm --network $NET sd-sysbench "$1" --db-driver=mysql --mysql-host=$C \
      --mysql-user=sb --mysql-password=sb --mysql-db=sbtest --tables=4 --table-size=10000 \
      --threads=$2 --time=$LOAD_SECONDS "$3"
  }
  sb oltp_read_write 4 prepare >/dev/null 2>&1
  sb oltp_read_write 8 run > "$LOGDIR/load-rw.txt" 2>&1 &
  p1=$!
  # attack clients: detections, error codes, multi-statement packets
  docker exec -d $C sh -c "end=\$((\$(date +%s) + $LOAD_SECONDS)); i=0
    while [ \$(date +%s) -lt \$end ]; do i=\$((i+1))
      mysql -h127.0.0.1 -usb -psb sbtest --comments -e \"SELECT c FROM sbtest1 WHERE id=\$i OR 1=1 LIMIT 1;
        SELECT c FROM sbtest1 WHERE id=1 UNION SELECT 1,2; SELECT c FROM sbtest1 ORDER BY 9\$i;
        SELECT EXTRACTVALUE(1, CONCAT(0x7e, VERSION())); SELECT c FROM sbtest1 WHERE id=1 AND SLEEP(0)-- x\" >/dev/null 2>&1
    done"
  end=$(( $(date +%s) + LOAD_SECONDS ))
  i=0
  while [ "$(date +%s)" -lt $end ]; do
    i=$((i+1))
    sql "SET GLOBAL sqli_detect_file_rotate_now=ON;
         SET GLOBAL sqli_detect_incl_users='sb,root,u$i';
         SET GLOBAL sqli_detect_incl_users='';
         SET GLOBAL sqli_detect_excl_users='nobody$i';
         SET GLOBAL sqli_detect_disabled_rules='union,time';
         SET GLOBAL sqli_detect_disabled_rules='';
         SET GLOBAL sqli_detect_threshold=$((30 + i % 40));
         SET GLOBAL sqli_detect_session_window=$((10 + i % 60));
         SET GLOBAL sqli_detect_session_burst=$((i % 7));
         SET GLOBAL sqli_detect_query_limit=$((64 + i % 900));
         SET GLOBAL sqli_detect_file_path='/var/lib/mysql/sd_$((i % 2)).log';
         SET GLOBAL sqli_detect_enabled=OFF; SET GLOBAL sqli_detect_enabled=ON" >/dev/null
  done
  wait $p1
  grep -E "transactions:|queries:|ignored errors" "$LOGDIR/load-rw.txt" | sed 's/^/     rw: /'
  echo "     config changes: $i rounds"
  sql "SHOW GLOBAL STATUS LIKE 'Sqli_detect%'" | sed 's/^/     /'
  echo "== shutdown ($kind)"
  docker stop -t 300 $C >/dev/null
  docker logs $C > "$LOGDIR/mysqld.txt" 2>&1
  docker rm -f $C >/dev/null 2>&1
  docker network rm $NET >/dev/null 2>&1
  grep -qE "Shutdown complete" "$LOGDIR/mysqld.txt" && echo "     clean shutdown" ||
    { echo "     FAIL: no clean shutdown"; TOTAL_FAIL=$((TOTAL_FAIL+1)); }

  echo "== sanitizer reports ($kind)"
  # A report is a plugin issue when a frame of one of its access / allocation
  # stacks is in the plugin. Context sections do not count ("Thread T..
  # created by", "Location is ...", "Mutex M.. created at").
  plugin=0 other=0
  for f in "$LOGDIR"/*.log.*; do
    [ -f "$f" ] || continue
    n_plugin=$(awk '
      /WARNING: ThreadSanitizer|==ERROR:|runtime error:|^(Direct|Indirect) leak/ { flagged = 0; ctx = 0 }
      /^ *#[0-9]+ / {
        if (!ctx && !flagged && /sqli_detect|sqli_detect_vendor|detect_queue|processor\.cc|audit_log_writer|vendor_format|tokenizer|detector\.cc|session_tracker/) { c++; flagged = 1 }
        next
      }
      NF { ctx = ($0 ~ /Thread T[0-9]+.*created|Location is|Mutex M[0-9]+.*created/) }
      END { print c+0 }' "$f")
    n_all=$(grep -cE "^(==[0-9]+==ERROR|WARNING: ThreadSanitizer|SUMMARY:|.*runtime error:)" "$f" || true)
    plugin=$((plugin + n_plugin)); other=$((other + n_all))
  done
  echo "     report files: $(ls "$LOGDIR"/*.log.* 2>/dev/null | wc -l), report lines: $other, blocks mentioning sqli_detect: $plugin"
  grep -hE "^SUMMARY:" "$LOGDIR"/*.log.* 2>/dev/null | sort | uniq -c | sort -rn | head -10 | sed 's/^/     /'
  if [ "$plugin" -gt 0 ]; then
    TOTAL_FAIL=$((TOTAL_FAIL+1))
    echo "     FAIL: sanitizer reports involve sqli_detect (see $LOGDIR)"
  else
    echo "     ok: no sanitizer report involves sqli_detect"
  fi
  grep -q ", 0 failed" "$LOGDIR/features.txt" || TOTAL_FAIL=$((TOTAL_FAIL+1))
done

echo
echo "failed checks: $TOTAL_FAIL"
[ "$TOTAL_FAIL" = 0 ]
