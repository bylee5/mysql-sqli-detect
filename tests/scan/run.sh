#!/usr/bin/env bash
# Phase 6: sqli_scan over an audit log in the RDS / MariaDB audit format.
#
#   bash tests/scan/run.sh       (after scripts/build.sh and tests/sqlmap/run.sh)
#
# 1. parsing: escaped quotes, newlines, empty object, other operations,
#    malformed lines
# 2. the phase 3 sqlmap statements and the benign corpus written as an
#    audit log (tests/scan/make_log.py): benign 0 detections, sqlmap runs
#    detected (no error codes in this log, so rates are lower than live)
set -uo pipefail
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
# keep a copy of the output; bash scripts/results.sh collects the copies
RESULT_FILE="${RESULT_FILE:-$ROOT/out/results/scan-mysql-$MYSQL_VERSION.txt}"
mkdir -p "$(dirname "$RESULT_FILE")"
exec > >(tee "$RESULT_FILE") 2>&1
OUT="$ROOT/out/scan"
SM="$ROOT/out/sqlmap/mysql-$MYSQL_VERSION"
SCAN="$ROOT/out/mysql-$MYSQL_VERSION/sqli_scan"
[ -x "$SCAN" ] || [ -f "$SCAN" ] || { echo "run: bash scripts/build.sh"; exit 1; }
mkdir -p "$OUT"
PASS=0; FAIL=0
check() { if eval "$2"; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1"; fi; }
scan() { # args... ; stdin is the log
  docker run --rm -i -v "$W/out/mysql-$MYSQL_VERSION:/o:ro" sqli-detect-build:$MYSQL_VERSION /o/sqli_scan "$@"
}

echo "== parsing"
cat > "$OUT/sample.log" <<'LOG'
20261127 05:12:19,db-01,app,10.0.0.5,15,0,CONNECT,shop,,0
20261127 05:12:20,db-01,app,10.0.0.5,16,23,QUERY,shop,'SELECT * FROM t WHERE name=\'\' OR \'1\'=\'1\'',0
20261127 05:12:21,db-01,app,10.0.0.5,16,24,QUERY,shop,'SELECT a,\nb FROM t WHERE id=1 UNION SELECT 1,2',1222
20261127 05:12:22,db-01,app,10.0.0.5,16,25,QUERY,shop,'SELECT name FROM t WHERE note=\'a,b\\\\\' OR 1=1',0
20261127 05:12:23,db-01,app,10.0.0.5,16,26,QUERY,shop,'UPDATE orders SET status=\'PAID\' WHERE id=7',0
20261127 05:12:24,db-01,app,10.0.0.5,16,0,DISCONNECT,shop,,0
this is not an audit line
20261127 05:12:25,db-01,dba,10.0.0.7,17,27,QUERY,,'SELECT 1 FROM t WHERE 1=1 OR 2=2',0
LOG
scan --summary < "$OUT/sample.log" > "$OUT/sample.out" 2> "$OUT/sample.err"
cat "$OUT/sample.out"
check "4 detections (tautology, union, escaped backslash, dba)" '[ "$(wc -l < "$OUT/sample.out")" = 4 ]'
check "escaped quotes restored" 'grep -qF "\"query\":\"SELECT * FROM t WHERE name='"''"' OR '"'1'='1'"'\"" "$OUT/sample.out"'
check "newline restored, retcode kept" 'grep -qF "SELECT a,\nb FROM t" "$OUT/sample.out" && grep -q "\"retcode\":1222" "$OUT/sample.out"'
# SQL: note='a,b\\' OR 1=1  (the literal ends after an escaped backslash)
check "backslash at the end of a literal" 'grep "a,b" "$OUT/sample.out" | grep -q "or_tautology"'
check "fields from the line" 'grep -q "\"serverhost\":\"db-01\",\"user\":\"app\",\"host\":\"\",\"ip\":\"10.0.0.5\",\"conn_id\":16,\"db\":\"shop\"" "$OUT/sample.out"'
check "malformed line counted" 'grep -q "malformed 1" "$OUT/sample.err"'
check "--excl-users dba" '[ "$(scan --excl-users dba < "$OUT/sample.log" | grep -c "\"user\":\"dba\"")" = 0 ]'
check "--disabled-rules tautology" '[ "$(scan --disabled-rules tautology < "$OUT/sample.log" | wc -l)" = 1 ]'
check "bad option exits 2" 'scan --nope < /dev/null >/dev/null 2>&1; [ $? = 2 ]'

echo "== sqlmap statements + benign corpus as an audit log"
if ls "$SM"/*.app.jsonl >/dev/null 2>&1; then
  python "$W/tests/scan/make_log.py" "$(cygpath -m "$SM" 2>/dev/null || echo "$SM")"     "$W/tests/corpus/benign.tsv" "$W/out/scan/injected.jsonl" > "$OUT/audit.log" 2> "$OUT/make_log.err"
  cat "$OUT/make_log.err"
  scan --summary < "$OUT/audit.log" > "$OUT/audit.out" 2> "$OUT/audit.err"
  head -1 "$OUT/audit.err"
  check "benign corpus: 0 detections" '! grep -q "\"user\":\"web\"" "$OUT/audit.out"'
  check "sqlmap: >= 90% of the distinct injected statements reported"     'python "$W/tests/scan/rate.py" "$W/out/scan/injected.jsonl" "$W/out/scan/audit.out" 90'
else
  echo "  (no sqlmap results: run tests/sqlmap/run.sh first)"
fi
echo "passed: $PASS failed: $FAIL"
[ $FAIL = 0 ]
