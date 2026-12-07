#!/usr/bin/env bash
# Sanitizer builds of sqli_detect (test only, not for production).
#
#   bash scripts/sanitize.sh                       # MySQL 8.4.13 (default)
#   MYSQL_VERSION=9.7.4 bash scripts/sanitize.sh
#
# 1. Unit tests (engine, queue, processor) built and run with ASAN+UBSAN and
#    with TSAN.
# 2. The plugin built with ASAN+UBSAN and with TSAN, plus the sanitizer
#    runtimes (the official mysqld is not instrumented; the runtime is
#    LD_PRELOADed, see tests/integration/sanitize.sh):
#      out/sanitize/mysql-<version>/{asan,tsan}/sqli_detect.so
#      out/sanitize/mysql-<version>/lib/{libasan,libubsan,libtsan}.so.*
# Same approach as server_audit (scripts/sanitize.sh there).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
# keep a copy of the output; bash scripts/results.sh collects the copies
RESULT_FILE="${RESULT_FILE:-$ROOT/out/results/sanitize-build-mysql-$MYSQL_VERSION.txt}"
mkdir -p "$(dirname "$RESULT_FILE")"
exec > >(tee "$RESULT_FILE") 2>&1
IMAGE="${IMAGE:-sqli-detect-build:$MYSQL_VERSION}"
OUT="$ROOT/out/sanitize/mysql-$MYSQL_VERSION"

docker image inspect "$IMAGE" >/dev/null 2>&1 ||
  { echo "run first: MYSQL_VERSION=$MYSQL_VERSION bash scripts/build.sh"; exit 1; }
mkdir -p "$OUT/asan" "$OUT/tsan" "$OUT/lib"

MSYS_NO_PATHCONV=1 docker run --rm --security-opt seccomp=unconfined \
  -v "$ROOT/src/sqli_detect:/src/mysql-server/plugin/sqli_detect:ro" \
  -v "$ROOT/tests:/tests:ro" \
  -v "$OUT:/out" \
  "$IMAGE" bash -euo pipefail -c '
    dnf -y -q install libasan libubsan libtsan >/dev/null 2>&1 || true
    P=/src/mysql-server/plugin/sqli_detect
    unit() { # name sanitizer [extra flags]
      g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=$2 -pthread ${3:-} -I$P \
          /tests/unit/test_main.cc $P/engine/tokenizer.cc $P/engine/detector.cc \
          $P/engine/session_tracker.cc $P/detect_queue.cc $P/processor.cc \
          $P/common/vendor_format.cc -o /tmp/unit_$1
    }
    echo "== unit tests + corpus: ASAN + UBSAN"
    unit asan address,undefined
    export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1
    export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
    /tmp/unit_asan | tail -1
    /tmp/unit_asan --corpus /tests/corpus/attack.tsv /tests/corpus/benign.tsv | tail -2
    echo "== unit tests: TSAN"
    # libtsan of GCC 11 does not intercept pthread_cond_clockwait; see
    # src/sqli_detect/CMakeLists.txt
    printf "#include <bits/c++config.h>\n#undef _GLIBCXX_USE_PTHREAD_COND_CLOCKWAIT\n" > /tmp/tsan_compat.h
    unit tsan thread "-include /tmp/tsan_compat.h"
    TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
      setarch "$(uname -m)" -R /tmp/unit_tsan | tail -1

    cd /build
    for kind in asan tsan; do
      [ $kind = asan ] && san=address,undefined || san=thread
      echo "== plugin: $kind ($san)"
      cmake . -DSQLI_DETECT_SANITIZE=$san > /tmp/cmake.log 2>&1 || { tail -40 /tmp/cmake.log; exit 1; }
      so=$(find /build -name sqli_detect.so | head -1)
      [ -n "$so" ] && rm -f "$so"
      make sqli_detect > /tmp/make.log 2>&1 || { grep -E "error" /tmp/make.log | head -40; exit 1; }
      so=$(find /build -name sqli_detect.so | head -1)
      nm -D "$so" | grep -q __${kind}_ 2>/dev/null || ldd "$so" | grep -q lib${kind} ||
        { echo "$so is not instrumented"; exit 1; }
      cp "$so" /out/$kind/sqli_detect.so
      rm -f "$so"
    done
    cmake . -USQLI_DETECT_SANITIZE -DSQLI_DETECT_SANITIZE= > /dev/null 2>&1 || true
    cp -L /usr/lib64/libasan.so.[0-9] /usr/lib64/libubsan.so.[0-9] /usr/lib64/libtsan.so.[0-9] /out/lib/
    cp -L "$(command -v setarch)" /out/lib/setarch  # not in the mysql image (TSAN)
    ls -l /out/asan /out/tsan /out/lib
  '
