#!/usr/bin/env bash
# Build sqli_detect.so (and the phase 0 probe plugin sqli_probe.so) for one
# MySQL server version on Amazon Linux 2023 inside Docker.
#
#   bash scripts/build.sh                         # MySQL 8.4.7 (default)
#   MYSQL_VERSION=9.7.4 bash scripts/build.sh     # MySQL 9.7.4
#   MYSQL_VERSION=26.10.0 bash scripts/build.sh   # MySQL 26.10.0
#
# Output: out/mysql-<version>/sqli_detect.so, out/mysql-<version>/sqli_probe.so
# The plugin must be built from the source of the exact server version it is
# loaded into.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.7}"
IMAGE="${IMAGE:-sqli-detect-build:$MYSQL_VERSION}"
OUT="$ROOT/out/mysql-$MYSQL_VERSION"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build --build-arg MYSQL_VERSION="$MYSQL_VERSION" \
    -f "$ROOT/docker/build.Dockerfile" -t "$IMAGE" "$ROOT/docker"
fi

mkdir -p "$OUT"

# MSYS_NO_PATHCONV keeps Git Bash on Windows from rewriting the container paths.
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$ROOT/src/sqli_detect:/src/mysql-server/plugin/sqli_detect:ro" \
  -v "$ROOT/tests/probe:/src/mysql-server/plugin/sqli_probe:ro" \
  -v "$OUT:/out" \
  "$IMAGE" bash -euo pipefail -c '
    cd /build
    touch /tmp/start
    # re-run cmake so that it picks up the mounted plugin directories
    cmake . > /tmp/cmake.log 2>&1 || { tail -40 /tmp/cmake.log; exit 1; }
    for t in sqli_detect sqli_probe; do
      echo "== $t (MySQL '"$MYSQL_VERSION"')"
      make $t > /tmp/make_$t.log 2>&1 || { grep -E "error|Error" /tmp/make_$t.log | head -40; exit 1; }
      grep -E "warning" /tmp/make_$t.log || true
      so=$(find /build -name $t.so -newer /tmp/start | head -1)
      [ -n "$so" ] || { echo "$t.so was not built"; exit 1; }
      cp "$so" /out/$t.so
      ls -l /out/$t.so
    done
  '
