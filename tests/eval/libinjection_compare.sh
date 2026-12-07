#!/usr/bin/env bash
# Phase 1 evaluation: run libinjection on tests/corpus (same statements as the
# engine's corpus test). libinjection is downloaded into the container at run
# time; it is not part of this repository.
#
#   bash tests/eval/libinjection_compare.sh   [LIBINJECTION_REF=<tag or branch>]
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="sqli-detect-build:${MYSQL_VERSION:-8.4.13}"
REF="${LIBINJECTION_REF:-main}"

docker run --rm -v "$ROOT/tests:/tests:ro" "$IMAGE" bash -euo pipefail -c '
  cd /tmp
  git clone -q --depth 1 --branch '"$REF"' https://github.com/libinjection/libinjection.git li
  echo "libinjection commit $(git -C li rev-parse --short HEAD)"
  gcc -O2 -c -Ili/src li/src/libinjection_sqli.c -o sqli.o
  g++ -std=c++17 -O2 -Ili/src /tests/eval/libinjection_eval.cc sqli.o -o eval
  ./eval /tests/corpus/attack.tsv /tests/corpus/benign.tsv
'
