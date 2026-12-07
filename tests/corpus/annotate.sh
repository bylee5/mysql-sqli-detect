#!/usr/bin/env bash
# Regenerate tests/corpus/attack.tsv and benign.tsv:
# generate the statements (gen_corpus.py), run each one on MySQL as user app
# and record the error code and message the server returns.
#
#   bash tests/corpus/annotate.sh       (MYSQL_VERSION, default 8.4.13)
#
# The result files are committed, so the unit tests do not need MySQL.
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MYSQL_VERSION="${MYSQL_VERSION:-8.4.13}"
BUILD_IMAGE="sqli-detect-build:$MYSQL_VERSION"
CLIENT_IMAGE=sd-client
C=sd-corpus
WORK="$ROOT/out/corpus-work"
mkdir -p "$WORK"

docker image inspect $CLIENT_IMAGE >/dev/null 2>&1 ||
  docker build -q -f "$ROOT/docker/client.Dockerfile" -t $CLIENT_IMAGE "$ROOT/tests/client" >/dev/null

docker rm -f $C >/dev/null 2>&1 || true
docker run -d --name $C -e MYSQL_ROOT_PASSWORD=root mysql:$MYSQL_VERSION >/dev/null
trap 'docker rm -f $C >/dev/null 2>&1' EXIT
for _ in $(seq 1 100); do
  docker exec $C mysql -h127.0.0.1 -uroot -proot -e "SELECT 1" >/dev/null 2>&1 && break
  sleep 3
done
docker exec -i $C mysql -h127.0.0.1 -uroot -proot 2>/dev/null < "$ROOT/tests/corpus/schema.sql"

py() {
  docker run --rm -v "$ROOT/tests/corpus:/corpus" -v "$WORK:/work" "$BUILD_IMAGE" \
    python3 /corpus/gen_corpus.py "$@"
}
py gen /work
docker run --rm -i --network container:$C $CLIENT_IMAGE < "$WORK/exec.txt" > "$WORK/result.txt"
py merge /work /corpus
