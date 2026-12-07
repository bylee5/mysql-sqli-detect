#!/usr/bin/env bash
# Release archives from the builds in out/ (run scripts/build.sh for each
# version first, and commit: BUILD_INFO records the commit):
#
#   bash scripts/release.sh            # all versions that have a build
#
# dist/sqli_detect-<release>-mysql-<server>-al2023-x86_64.tar.gz
#   sqli_detect.so (0755)  sqli_scan (0755)  README.md  LICENSE  BUILD_INFO
#   docs/TUNING.md  docs/RESULTS.md
# dist/SHA256SUMS
# The archives are written with Python tarfile so that file modes and owners
# are the same on Windows and Linux.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W="$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")"
RELEASE=$(sed -n 's/^#define SQLI_DETECT_VERSION_STR "\(.*\)"/\1/p' "$ROOT/src/sqli_detect/sqli_detect.cc")
[ -n "$RELEASE" ] || { echo "version not found"; exit 1; }
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
[ -z "$(git -C "$ROOT" status --porcelain -- src 2>/dev/null)" ] ||
  echo "warning: src/ has uncommitted changes; BUILD_INFO names $COMMIT"

python - "$W" "$RELEASE" "$COMMIT" <<'PY'
import hashlib, io, os, shutil, sys, tarfile, time
root, release, commit = sys.argv[1:4]
dist = os.path.join(root, "dist")
shutil.rmtree(dist, ignore_errors=True)
os.makedirs(dist)
now = int(time.time())
sums = []
for v in ("8.4.13", "9.7.4", "26.10.0"):
    b = os.path.join(root, "out", "mysql-" + v)
    if not all(os.path.exists(os.path.join(b, f)) for f in ("sqli_detect.so", "sqli_scan")):
        print("skip", v, "(no build)")
        continue
    name = f"sqli_detect-{release}-mysql-{v}-al2023-x86_64"
    files = [(os.path.join(b, "sqli_detect.so"), "sqli_detect.so", 0o755),
             (os.path.join(b, "sqli_scan"), "sqli_scan", 0o755),
             (os.path.join(root, "README.md"), "README.md", 0o644),
             (os.path.join(root, "LICENSE"), "LICENSE", 0o644),
             (os.path.join(root, "docs", "TUNING.md"), "docs/TUNING.md", 0o644),
             (os.path.join(root, "docs", "RESULTS.md"), "docs/RESULTS.md", 0o644)]
    info = f"{name}\nMySQL Community {v}, Amazon Linux 2023 x86_64\ncommit {commit}\n".encode()
    path = os.path.join(dist, name + ".tar.gz")
    with tarfile.open(path, "w:gz") as tar:
        def add(data, arc, mode):
            ti = tarfile.TarInfo(f"{name}/{arc}")
            ti.size, ti.mode, ti.mtime = len(data), mode, now
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            tar.addfile(ti, io.BytesIO(data))
        for src, arc, mode in files:
            add(open(src, "rb").read(), arc, mode)
        add(info, "BUILD_INFO", 0o644)
    sums.append(f"{hashlib.sha256(open(path, 'rb').read()).hexdigest()}  {name}.tar.gz\n")
if not sums:
    sys.exit("nothing to package")
with open(os.path.join(dist, "SHA256SUMS"), "w", newline="\n") as f:
    f.writelines(sums)
for n in sorted(os.listdir(dist)):
    print(f"{os.path.getsize(os.path.join(dist, n)):>9}  {n}")
print("".join(sums), end="")
PY
