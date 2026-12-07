#!/usr/bin/env bash
# Collects the latest test results into one file you can open:
#
#   bash scripts/results.sh        -> out/results/SUMMARY.md
#
# Every test script keeps a full copy of its output in out/results/
# (build-*, integration-*, scan-*, sqlmap-*, perf-*, saturation-*,
# sanitize-*); this script takes the result lines from those copies and
# from the reports the tests write (out/sqlmap, out/perf, out/sanitize,
# out/scan) and links the full files. Sections whose test has not run yet
# say so.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
R="$ROOT/out/results"
mkdir -p "$R"
S="$R/SUMMARY.md"
VERSIONS="8.4.7 9.7.4 26.10.0"

when() { date -r "$1" '+%Y-%m-%d %H:%M' 2>/dev/null; }
# link relative to out/results
link() { local p="${1#$ROOT/out/}"; echo "[${p}](../${p})"; }
# lines matching a pattern, in a code block; "(not run yet)" if no file
excerpt() { # file pattern
  if [ -f "$1" ]; then
    echo "$(link "$1") — $(when "$1")"
    echo
    echo '```'
    grep -E "$2" "$1" | sed 's/\r$//' | head -40
    echo '```'
  else
    echo "(not run yet: \`${1#$ROOT/}\`)"
  fi
  echo
}

{
echo "# sqli_detect test results"
echo
echo "Generated $(date '+%Y-%m-%d %H:%M') by \`bash scripts/results.sh\`. Commit $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)$( [ -n "$(git -C "$ROOT" status --porcelain -- src 2>/dev/null)" ] && echo ' (src/ has uncommitted changes)')."
echo
echo "Explanations and the full write-up: [docs/RESULTS.md](../../docs/RESULTS.md)."
echo

echo "## 1. Unit tests and corpus (scripts/build.sh)"
echo
for v in $VERSIONS; do
  echo "### MySQL $v"
  echo
  excerpt "$R/build-mysql-$v.txt" "unit tests:|FAIL|must:|weak:|false positives:|error|sqli_detect.so$"
done

echo "## 2. Integration (tests/integration/features.sh)"
echo
echo "| version | result | when |"
echo "|---|---|---|"
for v in $VERSIONS; do
  f="$R/integration-mysql-$v.txt"
  if [ -f "$f" ]; then
    echo "| $v | $(grep -E "passed, .* failed" "$f" | tail -1 | sed 's/^MySQL [^:]*: //') | $(when "$f") |"
  else
    echo "| $v | not run yet | |"
  fi
done
echo
for v in $VERSIONS; do
  f="$R/integration-mysql-$v.txt"
  [ -f "$f" ] && grep -q "FAIL" "$f" && { echo "Failures on $v:"; echo '```'; grep "FAIL" "$f"; echo '```'; echo; }
done
echo "Full output: $(for v in $VERSIONS; do [ -f "$R/integration-mysql-$v.txt" ] && printf '%s ' "$(link "$R/integration-mysql-$v.txt")"; done)"
echo

echo "## 3. sqlmap (tests/sqlmap/run.sh)"
echo
f="$ROOT/out/sqlmap/mysql-8.4.7/report.md"
if [ -f "$f" ]; then
  echo "$(link "$f") — $(when "$f")"
  echo
  sed -n '/^| scenario/,/^Plugin status/p' "$f"
else
  echo "(not run yet)"
fi
echo

echo "## 4. Performance (tests/perf/run.sh)"
echo
excerpt "$ROOT/out/perf/mysql-8.4.7/summary.txt" "."
echo "Raw runs: $( [ -f "$ROOT/out/perf/mysql-8.4.7/results.csv" ] && link "$ROOT/out/perf/mysql-8.4.7/results.csv")"
echo

echo "## 5. Queue saturation (tests/perf/saturation.sh)"
echo
excerpt "$ROOT/out/perf/mysql-8.4.7/saturation.txt" "."

echo "## 6. Sanitizers (scripts/sanitize.sh, tests/integration/sanitize.sh)"
echo
for kind in asan tsan; do
  d="$ROOT/out/sanitize/mysql-8.4.7/logs-$kind"
  echo "### $kind"
  echo
  if [ -d "$d" ]; then
    excerpt "$d/features.txt" "passed, .* failed|FAIL"
  else
    echo "(not run yet)"
    echo
  fi
done
excerpt "$R/sanitize-mysql-8.4.7.txt" "^#####|passed,|FAIL|ACTIVE|transactions:|config changes|Sqli_detect_(dropped|detections|inspected)|clean shutdown|report files|ok:|failed checks"

echo "## 7. Offline scanner (tests/scan/run.sh)"
echo
excerpt "$R/scan-mysql-8.4.7.txt" "ok |FAIL|lines [0-9]|injected statements|passed:"

echo "## 8. Release archives (scripts/release.sh)"
echo
if [ -f "$ROOT/dist/SHA256SUMS" ]; then
  echo "$(when "$ROOT/dist/SHA256SUMS")"
  echo
  echo '```'
  cat "$ROOT/dist/SHA256SUMS"
  echo '```'
else
  echo "(not built yet)"
fi
excerpt "$R/release-smoke.txt" "."
} > "$S"
echo "$S"
