#!/usr/bin/env bash
# Collects the latest test results:
#
#   bash scripts/results.sh
#     out/results/SUMMARY.md   one line per test (status, key number, when)
#     out/results/DETAILS.md   the result lines of every test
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
S="$R/DETAILS.md"
VERSIONS="8.4.13 9.7.4 26.10.0"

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
f="$ROOT/out/sqlmap/mysql-8.4.13/report.md"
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
excerpt "$ROOT/out/perf/mysql-8.4.13/summary.txt" "."
echo "Raw runs: $( [ -f "$ROOT/out/perf/mysql-8.4.13/results.csv" ] && link "$ROOT/out/perf/mysql-8.4.13/results.csv")"
echo

echo "## 5. Queue saturation (tests/perf/saturation.sh)"
echo
excerpt "$ROOT/out/perf/mysql-8.4.13/saturation.txt" "."

echo "## 6. Sanitizers (scripts/sanitize.sh, tests/integration/sanitize.sh)"
echo
for kind in asan tsan; do
  d="$ROOT/out/sanitize/mysql-8.4.13/logs-$kind"
  echo "### $kind"
  echo
  if [ -d "$d" ]; then
    excerpt "$d/features.txt" "passed, .* failed|FAIL"
  else
    echo "(not run yet)"
    echo
  fi
done
excerpt "$R/sanitize-mysql-8.4.13.txt" "^#####|passed,|FAIL|ACTIVE|transactions:|config changes|Sqli_detect_(dropped|detections|inspected)|clean shutdown|report files|ok:|failed checks"

echo "## 7. Offline scanner (tests/scan/run.sh)"
echo
excerpt "$R/scan-mysql-8.4.13.txt" "ok |FAIL|lines [0-9]|injected statements|passed:"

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

# ---------------------------------------------------------------- SUMMARY
# first match of a pattern in a file, or empty
pick() { [ -f "$1" ] && grep -E -m1 "$2" "$1" | tr -d '\r'; }
age() { [ -e "$1" ] && date -r "$1" '+%m-%d %H:%M'; }
row() { # test, result, file
  local st=" "
  if [ -z "$2" ]; then st="·"; set -- "$1" "아직 실행 안 함" "${3:-}"
  elif echo "$2" | grep -qE 'FAIL|passed, [1-9]|failed: [1-9]'; then st="✗"
  else st="✓"; fi
  local l=""
  [ -n "${3:-}" ] && [ -e "$3" ] && l="[보기](../../${3#$ROOT/})"
  echo "| $st | $1 | $2 | $(age "${3:-}") | $l |"
}
{
echo "# 테스트 결과 요약"
echo
echo "$(date '+%Y-%m-%d %H:%M') 생성 (\`bash scripts/results.sh\`), commit $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null). 결과 줄 전체: [DETAILS.md](DETAILS.md), 해설: [docs/RESULTS.md](../../docs/RESULTS.md)"
echo
echo "| | 테스트 | 결과 | 시각 | |"
echo "|---|---|---|---|---|"
for v in $VERSIONS; do
  f="$R/build-mysql-$v.txt"
  u=$(pick "$f" "unit tests:" | sed 's/unit tests: //')
  m=$(pick "$f" "must:" | sed -E 's/.*must: ([0-9/]+) = ([0-9.]+%).*/must \2/')
  fp=$(pick "$f" "^  false positives:" | sed -E 's/.*false positives: ([0-9]+).*/오탐 \1/')
  row "단위·코퍼스 $v" "${u:+$u${m:+, $m}${fp:+, $fp}}" "$f"
done
for v in $VERSIONS; do
  f="$R/integration-mysql-$v.txt"
  row "통합 $v" "$(pick "$f" "passed, .* failed" | sed 's/^MySQL [^:]*: //')" "$f"
done
f="$ROOT/out/sqlmap/mysql-8.4.13/report.md"
row "sqlmap 8.4.13" "$(pick "$f" "^Total:" | sed -E 's/Total: ([0-9/]+) = ([0-9.]+%).*/주입 문장 \2 기록 (\1)/')" "$f"
f="$ROOT/out/perf/mysql-8.4.13/summary.txt"
pr=$( [ -f "$f" ] && awk '$2=="on" {printf "%s%s %s", (n++ ? ", " : ""), ($1=="oltp_point_select" ? "point" : "rw"), $5}' "$f")
row "성능 8.4.13 (TPS 변화)" "$pr" "$f"
f="$ROOT/out/perf/mysql-8.4.13/saturation.txt"
row "큐 포화 8.4.13" "$(pick "$f" "^passed:")" "$f"
for kind in asan tsan; do
  f="$ROOT/out/sanitize/mysql-8.4.13/logs-$kind/features.txt"
  r=$(pick "$f" "passed, .* failed" | sed 's/^MySQL [^:]*: //')
  [ -n "$r" ] && grep -q "ok: no sanitizer report involves sqli_detect" "$R/sanitize-mysql-8.4.13.txt" 2>/dev/null && r="$r, 플러그인 보고 0"
  row "sanitizer $kind" "$r" "$f"
done
f="$R/scan-mysql-8.4.13.txt"
sc=$(pick "$f" "^passed:")
rt=$(pick "$f" "injected statements reported" | sed -E 's/.*= ([0-9.]+%).*/, 탐지 \1/')
row "sqli_scan" "${sc:+$sc$rt}" "$f"
f="$ROOT/dist/SHA256SUMS"
row "릴리스" "$( [ -f "$f" ] && echo "배포 파일 $(wc -l < "$f")개")" "$f"
} > "$R/SUMMARY.md"
echo "$R/SUMMARY.md"
