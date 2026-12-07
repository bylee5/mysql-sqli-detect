"""Share of the distinct injected statements (make_log.py) that sqli_scan
reported: python rate.py injected.jsonl scan.out min_percent"""
import json
import sys

inj = {json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()}
got = set()
for l in open(sys.argv[2], encoding="utf-8"):
    if l.startswith("{"):
        got.add(json.loads(l)["query"])
hit = len(inj & got)
pct = 100.0 * hit / len(inj) if inj else 0
print(f"  injected statements reported: {hit}/{len(inj)} = {pct:.1f}%")
sys.exit(0 if pct >= float(sys.argv[3]) else 1)
