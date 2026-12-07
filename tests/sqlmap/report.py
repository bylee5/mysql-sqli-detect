"""Phase 3 report: what sqli_detect logged during each sqlmap run.

    python report.py out/sqlmap/mysql-8.4.13 8.4.13 > report.md

For every scenario, compares the statements the app executed
(<name>.app.jsonl, {"ep","q"}) with the detection records
(<name>.det.jsonl). A statement is "injected" when the value sqlmap put
into the template is not a plain word or number (sqlmap also sends the
original value and random numbers, which are not attacks).
"""
import collections
import json
import os
import re
import sys

TEMPLATES = {
    "/item": "SELECT id, name, price FROM items WHERE id={}",
    "/user": "SELECT id, username FROM users WHERE username='{}'",
    "/search": "SELECT id, name FROM items WHERE name LIKE '%{}%'",
    "/blind": "SELECT id FROM items WHERE id={}",
    "/sort": "SELECT id, name FROM items ORDER BY {}",
    "/stack": "SELECT id, name FROM items WHERE id={}",
}
PLAIN = re.compile(r"^[A-Za-z0-9_.\- ]*$")
BURST = 30
THRESHOLD = 50


def injected_value(ep, q):
    pre, suf = TEMPLATES[ep].split("{}")
    if q.startswith(pre) and q.endswith(suf) and len(q) >= len(pre) + len(suf):
        return q[len(pre):len(q) - len(suf)]
    return q


def read_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def sqlmap_result(path):
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return "?"
    if "is vulnerable" in text or "sqlmap identified the following injection" in text:
        kinds = sorted(set(re.findall(r"Type: ([^\n]+)", text)))
        return "found: " + "; ".join(kinds) if kinds else "found"
    if "all tested parameters do not appear to be injectable" in text:
        return "not found"
    return "no result"


def main():
    res, version = sys.argv[1], sys.argv[2]
    names = sorted(
        (f[:-5] for f in os.listdir(res) if f.endswith(".meta")),
        key=lambda n: os.path.getmtime(os.path.join(res, n + ".meta")))
    sqlmap_version = open(os.path.join(res, "sqlmap_version")).read().strip()
    benign_det = open(os.path.join(res, "benign_detections")).read().strip()

    print(f"# sqlmap scenario: MySQL {version}\n")
    print(f"sqlmap {sqlmap_version}, threshold {THRESHOLD}, session_burst 5 in 60 s. "
          f"Benign requests through the app before the runs: 50, detections: {benign_det}.\n")
    print("| scenario | sqlmap | time | injected (distinct) | logged | rate | "
          "logged only thanks to session_burst | top rules |")
    print("|---|---|---|---|---|---|---|---|")
    total_inj = total_hit = 0
    misses = {}
    for name in names:
        meta = open(os.path.join(res, name + ".meta"), encoding="utf-8").read().splitlines()
        secs = meta[1] if len(meta) > 1 else "?"
        app = read_jsonl(os.path.join(res, name + ".app.jsonl"))
        det = read_jsonl(os.path.join(res, name + ".det.jsonl"))
        logged = {}
        for d in det:
            logged.setdefault(d["query"], d)
        inj = []
        seen = set()
        for a in app:
            q = a["q"]
            if q in seen:
                continue
            seen.add(q)
            if PLAIN.match(injected_value(a["ep"], q)):
                continue
            inj.append(q)
        # a multi-statement packet is logged statement by statement
        parts = [d for d in logged if len(d) >= 8]

        def is_logged(q):
            if q in logged:
                return True
            return ";" in q and any(d in q for d in parts)

        hit = [q for q in inj if is_logged(q)]
        burst_only = sum(
            1 for q in hit
            if q in logged and "session_burst" in logged[q]["rules"]
            and logged[q]["score"] - BURST < THRESHOLD)
        rules = collections.Counter(r for d in logged.values() for r in d["rules"])
        top = ", ".join(f"{r} {n}" for r, n in rules.most_common(4))
        rate = f"{100.0 * len(hit) / len(inj):.1f}%" if inj else "-"
        print(f"| {name} | {sqlmap_result(os.path.join(res, name + '.sqlmap.txt'))} | {secs}s | "
              f"{len(inj)} | {len(hit)} | {rate} | {burst_only} | {top} |")
        total_inj += len(inj)
        total_hit += len(hit)
        misses[name] = [q for q in inj if not is_logged(q)]

    if total_inj:
        print(f"\nTotal: {total_hit}/{total_inj} = {100.0 * total_hit / total_inj:.1f}% "
              "of the distinct injected statements logged.\n")
    status = open(os.path.join(res, "status.txt")).read().strip().replace("\n", ", ")
    print(f"Plugin status after the runs: {status}.\n")
    print("## Statements not logged (up to 15 per scenario)\n")
    for name, qs in misses.items():
        if not qs:
            continue
        print(f"### {name} ({len(qs)})\n")
        print("```sql")
        for q in qs[:15]:
            print(q[:300])
        print("```\n")


if __name__ == "__main__":
    main()
