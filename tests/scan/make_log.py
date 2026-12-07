r"""Builds an audit log in the MariaDB / RDS audit plugin format for
tests/scan/run.sh:

    python make_log.py <sqlmap result dir> <benign.tsv> <injected.jsonl> > audit.log

- every statement of the phase 3 sqlmap runs (<dir>/*.app.jsonl) as user
  'app' from 10.0.0.9, ten statements per second (error codes are not in
  the app log: retcode 0)
- every benign corpus statement (tests/corpus/benign.tsv) as user 'web'
  from 10.0.0.5, with its real error code
Escaping as server_audit append_escaped: \b \t \n \f \r \' \\.
"""
import glob
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sqlmap"))
from report import PLAIN, injected_value  # noqa: E402  same "injected" rule as phase 3

ESC = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r",
       "'": "\\'", "\\": "\\\\"}


def esc(q):
    return "".join(ESC.get(c, c) for c in q)


def line(ts, user, host, conn, qid, db, q, ret):
    t = time.strftime("%Y%m%d %H:%M:%S", time.gmtime(ts))
    return f"{t},db-test,{user},{host},{conn},{qid},QUERY,{db},'{esc(q)}',{ret}"


def unescape_tsv(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append({"n": "\n", "t": "\t", "\\": "\\"}.get(s[i + 1], s[i + 1]))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def main():
    res, benign = sys.argv[1], sys.argv[2]
    ts = 1796000000
    qid = 0
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    out = sys.stdout
    # benign first, spread over time (one per 2 s: no session burst by volume)
    with open(benign, encoding="utf-8") as f:
        for row in f:
            if row.startswith("#") or not row.strip():
                continue
            cols = row.rstrip("\n").split("\t")
            if len(cols) < 4 or cols[0] == "label":
                continue
            q = unescape_tsv(cols[-1])
            err = cols[2] if cols[2].lstrip("-").isdigit() else "0"
            qid += 1
            ts += 2
            out.write(line(ts, "web", "10.0.0.5", 100, qid, "shop", q, err) + "\n")
    print("benign_lines", qid, file=sys.stderr)
    n = inj = 0
    injected = set()
    for path in sorted(glob.glob(os.path.join(res, "*.app.jsonl"))):
        ts += 600  # new sqlmap run: fresh session window
        with open(path, encoding="utf-8") as f:
            for i, l in enumerate(f):
                try:
                    d = json.loads(l)
                except ValueError:
                    continue
                q = d["q"]
                if not PLAIN.match(injected_value(d["ep"], q)):
                    inj += 1
                    injected.add(q)
                qid += 1
                n += 1
                out.write(line(ts + i // 10, "app", "10.0.0.9", 200, qid, "shop", q, 0) + "\n")
    print("attack_lines", n, file=sys.stderr)
    print("attack_injected", inj, file=sys.stderr)
    # distinct injected statements, for run.sh to compare with the records
    with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as f:
        for q in sorted(injected):
            f.write(json.dumps(q) + "\n")


if __name__ == "__main__":
    main()
