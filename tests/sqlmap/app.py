# Deliberately vulnerable web app for the phase 3 sqlmap scenario.
#
# TEST ONLY. Runs inside an internal Docker network (no published port, no
# route out) next to mysqld with sqli_detect. Every endpoint builds its SQL
# by string concatenation. Each executed statement is printed to stdout as
# one JSON line ({"ep": ..., "q": ...}) so run.sh can compare what the
# server ran with what sqli_detect logged.
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pymysql
from pymysql.constants import CLIENT

DB = dict(host=os.environ.get("DB_HOST", "db"), user="app", password="App#123",
          database="shop", charset="utf8mb4", autocommit=True)
_out = threading.Lock()


def connect(multi=False):
    return pymysql.connect(client_flag=CLIENT.MULTI_STATEMENTS if multi else 0, **DB)


def run(ep, sql, multi=False):
    with _out:
        sys.stdout.write(json.dumps({"ep": ep, "q": sql}) + "\n")
        sys.stdout.flush()
    conn = connect(multi)
    try:
        with conn.cursor() as c:
            c.execute(sql)  # no args: PyMySQL sends the text as it is
            rows = list(c.fetchall() or [])
            while c.nextset():
                pass
            return rows
    finally:
        conn.close()


# endpoint -> (SQL template, shows rows, shows errors, multi statements)
ENDPOINTS = {
    # numeric context, rows and errors shown: union, error, boolean, time
    "/item": ("SELECT id, name, price FROM items WHERE id={}", True, True, False),
    # string context
    "/user": ("SELECT id, username FROM users WHERE username='{}'", True, True, False),
    # LIKE context
    "/search": ("SELECT id, name FROM items WHERE name LIKE '%{}%'", True, True, False),
    # blind: only "found / not found", errors hidden
    "/blind": ("SELECT id FROM items WHERE id={}", False, False, False),
    # ORDER BY context
    "/sort": ("SELECT id, name FROM items ORDER BY {}", True, True, False),
    # multi statements allowed: stacked queries
    "/stack": ("SELECT id, name FROM items WHERE id={}", True, True, True),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        ep = ENDPOINTS.get(u.path)
        if not ep:
            return self.reply(404, "not found")
        tmpl, show_rows, show_err, multi = ep
        qs = parse_qs(u.query, keep_blank_values=True)
        val = (qs.get("id") or qs.get("name") or qs.get("q") or qs.get("sort") or [""])[0]
        try:
            rows = run(u.path, tmpl.format(val), multi)
            if show_rows:
                body = "\n".join(" | ".join(str(x) for x in r) for r in rows)
                return self.reply(200, "<pre>\n" + body + "\n</pre>")
            return self.reply(200, "found" if rows else "not found")
        except Exception as e:  # noqa: BLE001 - the error is part of the test
            if show_err:
                return self.reply(500, "SQL error: " + str(e))
            return self.reply(200, "not found")

    def reply(self, code, text):
        b = text.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
