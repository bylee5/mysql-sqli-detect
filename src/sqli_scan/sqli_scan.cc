/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   sqli_scan: offline SQL injection detection over audit logs in the
   MariaDB / RDS MySQL audit plugin format (MARIADB_AUDIT_PLUGIN, also
   written by server_audit):

     timestamp,serverhost,username,host,connectionid,queryid,operation,database,object,retcode
     20261127 05:12:20,db-01,app,10.0.0.5,16,23,QUERY,shop,'SELECT ... id=\'7\'',0

   Same engine as the plugin (rules, scores, session correlation per
   user@host and per server); writes the same JSON Lines records to stdout.

     sqli_scan [options] [file ...]        files, or stdin when none / "-"
       --threshold N          minimum score to report (default 50)
       --disabled-rules LIST  rules or groups to switch off (comma separated)
       --session-window S     session correlation window in seconds (60)
       --session-burst N      signals in the window for session_burst (5, 0 = off)
       --excl-users LIST      users not to inspect (comma separated)
       --incl-users LIST      only these users
       --summary              per-rule and per-user counts on stderr

   Limits compared with the plugin: the audit log has the error code but not
   the error message (the engine then infers from the query), and does not
   tell whether a statement came in a multi-statement packet (no `stacked`).
*/

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "common/vendor_format.h"
#include "detect_queue.h"
#include "engine/detector.h"
#include "processor.h"

using namespace sqli_detect;

namespace {

struct Options {
  Settings settings;
  sqli_detect_vendor::UserList incl, excl;
  bool summary = false;
  std::vector<std::string> files;
};

struct Stats {
  uint64_t lines = 0, queries = 0, malformed = 0, detections = 0;
  std::map<std::string, uint64_t> by_rule, by_user;
};

// "20261127 05:12:20" -> seconds (UTC arithmetic: only differences matter)
time_t parse_ts(std::string_view s) {
  struct tm tm {};
  const std::string z(s);
  if (sscanf(z.c_str(), "%4d%2d%2d %2d:%2d:%2d", &tm.tm_year, &tm.tm_mon,
             &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6)
    return 0;
  tm.tm_year -= 1900;
  tm.tm_mon -= 1;
  return timegm(&tm);
}

// Object field: '...' with \' \\ \n \t \r \b \f escaped (server_audit
// append_escaped); anything else is taken as it is.
std::string unescape_object(std::string_view o) {
  if (o.size() < 2 || o.front() != '\'' || o.back() != '\'') return std::string(o);
  o = o.substr(1, o.size() - 2);
  std::string out;
  out.reserve(o.size());
  for (size_t i = 0; i < o.size(); ++i) {
    char c = o[i];
    if (c == '\\' && i + 1 < o.size()) {
      const char e = o[++i];
      switch (e) {
        case 'n': c = '\n'; break;
        case 't': c = '\t'; break;
        case 'r': c = '\r'; break;
        case 'b': c = '\b'; break;
        case 'f': c = '\f'; break;
        default: c = e;  // \' \\ and anything unexpected
      }
    }
    out.push_back(c);
  }
  return out;
}

bool looks_like_ip(std::string_view h) {
  if (h.empty()) return false;
  for (char c : h)
    if (!((c >= '0' && c <= '9') || c == '.' || c == ':' ||
          (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
      return false;
  return h.find('.') != std::string_view::npos || h.find(':') != std::string_view::npos;
}

// Returns false for lines that are not query records.
bool parse_line(std::string_view line, std::string *serverhost, Record *r,
                bool *malformed) {
  *malformed = false;
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
    line.remove_suffix(1);
  if (line.empty()) return false;
  std::string_view f[8];
  size_t pos = 0;
  for (int k = 0; k < 8; ++k) {
    const size_t c = line.find(',', pos);
    if (c == std::string_view::npos) {
      *malformed = true;
      return false;
    }
    f[k] = line.substr(pos, c - pos);
    pos = c + 1;
  }
  const size_t last = line.rfind(',');
  if (last < pos) {
    *malformed = true;
    return false;
  }
  const std::string_view op = f[6];
  if (op.substr(0, 5) != "QUERY") return false;  // QUERY, QUERY_DML, ...
  const std::string_view object = line.substr(pos, last - pos);
  const std::string_view ret = line.substr(last + 1);

  *serverhost = std::string(f[1]);
  r->ts = parse_ts(f[0]);
  r->user.assign(f[2]);
  if (looks_like_ip(f[3]))
    r->ip.assign(f[3]);
  else
    r->host.assign(f[3]);
  r->conn_id = std::strtoul(std::string(f[4]).c_str(), nullptr, 10);
  r->db.assign(f[7]);
  r->error_code = std::atoi(std::string(ret).c_str());
  r->query = unescape_object(object);
  return !r->query.empty();
}

void usage() {
  std::fprintf(stderr,
               "usage: sqli_scan [--threshold N] [--disabled-rules LIST] "
               "[--session-window S] [--session-burst N]\n"
               "                 [--excl-users LIST] [--incl-users LIST] "
               "[--summary] [file ...]\n");
}

bool parse_args(int argc, char **argv, Options *o) {
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    auto value = [&](const char *name) -> const char * {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "%s needs a value\n", name);
        return nullptr;
      }
      return argv[++i];
    };
    if (a == "--threshold") {
      const char *v = value("--threshold");
      if (!v) return false;
      const int t = std::atoi(v);
      if (t < 1 || t > 100) {
        std::fprintf(stderr, "--threshold: 1..100\n");
        return false;
      }
      o->settings.threshold = t;
    } else if (a == "--disabled-rules") {
      const char *v = value("--disabled-rules");
      if (!v) return false;
      std::string unknown;
      o->settings.disabled = parse_rule_list(v, &unknown).to_ullong();
      if (!unknown.empty()) {
        std::fprintf(stderr, "unknown rule or group: %s\n", unknown.c_str());
        return false;
      }
    } else if (a == "--session-window") {
      const char *v = value("--session-window");
      if (!v) return false;
      o->settings.session_window = std::atoi(v) > 0 ? std::atoi(v) : 60;
    } else if (a == "--session-burst") {
      const char *v = value("--session-burst");
      if (!v) return false;
      o->settings.session_burst = std::atoi(v) >= 0 ? std::atoi(v) : 5;
    } else if (a == "--excl-users") {
      const char *v = value("--excl-users");
      if (!v) return false;
      o->excl.parse(v);
    } else if (a == "--incl-users") {
      const char *v = value("--incl-users");
      if (!v) return false;
      o->incl.parse(v);
    } else if (a == "--summary") {
      o->summary = true;
    } else if (a == "-h" || a == "--help") {
      usage();
      std::exit(0);
    } else if (a.size() > 1 && a[0] == '-' && a != "-") {
      std::fprintf(stderr, "unknown option %s\n", a.c_str());
      usage();
      return false;
    } else {
      o->files.push_back(a);
    }
  }
  if (o->files.empty()) o->files.push_back("-");
  return true;
}

}  // namespace

int main(int argc, char **argv) {
  Options o;
  if (!parse_args(argc, argv, &o)) return 2;
  std::ios::sync_with_stdio(false);

  Stats st;
  // one processor (session tracker) per server: logs of several servers
  // can be scanned together
  std::map<std::string, std::unique_ptr<Processor>> procs;
  std::string current_line_rules;
  auto sink = [&](std::string_view line) {
    std::fwrite(line.data(), 1, line.size(), stdout);
    ++st.detections;
    if (o.summary) {
      // "rules":["a","b"] -> count each
      const size_t b = line.find("\"rules\":[");
      const size_t e = b == std::string_view::npos ? b : line.find(']', b);
      if (b != std::string_view::npos && e != std::string_view::npos) {
        std::string_view rs = line.substr(b + 9, e - b - 9);
        while (!rs.empty()) {
          const size_t q1 = rs.find('"');
          const size_t q2 = q1 == std::string_view::npos ? q1 : rs.find('"', q1 + 1);
          if (q2 == std::string_view::npos) break;
          ++st.by_rule[std::string(rs.substr(q1 + 1, q2 - q1 - 1))];
          rs.remove_prefix(q2 + 1);
        }
      }
    }
    return true;
  };

  int rc = 0;
  for (const std::string &path : o.files) {
    std::ifstream file;
    std::istream *in = &std::cin;
    if (path != "-") {
      file.open(path, std::ios::binary);
      if (!file) {
        std::fprintf(stderr, "cannot open %s\n", path.c_str());
        rc = 1;
        continue;
      }
      in = &file;
    }
    std::string line, serverhost;
    while (std::getline(*in, line)) {
      ++st.lines;
      Record r;
      bool malformed;
      if (!parse_line(line, &serverhost, &r, &malformed)) {
        st.malformed += malformed;
        continue;
      }
      if ((!o.incl.empty() || !o.excl.empty()) &&
          !sqli_detect_vendor::user_selected(o.incl, o.excl, r.user))
        continue;
      ++st.queries;
      auto &p = procs[serverhost];
      if (!p) p = std::make_unique<Processor>(o.settings, serverhost, sink);
      const uint64_t before = p->detections();
      p->process(r);
      if (o.summary && p->detections() != before) ++st.by_user[r.user];
    }
  }
  std::fflush(stdout);

  if (o.summary) {
    std::fprintf(stderr, "lines %llu, queries %llu, malformed %llu, detections %llu\n",
                 (unsigned long long)st.lines, (unsigned long long)st.queries,
                 (unsigned long long)st.malformed, (unsigned long long)st.detections);
    std::fprintf(stderr, "by rule:\n");
    for (const auto &kv : st.by_rule)
      std::fprintf(stderr, "  %-26s %llu\n", kv.first.c_str(), (unsigned long long)kv.second);
    std::fprintf(stderr, "by user:\n");
    for (const auto &kv : st.by_user)
      std::fprintf(stderr, "  %-26s %llu\n", kv.first.c_str(), (unsigned long long)kv.second);
  }
  return rc;
}
