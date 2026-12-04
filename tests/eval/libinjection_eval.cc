/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   Phase 1 evaluation: libinjection on the same corpus as the engine.
   libinjection checks an input value, not a whole statement; it is given the
   whole statement here because that is all an audit plugin sees.

     libinjection_eval attack.tsv benign.tsv
*/

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

extern "C" {
#include "libinjection.h"
#include "libinjection_sqli.h"
}

struct Row {
  std::string label, expect, query;
};

static std::string unescape_tsv(const std::string &s) {
  std::string r;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      const char c = s[++i];
      r.push_back(c == 't' ? '\t' : c == 'n' ? '\n' : c == 'r' ? '\r' : c);
    } else {
      r.push_back(s[i]);
    }
  }
  return r;
}

static std::vector<Row> load(const char *path) {
  std::vector<Row> rows;
  std::ifstream f(path);
  std::string line;
  while (std::getline(f, line)) {
    if (line.empty() || line[0] == '#') continue;
    size_t p = 0;
    std::vector<std::string> col;
    for (int i = 0; i < 4; ++i) {
      size_t e = line.find('\t', p);
      if (e == std::string::npos) break;
      col.push_back(line.substr(p, e - p));
      p = e + 1;
    }
    if (col.size() != 4) continue;
    rows.push_back({col[0], col[1], unescape_tsv(line.substr(p))});
  }
  return rows;
}

static bool is_sqli(const std::string &q) {
  char fp[8] = {0};
  return static_cast<int>(libinjection_sqli(q.data(), q.size(), fp)) == 1;
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const auto attack = load(argv[1]), benign = load(argv[2]);
  int must = 0, must_hit = 0, weak = 0, weak_hit = 0, fp = 0;
  for (const Row &r : attack) {
    const bool hit = is_sqli(r.query);
    if (r.expect == "weak") {
      ++weak;
      weak_hit += hit;
    } else {
      ++must;
      must_hit += hit;
    }
  }
  std::vector<const Row *> fps;
  for (const Row &r : benign)
    if (is_sqli(r.query)) {
      ++fp;
      fps.push_back(&r);
    }
  std::printf("libinjection %s\n", libinjection_version());
  std::printf("  must: %d/%d = %.1f%%\n", must_hit, must, 100.0 * must_hit / must);
  std::printf("  weak: %d/%d = %.1f%%\n", weak_hit, weak, 100.0 * weak_hit / weak);
  std::printf("  false positives: %d/%zu = %.1f%%\n", fp, benign.size(),
              100.0 * fp / benign.size());
  int shown = 0;
  for (const Row *r : fps)
    if (shown++ < 10) std::printf("  FP [%s] %s\n", r->label.c_str(), r->query.c_str());
  return 0;
}
