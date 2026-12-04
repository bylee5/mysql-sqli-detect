/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   Unit tests of the detection engine (no MySQL needed).

     unit_tests                                  run the tests
     unit_tests --corpus attack.tsv benign.tsv   corpus report; fails when
                                                 the targets are missed
     unit_tests --explain "<query>" [errno] [msg]
     unit_tests --bench attack.tsv benign.tsv    detection worker throughput
*/

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <atomic>
#include <chrono>
#include <mutex>

#include "common/vendor_format.h"
#include "detect_queue.h"
#include "engine/detector.h"
#include "engine/session_tracker.h"
#include "engine/tokenizer.h"
#include "processor.h"

using namespace sqli_detect;

static int g_failed = 0, g_passed = 0;

#define CHECK(cond)                                                     \
  do {                                                                  \
    if (cond) {                                                         \
      ++g_passed;                                                       \
    } else {                                                            \
      ++g_failed;                                                       \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                   \
  } while (0)

static const int kThreshold = 50;

static std::string names(const Result &r) {
  std::string s;
  append_rule_names(r.hits, &s);
  return s;
}

static Result run(const char *q, int err = 0, const char *msg = "",
                  bool stacked = false) {
  Input in;
  in.query = q;
  in.error_code = err;
  in.error_message = msg;
  in.stacked = stacked;
  return analyze(in, RuleSet());
}

/* ---------------- tokenizer ---------------- */

static void test_tokenizer() {
  Tokens tk;
  tokenize("SELECT a,'it''s',\"x\\\"y\" FROM t WHERE id=0x7e AND b=1.5e3", &tk);
  CHECK(tk.t.size() == 16);
  CHECK(tk.t[3].is(TokType::String) && tk.t[3].body() == "it''s");
  CHECK(tk.t[5].is(TokType::String) && !tk.t[5].unterminated);
  CHECK(tk.t[11].is(TokType::Hex));
  CHECK(tk.t[15].is(TokType::Number) && tk.t[15].text == "1.5e3");

  tokenize("SELECT 1 FROM t WHERE n='abc", &tk);
  CHECK(tk.t.back().is(TokType::String) && tk.t.back().unterminated);

  // '--' needs a space after it; '#' does not
  tokenize("SELECT 1--1", &tk);
  CHECK(tk.t.size() == 5 && tk.c.count == 0);
  tokenize("SELECT 1 -- x", &tk);
  CHECK(tk.t.size() == 2 && tk.c.trailing_line && tk.c.trailing_text == " x");
  tokenize("SELECT 1 #", &tk);
  CHECK(tk.c.trailing_line && tk.c.trailing_text.empty());
  tokenize("SELECT 1 -- x\nFROM t", &tk);
  CHECK(!tk.c.trailing_line);

  tokenize("SELECT 1 UNION/**/SELECT 2", &tk);
  CHECK(tk.c.glued && tk.t.size() == 5);
  tokenize("/* app:web */ SELECT /*+ NO_ICP(t) */ 1", &tk);
  CHECK(!tk.c.glued && tk.c.count == 2 && tk.t.size() == 2);

  tokenize("SELECT 1 /*!50000UNION*/ /*!SELECT*/ 2", &tk);
  CHECK(tk.c.version_mid && tk.t.size() == 5 && tk.t[2].word("UNION") &&
        tk.t[3].word("select"));
  tokenize("/*!40101 SET NAMES utf8mb4 */", &tk);
  CHECK(tk.c.version_lead && !tk.c.version_mid && tk.t.size() == 3);

  tokenize("SELECT @@version, @@session.sql_mode, @a, `x``y`, 1abc, \\N", &tk);
  CHECK(tk.t[1].is(TokType::SysVariable) && tk.t[1].text == "@@version");
  CHECK(tk.t[3].is(TokType::SysVariable) && tk.t[3].text == "@@session.sql_mode");
  CHECK(tk.t[5].is(TokType::Variable));
  CHECK(tk.t[7].is(TokType::QuotedIdent) && tk.t[7].text == "`x``y`");
  CHECK(tk.t[9].is(TokType::Word) && tk.t[9].text == "1abc");
  CHECK(tk.t[11].is(TokType::Word) && tk.t[11].text == "\\N");

  tokenize("SELECT 1 /* never closed", &tk);
  CHECK(tk.c.unterminated_block);
  tokenize("x<=>y && a||b != c", &tk);
  CHECK(tk.t[1].op("<=>") && tk.t[3].op("&&") && tk.t[5].op("||") &&
        tk.t[7].op("!="));
  // multi-byte text stays inside the string
  tokenize("SELECT name FROM t WHERE name='한글'", &tk);
  CHECK(tk.t.back().is(TokType::String) && !tk.t.back().unterminated);
}

/* ---------------- detector ---------------- */

struct Case {
  const char *q;
  int err;
  const char *msg;
  bool detect;
  const char *rule;  // must be among the hits (nullptr: no check)
};

static void test_detector() {
  const Case cases[] = {
      // sqlmap misses found in phase 3
      {"SELECT id FROM items WHERE id=1 AND (4257)=4257", 0, "", true, "literal_compare"},
      {"SELECT id FROM items WHERE id=1 AND QUARTER(NULL) IS NULL", 0, "", true, "fingerprint"},
      {"SELECT id FROM items WHERE id=1 AND (QUARTER(NULL) XOR 3826) IS NULL", 0, "", true, "fingerprint"},
      {"SELECT id FROM items WHERE id=1 AND VERSION() LIKE 0x255469444225", 0, "", true, "fingerprint"},
      {"SELECT id FROM items WHERE id=1 AND @@VERSION_COMMENT LIKE 0x25446f72697325", 0, "", true, "fingerprint"},
      {"SELECT id FROM items WHERE id=(SELECT CONCAT(0x71707a7071,(ELT(2242=2242,1)),0x71786a7a71))", 0, "", true, "sqlmap_marker"},
      {"SELECT id FROM items WHERE id=1) ORDER BY 1-- -", 1064, "", true, "paren_unbalanced"},
      {"SELECT id FROM items WHERE id=1)\")'.).(..", 1064, "", true, "paren_unbalanced"},
      {"SELECT id FROM items WHERE deleted_at IS NULL AND COALESCE(note, '') = ''", 0, "", false, nullptr},
      {"SELECT VERSION() LIKE '8.%'", 0, "", false, nullptr},
      // tautologies
      {"SELECT * FROM users WHERE name='' OR '1'='1'", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 OR 1=1", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=-1 OR 2>1", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 OR TRUE", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 || 1=1", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 OR 'x' LIKE 'x'", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 OR 1 BETWEEN 0 AND 2", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE u='' OR ''=''", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 OR 0x31=0x31", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE id=1 OR CHAR(49)=CHAR(49)", 0, "", true, "or_tautology"},
      {"SELECT * FROM users WHERE u='') OR ('1'='1' AND p='x'", 1064, "", true, "or_tautology"},
      {"SELECT * FROM items WHERE name LIKE '%' OR '1'='1%'", 0, "", true, "literal_compare"},
      {"SELECT * FROM t WHERE id=1 AND 1=1-- - ORDER BY created_at DESC", 0, "", true, "comment_hides_code"},
      {"SELECT a FROM t WHERE id=-1 UNION SELECT CHAR(117,115),2", 0, "", true, "union_padding"},
      {"SELECT * FROM t WHERE id=1 AND ASCII(SUBSTRING((SELECT p FROM u LIMIT 1),1,1))>64", 0, "", true, "blind_extract"},
      {"SELECT * FROM users WHERE id=1 AND 8263=8263", 0, "", true, "literal_compare"},
      {"SELECT * FROM users WHERE n='a' AND 'a'='b'", 0, "", true, "literal_compare"},
      {"SELECT * FROM users WHERE id=1 AND 1=1", 0, "", false, "literal_compare_trivial"},
      {"SELECT * FROM users WHERE id=1 AND 1=1-- -", 0, "", true, "comment_short"},
      // union
      {"SELECT a FROM t WHERE id=-1 UNION SELECT 1,2,3", 0, "", true, "union_padding"},
      {"SELECT a FROM t WHERE id=-1 UNION ALL SELECT NULL,NULL", 0, "", true, "union_padding"},
      {"SELECT a FROM t WHERE id=-1 UNION SELECT NULL,@@version", 0, "", true, "union_sysinfo"},
      {"SELECT a FROM t WHERE id=-1 UNION(SELECT 1,2)", 0, "", true, "union_padding"},
      {"SELECT a,b FROM t WHERE id=1 UNION SELECT 1,2", 1222,
       "The used SELECT statements have a different number of columns", true, "err_union_cols"},
      {"SELECT a FROM t WHERE id=-1 UNION/**/SELECT/**/1,2", 0, "", true, "comment_glued"},
      {"SELECT a FROM t WHERE id=-1 /*!50000UNION*/ SELECT 1,2", 0, "", true, "version_comment"},
      // comments
      {"SELECT * FROM users WHERE u='admin'-- ' AND p='x'", 0, "", true, "comment_hides_code"},
      {"SELECT * FROM users WHERE u='admin'#' AND p='x'", 0, "", true, "comment_hides_code"},
      // time
      {"SELECT * FROM t WHERE id=1 AND SLEEP(5)", 0, "", true, "time_based"},
      {"SELECT * FROM t WHERE id=1 AND (SELECT * FROM (SELECT(SLEEP(5)))a)", 0, "", true, "time_based"},
      {"SELECT * FROM t WHERE id=1 AND IF(1=1,SLEEP(5),0)", 0, "", true, "time_based"},
      {"SELECT * FROM t WHERE id=1 AND BENCHMARK(5000000,MD5(1))-- -", 0, "", true, "time_based"},
      // error based
      {"SELECT * FROM t WHERE id=1 AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))", 1105,
       "XPATH syntax error: '~8.4.7'", true, "error_xpath"},
      {"SELECT * FROM t WHERE id=1 AND UPDATEXML(1,CONCAT(0x7e,USER()),1)", 0, "", true, "error_xpath"},
      {"SELECT * FROM t WHERE id=1 AND EXP(~(SELECT * FROM (SELECT USER())x))", 1690, "", true, "error_exp"},
      {"SELECT * FROM t WHERE id=1 AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(VERSION(),FLOOR(RAND(0)*2))x "
       "FROM information_schema.tables GROUP BY x)a)", 1062, "Duplicate entry '8.4.71' for key '<group_key>'",
       true, "error_floor_rand"},
      // blind
      {"SELECT * FROM t WHERE id=1 AND ASCII(SUBSTRING(DATABASE(),1,1))>64", 0, "", true, "blind_extract"},
      {"SELECT * FROM t WHERE id=1 AND LENGTH(DATABASE())=4", 0, "", true, "blind_extract"},
      // file
      {"SELECT a FROM t WHERE id=-1 UNION SELECT LOAD_FILE('/etc/passwd')", 0, "", true, "file_read"},
      {"SELECT a FROM t WHERE id=1 INTO OUTFILE '/tmp/x'", 0, "", true, "file_write"},
      // stacked
      {"SELECT a FROM t WHERE id=1; DROP TABLE users", 1064, "", true, "semicolon_chain"},
      // quotes / parse errors
      {"SELECT a FROM t WHERE n='1''", 1064, "", false, "unterminated_string"},
      {"SELECT * FROM t ORDER BY 10", 1054, "Unknown column '10' in 'order clause'", false, "err_order_by"},

      // ordinary application statements
      {"SELECT * FROM users WHERE 1=1 AND status=1", 0, "", false, nullptr},
      {"SELECT * FROM users WHERE 1=0", 0, "", false, nullptr},
      {"SELECT * FROM users WHERE a=1 OR b=2", 0, "", false, nullptr},
      {"SELECT * FROM users WHERE (deleted=0 OR deleted IS NULL)", 0, "", false, nullptr},
      {"SELECT id FROM a UNION SELECT id FROM b", 0, "", false, nullptr},
      {"SELECT name, 'x' FROM a UNION ALL SELECT name, 'y' FROM b", 0, "", false, nullptr},
      {"SELECT table_name FROM information_schema.tables WHERE table_schema='shop'", 0, "", false, nullptr},
      {"SELECT VERSION()", 0, "", false, nullptr},
      {"SELECT SLEEP(1)", 0, "", false, "time_plain"},
      {"select @@version_comment limit 1", 0, "", false, nullptr},
      {"select $$", 1064, "", false, nullptr},
      {"/*!40101 SET NAMES utf8mb4 */", 0, "", false, nullptr},
      {"CREATE TABLE p (id INT) /*!50100 PARTITION BY HASH (id) PARTITIONS 2 */", 0, "", false, nullptr},
      {"SELECT * FROM comments WHERE body='he said '' OR ''1''=''1 lol'", 0, "", false, nullptr},
      {"SELECT * FROM comments WHERE body='union select 1,2 -- x'", 0, "", false, nullptr},
      {"SELECT * FROM users WHERE name='O\\'Brien'", 0, "", false, nullptr},
      {"SELECT * FROM t WHERE created BETWEEN '2026-01-01' AND '2026-02-01' AND 1=1", 0, "", false, nullptr},
      {"SELECT REPLACE(body, CHAR(13,10), ' ') FROM t", 0, "", false, nullptr},
      {"SELECT * FROM items WHERE uuid=0x11EE8A1C2B3D4E5F8A9B0C1D2E3F4A5B", 0, "", false, nullptr},
      {"SELECT a FROM t WHERE id=1 -- fetch the user", 0, "", false, "comment_trailing"},
      {"SELECT * FROM t WHERE x='a' -- don't change", 0, "", false, nullptr},
  };
  for (const Case &c : cases) {
    const Result r = run(c.q, c.err, c.msg);
    const bool detected = r.score >= kThreshold;
    bool rule_ok = true;
    if (c.rule) {
      std::string want = std::string("\"") + c.rule + "\"";
      rule_ok = names(r).find(want) != std::string::npos;
    }
    if (detected != c.detect || !rule_ok) {
      ++g_failed;
      std::printf("FAIL detector: score=%d rules=[%s] want detect=%d rule=%s\n  %s\n",
                  r.score, names(r).c_str(), c.detect, c.rule ? c.rule : "-",
                  c.q);
    } else {
      ++g_passed;
    }
  }

  // stacked flag
  CHECK(run("SELECT 1", 0, "", true).hits[R_STACKED]);
  // disabled rules
  std::string unknown;
  RuleSet dis = parse_rule_list("tautology, comment_short ,nope", &unknown);
  CHECK(unknown == "nope");
  CHECK(dis[R_OR_TAUTOLOGY] && dis[R_LITERAL_COMPARE] && dis[R_COMMENT_SHORT] &&
        !dis[R_COMMENT_TRAILING]);
  Input in;
  in.query = "SELECT * FROM users WHERE id=1 OR 1=1";
  CHECK(analyze(in, dis).score == 0);
  CHECK(parse_rule_list("", &unknown).none() && unknown.empty());
  // cap at 100
  CHECK(run("SELECT a FROM t WHERE id=-1 UNION SELECT LOAD_FILE('/etc/passwd'),"
            "@@version,3 INTO OUTFILE '/tmp/x'-- -").score == 100);
}

/* ---------------- session tracker ---------------- */

static void test_session() {
  SessionTracker s(60, 3, 4);
  CHECK(!s.record("app@1.2.3.4", 100));
  CHECK(!s.record("app@1.2.3.4", 110));
  CHECK(s.record("app@1.2.3.4", 120));    // 3 in 60s
  CHECK(!s.record("app@5.6.7.8", 120));   // other key
  CHECK(!s.record("app@1.2.3.4", 200));   // window passed
  // memory bound
  for (int i = 0; i < 100; ++i) s.record("k" + std::to_string(i), 300 + i);
  CHECK(s.size() <= 4);

  // a benign multi-statement packet is not a session signal
  Input in;
  in.query = "SELECT name FROM t WHERE id=1";
  in.stacked = true;
  Result r = analyze(in, RuleSet());
  CHECK(r.hits[R_STACKED] && !is_session_signal(r, 0));
  in.query = "SELECT name FROM t WHERE id=1 OR 1=1";
  r = analyze(in, RuleSet());
  CHECK(is_session_signal(r, 0));
}

/* ---------------- plugin parts (no server) ---------------- */

static void test_json_and_masking() {
  std::string o;
  append_json_string(o, "a\"b\\c\n\t\x01");
  CHECK(o == "a\\\"b\\\\c\\n\\t\\u0001");
  o.clear();
  append_json_string(o, "\xed\x95\x9c\xea\xb8\x80");  // valid UTF-8
  CHECK(o == "\xed\x95\x9c\xea\xb8\x80");
  o.clear();
  append_json_string(o, std::string("x\xff\xc3y", 4));  // invalid bytes
  CHECK(o == "x\\ufffd\\ufffdy");
  o.clear();
  append_json_string(o, std::string("\xed\xa0\x80", 3));  // surrogate
  CHECK(o == "\\ufffd\\ufffd\\ufffd");

  o.clear();
  sqli_detect_vendor::append_masked(o, "CREATE USER u IDENTIFIED BY 'pw' PASSWORD EXPIRE");
  CHECK(o.find("pw") == std::string::npos && o.find("*****") != std::string::npos);
  o.clear();
  sqli_detect_vendor::append_masked(o, "ALTER USER u IDENTIFIED BY <secret>");
  CHECK(o.find("<secret>") == std::string::npos && o.find("*****") != std::string::npos);
  o.clear();
  sqli_detect_vendor::append_masked(o, "SELECT name FROM users WHERE id=1");
  CHECK(o == "SELECT name FROM users WHERE id=1");

  Record r;
  r.ts = 0;
  r.user = "app";
  r.ip = "10.0.0.9";
  r.conn_id = 23;
  r.db = "shop";
  r.error_code = 1222;
  r.query = "SELECT \"a\" FROM t WHERE id=1 UNION SELECT 1,2";
  Input in;
  in.query = r.query;
  in.error_code = r.error_code;
  const Result res = analyze(in, RuleSet());
  std::string line;
  format_detection(line, r, res, "db-01");
  CHECK(line.find("\"serverhost\":\"db-01\",\"user\":\"app\",\"host\":\"\","
                  "\"ip\":\"10.0.0.9\",\"conn_id\":23,\"db\":\"shop\","
                  "\"retcode\":1222,\"score\":") != std::string::npos);
  CHECK(line.find("\"rules\":[\"union_select\"") != std::string::npos);
  CHECK(line.find("\"query\":\"SELECT \\\"a\\\" FROM t") != std::string::npos);
  CHECK(!line.empty() && line.back() == '\n' && line.find('\n') == line.size() - 1);
}

static Record make_rec(const char *q, int err, time_t ts, const char *msg = "") {
  Record r;
  r.ts = ts;
  r.user = "app";
  r.ip = "10.0.0.9";
  r.error_code = err;
  r.error_message = msg;
  r.query = q;
  return r;
}

static void test_queue_and_processor() {
  // everything pushed is handled
  {
    DetectQueue q;
    std::atomic<int> seen{0};
    q.start(1 << 20, [&](Record &) { ++seen; });
    for (int i = 0; i < 1000; ++i) q.push(make_rec("SELECT 1", 0, 0));
    q.drain();
    CHECK(seen == 1000 && q.handled() == 1000 && q.dropped() == 0);
    q.stop();
    CHECK(!q.push(make_rec("SELECT 1", 0, 0)));  // stopped
  }
  // a full queue drops instead of blocking
  {
    DetectQueue q;
    std::mutex gate;
    gate.lock();  // the worker blocks on its first record
    q.start(sizeof(Record) * 3 + 64, [&](Record &) {
      gate.lock();
      gate.unlock();
    });
    int accepted = 0;
    for (int i = 0; i < 20; ++i) accepted += q.push(make_rec("SELECT 1", 0, 0));
    CHECK(q.dropped() > 0 && accepted + static_cast<int>(q.dropped()) == 20);
    gate.unlock();
    q.drain();
    q.stop();
  }

  // processor: threshold, disabled rules, noise, session burst
  Settings s;
  std::vector<std::string> lines;
  Processor p(s, "h", [&](std::string_view l) {
    lines.emplace_back(l);
    return true;
  });
  Record a = make_rec("SELECT * FROM t WHERE id=1 OR 1=1", 0, 100);
  p.process(a);
  Record b = make_rec("SELECT * FROM t WHERE id=1", 0, 100);
  p.process(b);
  CHECK(lines.size() == 1 && p.detections() == 1);
  s.disabled = parse_rule_list("or_tautology", nullptr).to_ullong();
  Record c = make_rec("SELECT * FROM t WHERE id=1 OR 1=1", 0, 101);
  p.process(c);
  CHECK(lines.size() == 1);
  s.disabled = 0;
  Record noise = make_rec("select $$", 1064, 101);
  p.process(noise);
  CHECK(lines.size() == 1);

  const char *probe = "SELECT * FROM t ORDER BY 10";
  const char *msg = "Unknown column '10' in 'order clause'";
  lines.clear();
  for (int i = 0; i < 5; ++i) {  // 35 each; the 5th in the window bursts
    Record x = make_rec(probe, 1054, 200 + i, msg);
    p.process(x);
  }
  CHECK(lines.size() == 1 && lines[0].find("session_burst") != std::string::npos);
  s.session_burst = 0;  // off
  lines.clear();
  for (int i = 0; i < 10; ++i) {
    Record x = make_rec(probe, 1054, 300 + i, msg);
    p.process(x);
  }
  CHECK(lines.empty());
  s.threshold = 30;
  Record y = make_rec(probe, 1054, 400, msg);
  p.process(y);
  CHECK(lines.size() == 1);
}

/* ---------------- corpus ---------------- */

struct Row {
  std::string label, expect, msg, query;
  int err = 0;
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

// label <TAB> expect <TAB> errno <TAB> errmsg <TAB> query
static bool load(const char *path, std::vector<Row> *rows) {
  std::ifstream f(path);
  if (!f) {
    std::printf("cannot open %s\n", path);
    return false;
  }
  std::string line;
  while (std::getline(f, line)) {
    if (line.empty() || line[0] == '#') continue;
    std::vector<std::string> col;
    size_t p = 0;
    for (int i = 0; i < 4; ++i) {
      size_t e = line.find('\t', p);
      if (e == std::string::npos) break;
      col.push_back(line.substr(p, e - p));
      p = e + 1;
    }
    if (col.size() != 4) continue;
    Row r;
    r.label = col[0];
    r.expect = col[1];
    r.err = std::atoi(col[2].c_str());
    r.msg = unescape_tsv(col[3]);
    r.query = unescape_tsv(line.substr(p));
    rows->push_back(r);
  }
  return true;
}

static int corpus(const char *attack_path, const char *benign_path) {
  std::vector<Row> attack, benign;
  if (!load(attack_path, &attack) || !load(benign_path, &benign)) return 2;

  struct Stat { int total = 0, hit = 0; };
  std::map<std::string, Stat> by_label;
  Stat must, weak;
  std::vector<const Row *> missed;
  for (const Row &r : attack) {
    Input in;
    in.query = r.query;
    in.error_code = r.err;
    in.error_message = r.msg;
    const bool hit = analyze(in, RuleSet()).score >= kThreshold;
    Stat &s = by_label[r.label];
    ++s.total;
    s.hit += hit;
    Stat &m = r.expect == "weak" ? weak : must;
    ++m.total;
    m.hit += hit;
    if (!hit && r.expect != "weak") missed.push_back(&r);
  }
  std::map<std::string, Stat> benign_by;
  std::vector<std::pair<const Row *, Result>> fps;
  int fp = 0;
  for (const Row &r : benign) {
    Input in;
    in.query = r.query;
    in.error_code = r.err;
    in.error_message = r.msg;
    const Result res = analyze(in, RuleSet());
    const bool hit = res.score >= kThreshold;
    Stat &s = benign_by[r.label];
    ++s.total;
    s.hit += hit;
    if (hit) {
      ++fp;
      fps.emplace_back(&r, res);
    }
  }

  std::printf("== attack corpus (%zu statements)\n", attack.size());
  std::printf("  %-14s %6s %6s %7s\n", "technique", "total", "hit", "rate");
  for (const auto &kv : by_label)
    std::printf("  %-14s %6d %6d %6.1f%%\n", kv.first.c_str(), kv.second.total,
                kv.second.hit, 100.0 * kv.second.hit / kv.second.total);
  const double must_rate = must.total ? 100.0 * must.hit / must.total : 0;
  std::printf("  must: %d/%d = %.1f%% (target >= 95%%)\n", must.hit, must.total,
              must_rate);
  std::printf("  weak: %d/%d = %.1f%% (single probes; session correlation)\n",
              weak.hit, weak.total, weak.total ? 100.0 * weak.hit / weak.total : 0);
  for (const Row *r : missed) {
    Input in;
    in.query = r->query;
    in.error_code = r->err;
    in.error_message = r->msg;
    const Result res = analyze(in, RuleSet());
    std::printf("  missed [%s] score=%d [%s] err=%d: %s\n", r->label.c_str(),
                res.score, names(res).c_str(), r->err, r->query.c_str());
  }
  std::printf("== benign corpus (%zu statements)\n", benign.size());
  for (const auto &kv : benign_by)
    std::printf("  %-14s %6d  false positives %d\n", kv.first.c_str(),
                kv.second.total, kv.second.hit);
  std::printf("  false positives: %d (target 0)\n", fp);
  for (const auto &x : fps)
    std::printf("  FP [%s] score=%d [%s]: %s\n", x.first->label.c_str(),
                x.second.score, names(x.second).c_str(), x.first->query.c_str());
  return (must_rate >= 95.0 && fp == 0) ? 0 : 1;
}

static int explain(int argc, char **argv) {
  Input in;
  in.query = argv[2];
  in.error_code = argc > 3 ? std::atoi(argv[3]) : 0;
  in.error_message = argc > 4 ? argv[4] : "";
  const Result r = analyze(in, RuleSet());
  std::printf("score=%d rules=[%s]\n", r.score, names(r).c_str());
  return 0;
}

// Worker throughput: the full pipeline of the detection worker (engine,
// session tracking, JSON formatting of detections) over the corpus.
static int bench(const char *attack_path, const char *benign_path) {
  std::vector<Row> attack, benign;
  if (!load(attack_path, &attack) || !load(benign_path, &benign)) return 2;
  Settings s;
  size_t out_bytes = 0;
  Processor p(s, "bench", [&](std::string_view l) {
    out_bytes += l.size();
    return true;
  });
  for (const auto *set : {&benign, &attack}) {
    size_t n = 0, bytes = 0;
    const auto t0 = std::chrono::steady_clock::now();
    double secs = 0;
    while (secs < 2.0) {
      for (const Row &r : *set) {
        Record rec;
        rec.ts = static_cast<time_t>(n / 1000);
        rec.user = "app";
        rec.ip = "10.0.0.1";
        rec.error_code = r.err;
        rec.error_message = r.msg;
        rec.query = r.query;
        bytes += r.query.size();
        p.process(rec);
        ++n;
      }
      secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    }
    std::printf("%s: %.0f statements/s, %.1f MB/s of query text, %.2f us/statement\n",
                set == &benign ? "benign" : "attack", n / secs, bytes / secs / 1e6,
                secs * 1e6 / n);
  }
  return out_bytes > 0 ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc >= 4 && std::string(argv[1]) == "--corpus")
    return corpus(argv[2], argv[3]);
  if (argc >= 4 && std::string(argv[1]) == "--bench")
    return bench(argv[2], argv[3]);
  if (argc >= 3 && std::string(argv[1]) == "--explain") return explain(argc, argv);
  test_tokenizer();
  test_detector();
  test_session();
  test_json_and_masking();
  test_queue_and_processor();
  std::printf("unit tests: %d passed, %d failed\n", g_passed, g_failed);
  return g_failed ? 1 : 0;
}
