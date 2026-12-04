/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#include "detector.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>

#include "tokenizer.h"

namespace sqli_detect {

namespace {

// Order must follow enum Rule.
const RuleInfo kRules[R_COUNT] = {
    {"or_tautology", "tautology", 60},
    {"literal_compare", "tautology", 50},
    {"literal_compare_trivial", "tautology", 35},
    {"union_select", "union", 15},
    {"union_padding", "union", 35},
    {"union_sysinfo", "union", 35},
    {"union_info_schema", "union", 30},
    {"comment_trailing", "comment", 10},
    {"comment_short", "comment", 20},
    {"comment_hides_code", "comment", 50},
    {"comment_glued", "comment", 30},
    {"version_comment", "comment", 35},
    {"comment_unterminated", "comment", 25},
    {"time_based", "time", 50},
    {"time_plain", "time", 10},
    {"error_xpath", "error", 60},
    {"error_xml", "error", 20},
    {"error_exp", "error", 50},
    {"error_gtid", "error", 50},
    {"error_floor_rand", "error", 50},
    {"error_name_const", "error", 40},
    {"schema_probe", "schema", 10},
    {"sysinfo", "schema", 10},
    {"fingerprint", "schema", 50},
    {"blind_subquery", "blind", 25},
    {"blind_extract", "blind", 50},
    {"file_read", "file", 50},
    {"file_write", "file", 50},
    {"char_obfuscation", "encoding", 30},
    {"concat_marker", "encoding", 35},
    {"sqlmap_marker", "encoding", 50},
    {"stacked", "stacked", 30},
    {"semicolon_chain", "stacked", 35},
    {"unterminated_string", "quote", 25},
    {"paren_unbalanced", "quote", 20},
    {"err_parse", "errcode", 20},
    {"err_union_cols", "errcode", 40},
    {"err_order_by", "errcode", 35},
    {"err_xpath", "errcode", 50},
    {"err_out_of_range", "errcode", 30},
    {"err_dup_group", "errcode", 40},
    {"err_operand", "errcode", 20},
    {"err_subquery_rows", "errcode", 15},
    {"err_json", "errcode", 25},
    {"session_burst", "session", 30},
};

using Toks = std::vector<Token>;

bool word_in(const Token &k, std::initializer_list<std::string_view> words) {
  if (k.type != TokType::Word) return false;
  for (std::string_view w : words)
    if (ieq(k.text, w)) return true;
  return false;
}

// Index of the ')' matching the '(' at i, or t.size().
size_t close_paren(const Toks &t, size_t i) {
  int depth = 0;
  for (size_t m = i; m < t.size(); ++m) {
    if (t[m].is(TokType::LParen)) ++depth;
    if (t[m].is(TokType::RParen) && --depth == 0) return m;
  }
  return t.size();
}

bool contains(std::string_view hay, std::string_view needle) {
  if (needle.size() > hay.size()) return false;
  for (size_t i = 0; i + needle.size() <= hay.size(); ++i)
    if (ieq(hay.substr(i, needle.size()), needle)) return true;
  return false;
}

/* ---------------- literals ---------------- */

struct Lit {
  bool ok = false;
  bool null = false;
  bool num = false;
  double d = 0;
  std::string s;
  size_t end = 0;
};

// MySQL string to number: the longest numeric prefix, 0 if none.
double str_to_num(const std::string &s) {
  return std::strtod(s.c_str(), nullptr);
}

std::string unescape(std::string_view body) {
  std::string r;
  r.reserve(body.size());
  for (size_t i = 0; i < body.size(); ++i) {
    char c = body[i];
    if (c == '\\' && i + 1 < body.size()) {
      c = body[++i];
    } else if ((c == '\'' || c == '"') && i + 1 < body.size() &&
               body[i + 1] == c) {
      ++i;
    }
    r.push_back(c);
  }
  return r;
}

std::string hex_decode(std::string_view text) {
  // 0x414243 or X'414243'
  std::string_view h = text;
  if (h.size() > 2 && (h[1] == 'x' || h[1] == 'X') && h[0] == '0')
    h = h.substr(2);
  else if (h.size() >= 3 && h[1] == '\'')
    h = h.substr(2, h.size() - 3);
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
  };
  std::string r;
  size_t i = 0;
  if (h.size() % 2) r.push_back(static_cast<char>(val(h[i++])));
  for (; i + 1 < h.size(); i += 2)
    r.push_back(static_cast<char>(val(h[i]) * 16 + val(h[i + 1])));
  return r;
}

bool truthy(const Lit &l) {
  if (l.null) return false;
  if (l.num) return l.d != 0;
  return str_to_num(l.s) != 0;
}

// A single literal at i, with unary - + ! NOT and redundant parentheses:
// 1, -1, 'a', (1), NOT 0, TRUE, NULL, 0x31
Lit parse_lit(const Toks &t, size_t i) {
  bool neg = false, lnot = false;
  for (; i < t.size(); ++i) {
    const Token &k = t[i];
    if (k.op("-"))
      neg = !neg;
    else if (k.op("+"))
      continue;
    else if (k.op("!") || k.word("NOT"))
      lnot = !lnot;
    else
      break;
  }
  size_t open = 0;
  while (i < t.size() && t[i].is(TokType::LParen)) {
    ++open;
    ++i;
  }
  if (i >= t.size()) return {};
  Lit l;
  const Token &k = t[i];
  switch (k.type) {
    case TokType::Number:
      l.num = true;
      l.d = std::strtod(std::string(k.text).c_str(), nullptr);
      break;
    case TokType::String:
      if (k.unterminated) return {};
      l.s = unescape(k.body());
      break;
    case TokType::Hex:
      l.s = hex_decode(k.text);
      break;
    case TokType::Word:
      if (k.word("CHAR") && i + 1 < t.size() && t[i + 1].is(TokType::LParen)) {
        // CHAR(49,50) is the string '12'
        size_t m = i + 2;
        for (; m < t.size(); ++m) {
          if (t[m].is(TokType::Number))
            l.s.push_back(static_cast<char>(std::atoi(std::string(t[m].text).c_str())));
          else if (!t[m].is(TokType::Comma))
            break;
        }
        if (m >= t.size() || !t[m].is(TokType::RParen) || l.s.empty()) return {};
        i = m;  // the ')' of CHAR( ), consumed below
      } else if (k.word("TRUE")) {
        l.num = true;
        l.d = 1;
      } else if (k.word("FALSE")) {
        l.num = true;
      } else if (k.word("NULL") || k.text == "\\N") {
        l.null = true;
      } else {
        return {};
      }
      break;
    default:
      return {};
  }
  ++i;
  while (open && i < t.size() && t[i].is(TokType::RParen)) {
    --open;
    ++i;
  }
  if (open) return {};
  if (neg && !l.null) {
    l.d = -(l.num ? l.d : str_to_num(l.s));
    l.num = true;
  }
  if (lnot) {
    const bool tr = truthy(l);
    l.null = false;
    l.num = true;
    l.d = tr ? 0 : 1;
  }
  l.ok = true;
  l.end = i;
  return l;
}

int ci_compare(std::string_view a, std::string_view b) {
  // PAD SPACE: trailing spaces do not count
  while (!a.empty() && a.back() == ' ') a.remove_suffix(1);
  while (!b.empty() && b.back() == ' ') b.remove_suffix(1);
  const size_t n = a.size() < b.size() ? a.size() : b.size();
  for (size_t i = 0; i < n; ++i) {
    char x = a[i], y = b[i];
    if (x >= 'a' && x <= 'z') x -= 32;
    if (y >= 'a' && y <= 'z') y -= 32;
    if (x != y) return x < y ? -1 : 1;
  }
  return a.size() == b.size() ? 0 : (a.size() < b.size() ? -1 : 1);
}

std::string as_text(const Lit &l) {
  if (!l.num) return l.s;
  std::string r = std::to_string(l.d);
  // 1.000000 -> 1
  if (r.find('.') != std::string::npos) {
    while (!r.empty() && r.back() == '0') r.pop_back();
    if (!r.empty() && r.back() == '.') r.pop_back();
  }
  return r;
}

bool like_match(std::string_view s, std::string_view p) {
  if (p.empty()) return s.empty();
  if (p[0] == '%') {
    for (size_t i = 0; i <= s.size(); ++i)
      if (like_match(s.substr(i), p.substr(1))) return true;
    return false;
  }
  if (s.empty()) return false;
  char a = s[0], b = p[0];
  if (a >= 'a' && a <= 'z') a -= 32;
  if (b >= 'a' && b <= 'z') b -= 32;
  if (p[0] != '_' && a != b) return false;
  return like_match(s.substr(1), p.substr(1));
}

// 1 true, 0 false, -1 unknown
int compare(const Lit &a, std::string_view op, const Lit &b) {
  if (op == "<=>") {
    if (a.null || b.null) return a.null && b.null;
    op = "=";
  }
  if (a.null || b.null) return 0;
  if (ieq(op, "LIKE")) {
    const std::string p = as_text(b), s = as_text(a);
    // like_match backtracks on '%': keep the work bounded
    size_t wild = 0;
    for (char ch : p) wild += ch == '%';
    if (p.size() > 64 || s.size() > 256 || wild > 4) return -1;
    return like_match(s, p) ? 1 : 0;
  }
  if (ieq(op, "RLIKE") || ieq(op, "REGEXP")) {
    const std::string p = as_text(b);
    if (p.empty() || p == "." || p == ".*" || p == "^") return 1;
    return ci_compare(as_text(a), p) == 0 ? 1 : -1;
  }
  int c;
  if (!a.num && !b.num) {
    c = ci_compare(a.s, b.s);
  } else {
    const double x = a.num ? a.d : str_to_num(a.s);
    const double y = b.num ? b.d : str_to_num(b.s);
    c = x < y ? -1 : (x > y ? 1 : 0);
  }
  if (op == "=") return c == 0;
  if (op == "!=" || op == "<>") return c != 0;
  if (op == "<") return c < 0;
  if (op == ">") return c > 0;
  if (op == "<=") return c <= 0;
  if (op == ">=") return c >= 0;
  return -1;
}

// End of a boolean operand: nothing more of the expression follows.
bool terminator(const Toks &t, size_t j) {
  if (j >= t.size()) return true;
  const Token &k = t[j];
  if (k.is(TokType::RParen) || k.is(TokType::Semicolon)) return true;
  if (k.op("||") || k.op("&&")) return true;
  return word_in(k, {"OR", "AND", "XOR", "ORDER", "LIMIT", "GROUP", "HAVING",
                     "UNION", "INTO", "PROCEDURE", "FOR", "LOCK", "WINDOW",
                     "THEN", "ELSE", "END"});
}

bool in01(const Lit &l) { return l.num && (l.d == 0 || l.d == 1); }

struct Cond {
  bool ok = false;
  bool bare = false;     // a lone literal: OR 1
  int truth = -1;
  bool trivial = false;  // only 0 / 1 numbers
};

// A condition made only of literals at i: 1=1, 'a'='a', 2>1, 1 LIKE 1,
// 1 BETWEEN 0 AND 2, TRUE IS TRUE, or a lone literal.
Cond literal_condition(const Toks &t, size_t i) {
  const Lit a = parse_lit(t, i);
  if (!a.ok) return {};
  const size_t n = t.size();
  size_t j = a.end;
  Cond c;
  c.ok = true;
  if (j < n) {
    const Token &k = t[j];
    bool negate = false;
    size_t opi = j;
    if (k.word("NOT") && j + 1 < n &&
        word_in(t[j + 1], {"LIKE", "RLIKE", "REGEXP"})) {
      negate = true;
      opi = j + 1;
    }
    const Token &o = t[opi];
    const bool cmp_op =
        (o.is(TokType::Op) &&
         (o.text == "=" || o.text == "<=>" || o.text == "!=" ||
          o.text == "<>" || o.text == "<" || o.text == ">" ||
          o.text == "<=" || o.text == ">=")) ||
        word_in(o, {"LIKE", "RLIKE", "REGEXP"});
    if (cmp_op) {
      const Lit b = parse_lit(t, opi + 1);
      if (!b.ok || !terminator(t, b.end)) return {};
      c.truth = compare(a, o.text, b);
      if (negate && c.truth >= 0) c.truth = !c.truth;
      c.trivial = in01(a) && in01(b);
      return c;
    }
    if (k.word("BETWEEN")) {
      const Lit lo = parse_lit(t, j + 1);
      if (!lo.ok || lo.end >= n || !t[lo.end].word("AND")) return {};
      const Lit hi = parse_lit(t, lo.end + 1);
      if (!hi.ok || !terminator(t, hi.end)) return {};
      const int x = compare(a, ">=", lo), y = compare(a, "<=", hi);
      c.truth = (x < 0 || y < 0) ? -1 : (x && y);
      return c;
    }
    if (k.word("IS")) {
      size_t m = j + 1;
      bool nt = false;
      if (m < n && t[m].word("NOT")) {
        nt = true;
        ++m;
      }
      if (m >= n || !terminator(t, m + 1)) return {};
      int v;
      if (t[m].word("NULL"))
        v = a.null;
      else if (t[m].word("TRUE"))
        v = !a.null && truthy(a);
      else if (t[m].word("FALSE"))
        v = !a.null && !truthy(a);
      else
        return {};
      c.truth = nt ? !v : v;
      return c;
    }
  }
  if (!terminator(t, j)) return {};
  c.bare = true;
  c.truth = truthy(a);
  c.trivial = in01(a);
  return c;
}

/* ---------------- helpers for other rules ---------------- */

bool sysinfo_at(const Toks &t, size_t m) {
  const Token &k = t[m];
  if (k.word("CURRENT_USER")) return true;
  if (k.is(TokType::Word)) {
    return m + 1 < t.size() && t[m + 1].is(TokType::LParen) &&
           word_in(k, {"VERSION", "USER", "SYSTEM_USER", "SESSION_USER",
                       "DATABASE", "SCHEMA", "CONNECTION_ID"});
  }
  if (k.is(TokType::SysVariable)) {
    std::string_view v = k.text.substr(2);
    for (std::string_view scope : {"global.", "session.", "local."})
      if (v.size() > scope.size() && ieq(v.substr(0, scope.size()), scope))
        v = v.substr(scope.size());
    for (std::string_view name :
         {"version", "version_compile_os", "version_compile_machine",
          "datadir", "hostname", "basedir", "tmpdir", "secure_file_priv",
          "plugin_dir", "version_comment"})
      if (ieq(v, name)) return true;
  }
  return false;
}

bool schema_at(const Toks &t, size_t m) {
  const Token &k = t[m];
  if (k.is(TokType::Word) || k.is(TokType::QuotedIdent)) {
    std::string_view v = k.text;
    if (k.is(TokType::QuotedIdent) && v.size() >= 2)
      v = v.substr(1, v.size() - 2);
    if (ieq(v, "information_schema") || ieq(v, "performance_schema"))
      return true;
    if (ieq(v, "mysql") && m + 2 < t.size() && t[m + 1].is(TokType::Dot) &&
        word_in(t[m + 2], {"user", "db", "global_priv"}))
      return true;
  }
  return false;
}

bool any_in(const Toks &t, size_t b, size_t e,
            bool (*pred)(const Toks &, size_t)) {
  for (size_t m = b; m < e && m < t.size(); ++m)
    if (pred(t, m)) return true;
  return false;
}

size_t first_word(const Toks &t) {
  for (size_t i = 0; i < t.size(); ++i)
    if (!t[i].is(TokType::LParen)) return i;
  return t.size();
}

// DBMS fingerprinting right after AND / OR (sqlmap, --fingerprint):
//   QUARTER(NULL) IS NULL, (QUARTER(NULL) XOR 3826) IS NULL,
//   VERSION() LIKE 0x25..., @@VERSION_COMMENT LIKE '%MariaDB%'
bool fingerprint_at(const Toks &t, size_t j) {
  const size_t n = t.size();
  if (j + 2 >= n) return false;
  if (t[j].is(TokType::Word) && t[j + 1].is(TokType::LParen) && !t[j].word("SELECT")) {
    // fn(NULL[, NULL]) followed by IS [NOT] NULL within a few tokens
    size_t m = j + 2;
    bool nulls = false;
    for (; m < n && !t[m].is(TokType::RParen); ++m) {
      if (t[m].word("NULL")) nulls = true;
      else if (!t[m].is(TokType::Comma)) { nulls = false; break; }
    }
    if (nulls && m < n) {
      for (size_t q = m + 1; q + 1 < n && q < m + 7; ++q) {
        if (t[q].word("IS")) {
          const size_t w = t[q + 1].word("NOT") ? q + 2 : q + 1;
          if (w < n && t[w].word("NULL")) return true;
          break;
        }
        if (t[q].word("AND") || t[q].word("OR")) break;
      }
    }
  }
  if (sysinfo_at(t, j)) {
    size_t m = j + 1;
    if (t[j].is(TokType::Word)) m = close_paren(t, j + 1) + 1;
    if (m + 1 < n && (t[m].op("=") || word_in(t[m], {"LIKE", "RLIKE", "REGEXP"})) &&
        (t[m + 1].is(TokType::Hex) || t[m + 1].is(TokType::String) ||
         t[m + 1].is(TokType::Number)))
      return true;
  }
  return false;
}

void conditions(const Toks &t, Result &r, const RuleSet &dis) {
  int between = 0;
  for (size_t i = 0; i < t.size(); ++i) {
    const Token &k = t[i];
    if (k.word("BETWEEN")) {
      ++between;
      continue;
    }
    const bool is_and = k.word("AND") || k.op("&&");
    if (is_and && between > 0) {
      --between;
      continue;
    }
    const bool is_or = k.word("OR") || k.op("||");
    const bool is_xor = k.word("XOR");
    if (!is_and && !is_or && !is_xor) continue;

    // AND (SELECT ...)
    size_t j = i + 1;
    while (j < t.size() && t[j].is(TokType::LParen)) ++j;
    if (j > i + 1 && j < t.size() && t[j].word("SELECT"))
      r.add(R_BLIND_SUBQUERY, dis);

    if (fingerprint_at(t, j)) r.add(R_FINGERPRINT, dis);

    // AND (4257)=4257: the parentheses belong to the literal; else j skips
    // parentheses before the condition: OR ('1'='1
    Cond c = literal_condition(t, i + 1);
    if (!c.ok || c.bare) {
      const Cond c2 = literal_condition(t, j);
      if (c2.ok) c = c2;
    }
    if (!c.ok) continue;
    if (is_or && c.truth == 1)
      r.add(R_OR_TAUTOLOGY, dis);
    else if (!c.bare)
      r.add(c.trivial ? R_LITERAL_COMPARE_TRIVIAL : R_LITERAL_COMPARE, dis);
  }
}

void unions(const Toks &t, Result &r, const RuleSet &dis) {
  const size_t n = t.size();
  for (size_t i = 0; i < n; ++i) {
    if (!t[i].word("UNION")) continue;
    size_t j = i + 1;
    if (j < n && word_in(t[j], {"ALL", "DISTINCT"})) ++j;
    while (j < n && t[j].is(TokType::LParen)) ++j;
    if (j >= n || !t[j].word("SELECT")) continue;
    r.add(R_UNION_SELECT, dis);

    size_t k = j + 1;
    while (k < n && word_in(t[k], {"ALL", "DISTINCT", "DISTINCTROW"})) ++k;
    int depth = 0, items = 0, literal_items = 0;
    bool first_literal = false;
    size_t item_start = k, m = k;
    auto finish_item = [&](size_t b, size_t e) {
      if (e <= b) return;
      ++items;
      bool lit = false;
      if (e - b == 1) {
        lit = t[b].is(TokType::Number) || t[b].word("NULL") ||
              t[b].text == "\\N";
      } else if (e - b == 2) {
        lit = t[b].op("-") && t[b + 1].is(TokType::Number);
      } else if (t[b].word("CHAR") && t[b + 1].is(TokType::LParen) &&
                 t[e - 1].is(TokType::RParen)) {
        lit = true;  // CHAR(117,115,101,114) is a constant
        for (size_t m = b + 2; m + 1 < e; ++m)
          if (!t[m].is(TokType::Number) && !t[m].is(TokType::Comma))
            lit = false;
      }
      if (lit) {
        ++literal_items;
        if (items == 1) first_literal = true;
      }
    };
    for (; m < n; ++m) {
      const Token &x = t[m];
      if (x.is(TokType::LParen)) {
        ++depth;
      } else if (x.is(TokType::RParen)) {
        if (depth == 0) break;
        --depth;
      } else if (depth == 0 && x.is(TokType::Comma)) {
        finish_item(item_start, m);
        item_start = m + 1;
        continue;
      } else if (depth == 0 &&
                 (x.is(TokType::Semicolon) ||
                  word_in(x, {"FROM", "INTO", "WHERE", "UNION", "ORDER",
                              "LIMIT", "GROUP", "HAVING"}))) {
        break;
      }
      if (sysinfo_at(t, m)) r.add(R_UNION_SYSINFO, dis);
    }
    finish_item(item_start, m);
    if ((items >= 2 && (literal_items == items || first_literal)) ||
        (items == 1 && literal_items == 1))
      r.add(R_UNION_PADDING, dis);
    if (any_in(t, j, n, schema_at)) r.add(R_UNION_INFO_SCHEMA, dis);
  }
}

void comments(const Toks &t, const CommentInfo &c, Result &r,
              const RuleSet &dis) {
  if (c.trailing_line) {
    std::string_view s = c.trailing_text;
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
      s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                          s.back() == '\r'))
      s.remove_suffix(1);
    // How much the cut off text looks like SQL: a quote, a comparison
    // operator and each SQL keyword count one. "-- fetch the user" scores 0,
    // "-- don't" 1, "' AND p='x'", "- AND stock > 0" and
    // "- ORDER BY created_at DESC" 2 or more.
    // Words are scanned directly: in "' AND p='x'" a tokenizer would see
    // AND inside a string.
    int code = 0;
    if (s.find_first_of("'\"") != std::string_view::npos) ++code;
    if (s.find_first_of("=<>") != std::string_view::npos) ++code;
    bool alnum = false;
    for (size_t p = 0; p < s.size();) {
      const char ch = s[p];
      const bool letter = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
      if ((ch >= '0' && ch <= '9') || letter) alnum = true;
      if (!letter) {
        ++p;
        continue;
      }
      size_t e = p;
      while (e < s.size() && ((s[e] >= 'a' && s[e] <= 'z') ||
                              (s[e] >= 'A' && s[e] <= 'Z') || s[e] == '_'))
        ++e;
      const std::string_view w = s.substr(p, e - p);
      for (std::string_view kw : {"AND", "OR", "ORDER", "BY", "LIMIT", "WHERE",
                                  "FROM", "GROUP", "HAVING", "SELECT", "UNION"})
        if (ieq(w, kw)) ++code;
      p = e;
    }
    if (code >= 2)
      r.add(R_COMMENT_HIDES_CODE, dis);
    else if (s.size() <= 3 || !alnum)
      r.add(R_COMMENT_SHORT, dis);
    else
      r.add(R_COMMENT_TRAILING, dis);
  }
  if (c.glued) r.add(R_COMMENT_GLUED, dis);
  if (c.version_mid) {
    const size_t f = first_word(t);
    if (f >= t.size() || !word_in(t[f], {"CREATE", "ALTER"}))
      r.add(R_VERSION_COMMENT, dis);
  }
  if (c.unterminated_block) r.add(R_COMMENT_UNTERMINATED, dis);
}

void functions(const Toks &t, const Input &in, Result &r, const RuleSet &dis) {
  const size_t n = t.size();
  bool floor_rand = false, group_by = false, count = false;
  int char_calls = 0;
  int depth = 0;
  for (size_t i = 0; i < n; ++i) {
    const Token &k = t[i];
    if (k.is(TokType::String) && k.unterminated)
      r.add(R_UNTERMINATED_STRING, dis);
    if (sysinfo_at(t, i)) r.add(R_SYSINFO, dis);
    if (schema_at(t, i)) r.add(R_SCHEMA_PROBE, dis);
    if (k.is(TokType::LParen)) ++depth;
    if (k.is(TokType::RParen) && --depth < 0) {
      r.add(R_PAREN_UNBALANCED, dis);
      depth = 0;
    }
    if (k.is(TokType::Hex)) {
      // sqlmap brackets extracted values with 'q' + 3 letters + 'q'
      const std::string v = hex_decode(k.text);
      if (v.size() == 5 && v[0] == 'q' && v[4] == 'q' &&
          std::all_of(v.begin(), v.end(), [](char ch) { return ch >= 'a' && ch <= 'z'; }))
        r.add(R_SQLMAP_MARKER, dis);
    }

    if (k.is(TokType::Semicolon) && i + 1 < n &&
        word_in(t[i + 1], {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP",
                           "CREATE", "ALTER", "TRUNCATE", "SET", "DO", "CALL",
                           "SHOW", "GRANT", "REVOKE", "RENAME", "LOAD",
                           "HANDLER", "EXECUTE", "PREPARE", "REPLACE"}))
      r.add(R_SEMICOLON_CHAIN, dis);

    if (k.word("INTO") && i + 1 < n &&
        word_in(t[i + 1], {"OUTFILE", "DUMPFILE"}))
      r.add(R_FILE_WRITE, dis);
    if (k.word("GROUP") && i + 1 < n && t[i + 1].word("BY")) group_by = true;

    if (i + 1 >= n || !t[i + 1].is(TokType::LParen)) continue;
    // k is a function call: k ( ...
    const size_t close = close_paren(t, i + 1);

    if (word_in(k, {"SLEEP", "BENCHMARK"})) {
      const size_t f = first_word(t);
      const bool plain = f + 1 == i && word_in(t[f], {"SELECT", "DO"}) &&
                         (close + 1 >= n ||
                          (close + 2 == n && t[close + 1].is(TokType::Semicolon)));
      r.add(plain ? R_TIME_PLAIN : R_TIME_BASED, dis);
    } else if (word_in(k, {"EXTRACTVALUE", "UPDATEXML"})) {
      bool marker = false;
      for (size_t m = i + 2; m < close; ++m) {
        const Token &x = t[m];
        if (word_in(x, {"CONCAT", "CONCAT_WS", "SELECT", "CHAR"}) ||
            x.is(TokType::Hex) || sysinfo_at(t, m) ||
            (x.is(TokType::String) && x.body() == "~"))
          marker = true;
      }
      r.add(marker ? R_ERROR_XPATH : R_ERROR_XML, dis);
    } else if (k.word("EXP")) {
      if (i + 2 < n && t[i + 2].op("~")) r.add(R_ERROR_EXP, dis);
    } else if (word_in(k, {"GTID_SUBSET", "GTID_SUBTRACT"})) {
      for (size_t m = i + 2; m < close; ++m)
        if (word_in(t[m], {"CONCAT", "SELECT"})) r.add(R_ERROR_GTID, dis);
    } else if (k.word("FLOOR")) {
      for (size_t m = i + 2; m < close && m < i + 5; ++m)
        if (t[m].word("RAND")) floor_rand = true;
    } else if (k.word("COUNT")) {
      count = true;
    } else if (k.word("NAME_CONST")) {
      r.add(R_ERROR_NAME_CONST, dis);
    } else if (k.word("LOAD_FILE")) {
      r.add(R_FILE_READ, dis);
    } else if (word_in(k, {"ASCII", "ORD"})) {
      if (i + 2 < n && word_in(t[i + 2], {"SUBSTRING", "SUBSTR", "MID", "LEFT",
                                          "RIGHT"}))
        r.add(R_BLIND_EXTRACT, dis);
    } else if (word_in(k, {"SUBSTRING", "SUBSTR", "MID", "LEFT", "RIGHT",
                           "LENGTH", "CHAR_LENGTH", "BIT_LENGTH"})) {
      if ((i + 3 < n && t[i + 2].is(TokType::LParen) &&
           t[i + 3].word("SELECT")) ||
          (i + 2 < n && sysinfo_at(t, i + 2)))
        r.add(R_BLIND_EXTRACT, dis);
    } else if (k.word("CHAR")) {
      int args = 0;
      bool numeric = true;
      for (size_t m = i + 2; m < close; ++m) {
        if (t[m].is(TokType::Comma)) continue;
        if (t[m].is(TokType::Number) || t[m].is(TokType::Hex))
          ++args;
        else
          numeric = false;
      }
      if (numeric && args >= 1) ++char_calls;
      if (numeric && args >= 3) r.add(R_CHAR_OBFUSCATION, dis);
    } else if (word_in(k, {"CONCAT", "CONCAT_WS"})) {
      bool hex = false, inner = false;
      for (size_t m = i + 2; m < close; ++m) {
        if (t[m].is(TokType::Hex)) hex = true;
        if (t[m].word("SELECT") || sysinfo_at(t, m) ||
            word_in(t[m], {"IFNULL", "CAST", "CONCAT", "MID", "SUBSTRING"}))
          inner = true;
      }
      if (hex && inner) r.add(R_CONCAT_MARKER, dis);
    }
    if (word_in(k, {"RLIKE", "REGEXP"}) && i + 2 < n &&
        t[i + 2].word("SELECT"))
      r.add(R_BLIND_EXTRACT, dis);
  }
  if (char_calls >= 3) r.add(R_CHAR_OBFUSCATION, dis);
  if (floor_rand && group_by && count) r.add(R_ERROR_FLOOR_RAND, dis);
  (void)in;
}

void error_codes(const Toks &t, const Input &in, Result &r,
                 const RuleSet &dis) {
  const std::string_view msg = in.error_message;
  auto has_word = [&](std::initializer_list<std::string_view> ws) {
    for (const Token &k : t)
      if (word_in(k, ws)) return true;
    return false;
  };
  switch (in.error_code) {
    case 1064:
      r.add(R_ERR_PARSE, dis);
      break;
    case 1222:
      r.add(R_ERR_UNION_COLS, dis);
      break;
    case 1054: {
      bool order = contains(msg, "order clause");
      if (msg.empty())
        for (size_t i = 0; i + 2 < t.size(); ++i)
          if (t[i].word("ORDER") && t[i + 1].word("BY") &&
              t[i + 2].is(TokType::Number))
            order = true;
      if (order) r.add(R_ERR_ORDER_BY, dis);
      break;
    }
    case 1105:
      if (contains(msg, "XPATH") ||
          (msg.empty() && has_word({"EXTRACTVALUE", "UPDATEXML"})))
        r.add(R_ERR_XPATH, dis);
      break;
    case 1690:
      r.add(R_ERR_OUT_OF_RANGE, dis);
      break;
    case 1062:
      if (contains(msg, "group_key") || (msg.empty() && has_word({"RAND"})))
        r.add(R_ERR_DUP_GROUP, dis);
      break;
    case 1241:
      r.add(R_ERR_OPERAND, dis);
      break;
    case 1242:
      r.add(R_ERR_SUBQUERY_ROWS, dis);
      break;
    case 3141:
      r.add(R_ERR_JSON, dis);
      break;
    default:
      break;
  }
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ')
    s.remove_prefix(1);
  while (!s.empty() && (static_cast<unsigned char>(s.back()) <= ' ' ||
                        s.back() == ';'))
    s.remove_suffix(1);
  return s;
}

}  // namespace

const RuleInfo &rule_info(Rule r) { return kRules[r]; }

void Result::add(Rule r, const RuleSet &disabled) {
  if (disabled[r] || hits[r]) return;
  hits.set(r);
  score += kRules[r].score;
  if (score > 100) score = 100;
}

RuleSet parse_rule_list(std::string_view spec, std::string *unknown) {
  RuleSet set;
  if (unknown) unknown->clear();
  size_t p = 0;
  while (p <= spec.size()) {
    size_t e = spec.find(',', p);
    if (e == std::string_view::npos) e = spec.size();
    const std::string_view name = trim(spec.substr(p, e - p));
    if (!name.empty()) {
      bool found = false;
      for (unsigned r = 0; r < R_COUNT; ++r)
        if (ieq(name, kRules[r].name) || ieq(name, kRules[r].group)) {
          set.set(r);
          found = true;
        }
      if (!found && unknown) {
        if (!unknown->empty()) unknown->push_back(',');
        unknown->append(name);
      }
    }
    p = e + 1;
  }
  return set;
}

bool is_noise(std::string_view query) {
  return ieq(trim(query), "select $$");
}

Result analyze(const Input &in, const RuleSet &disabled) {
  Result r;
  if (is_noise(in.query)) return r;
  Tokens tk;
  tokenize(in.query, &tk);
  const Toks &t = tk.t;
  conditions(t, r, disabled);
  unions(t, r, disabled);
  comments(t, tk.c, r, disabled);
  functions(t, in, r, disabled);
  error_codes(t, in, r, disabled);
  if (in.stacked) r.add(R_STACKED, disabled);
  return r;
}

bool is_session_signal(const Result &r, int error_code) {
  // A multi-statement packet alone is not a probe: applications that use
  // CLIENT_MULTI_STATEMENTS would otherwise reach a burst on their own.
  int score = r.score;
  if (r.hits[R_STACKED]) score -= kRules[R_STACKED].score;
  if (score >= 20) return true;
  switch (error_code) {
    case 1064: case 1222: case 1054: case 1105: case 1690: case 1241:
    case 1242: case 3141:
      return true;
    default:
      return false;
  }
}

void append_rule_names(const RuleSet &hits, std::string *out) {
  bool first = true;
  for (unsigned r = 0; r < R_COUNT; ++r) {
    if (!hits[r]) continue;
    if (!first) out->push_back(',');
    first = false;
    out->push_back('"');
    out->append(kRules[r].name);
    out->push_back('"');
  }
}

}  // namespace sqli_detect
