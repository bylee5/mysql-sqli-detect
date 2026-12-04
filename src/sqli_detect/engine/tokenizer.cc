/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#include "tokenizer.h"

namespace sqli_detect {

namespace {

inline char upper(char c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }

inline bool is_space(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

inline bool is_digit(char c) { return c >= '0' && c <= '9'; }

inline bool is_hex(char c) {
  return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

// Identifier characters (unquoted). Bytes >= 0x80 are multi-byte letters.
inline bool is_ident(char c) {
  const unsigned char u = static_cast<unsigned char>(c);
  return is_digit(c) || (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
         u == '_' || u == '$' || u >= 0x80;
}

// p at the opening quote q; returns the position after the closing quote,
// or s.size() (and *unterminated) when there is none.
size_t quoted_end(std::string_view s, size_t p, bool backslash,
                  bool *unterminated) {
  const char q = s[p++];
  while (p < s.size()) {
    const char c = s[p];
    if (backslash && c == '\\') {
      p += 2;
      continue;
    }
    if (c == q) {
      if (p + 1 < s.size() && s[p + 1] == q) {  // doubled quote
        p += 2;
        continue;
      }
      *unterminated = false;
      return p + 1;
    }
    ++p;
  }
  *unterminated = true;
  return s.size();
}

}  // namespace

bool ieq(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i)
    if (upper(a[i]) != upper(b[i])) return false;
  return true;
}

std::string_view Token::body() const {
  if (type != TokType::String) return text;
  // Skip a prefix (N'x') up to the first quote.
  size_t b = 0;
  while (b < text.size() && text[b] != '\'' && text[b] != '"') ++b;
  if (b >= text.size()) return {};
  size_t e = text.size();
  if (!unterminated && e > b + 1) --e;
  return text.substr(b + 1, e - b - 1);
}

bool Token::word(std::string_view s) const {
  return type == TokType::Word && ieq(text, s);
}

bool Token::op(std::string_view s) const {
  return type == TokType::Op && text == s;
}

void tokenize(std::string_view s, Tokens *out) {
  out->t.clear();
  out->c = CommentInfo();
  std::vector<Token> &t = out->t;
  CommentInfo &c = out->c;
  const size_t n = s.size();
  size_t p = 0;
  bool in_version = false;  // inside /*! ... */: tokens are code
  size_t line_comment_at = static_cast<size_t>(-1);  // tokens before it

  auto push = [&](TokType type, size_t b, size_t e, bool unterminated) {
    Token k;
    k.type = type;
    k.unterminated = unterminated;
    k.text = s.substr(b, e - b);
    t.push_back(k);
  };

  while (p < n) {
    const char ch = s[p];

    if (is_space(ch)) {
      ++p;
      continue;
    }

    // End of a version comment.
    if (in_version && ch == '*' && p + 1 < n && s[p + 1] == '/') {
      in_version = false;
      p += 2;
      continue;
    }

    // Block comments.
    if (ch == '/' && p + 1 < n && s[p + 1] == '*') {
      ++c.count;
      if (p + 2 < n && s[p + 2] == '!') {
        // Executable version comment: /*!50000 code */ or /*! code */
        (t.empty() ? c.version_lead : c.version_mid) = true;
        p += 3;
        size_t d = 0;
        while (p < n && is_digit(s[p]) && d < 6) {
          ++p;
          ++d;
        }
        in_version = true;
        continue;
      }
      const size_t start = p;
      size_t e = s.find("*/", p + 2);
      if (e == std::string_view::npos) {
        c.unterminated_block = true;
        p = n;
        continue;
      }
      e += 2;
      const bool hint = p + 2 < n && s[p + 2] == '+';
      if (!hint && start > 0 && e < n && !is_space(s[start - 1]) &&
          !is_space(s[e]))
        c.glued = true;
      p = e;
      continue;
    }

    // Line comments: '#', or '--' followed by a space / control char / end.
    if (ch == '#' ||
        (ch == '-' && p + 1 < n && s[p + 1] == '-' &&
         (p + 2 >= n || static_cast<unsigned char>(s[p + 2]) <= ' '))) {
      ++c.count;
      const size_t body = p + (ch == '#' ? 1 : 2);
      size_t e = body;
      while (e < n && s[e] != '\n') ++e;
      line_comment_at = t.size();
      c.trailing_text = s.substr(body, e - body);
      p = e;
      continue;
    }

    // Strings, with prefixes: N'x', X'7e', B'01'.
    if (ch == '\'' || ch == '"') {
      bool un = false;
      const size_t e = quoted_end(s, p, true, &un);
      push(TokType::String, p, e, un);
      p = e;
      continue;
    }
    if ((upper(ch) == 'N' || upper(ch) == 'X' || upper(ch) == 'B') &&
        p + 1 < n && s[p + 1] == '\'') {
      bool un = false;
      const size_t e = quoted_end(s, p + 1, upper(ch) == 'N', &un);
      const TokType type = upper(ch) == 'N'   ? TokType::String
                           : upper(ch) == 'X' ? TokType::Hex
                                              : TokType::Bit;
      push(type, p, e, un);
      p = e;
      continue;
    }

    if (ch == '`') {
      bool un = false;
      const size_t e = quoted_end(s, p, false, &un);
      push(TokType::QuotedIdent, p, e, un);
      p = e;
      continue;
    }

    // Numbers (and identifiers that start with a digit).
    if (is_digit(ch) || (ch == '.' && p + 1 < n && is_digit(s[p + 1]))) {
      const size_t b = p;
      if (ch == '0' && p + 2 < n && (s[p + 1] == 'x' || s[p + 1] == 'X') &&
          is_hex(s[p + 2])) {
        size_t e = p + 2;
        while (e < n && is_hex(s[e])) ++e;
        if (e >= n || !is_ident(s[e])) {
          push(TokType::Hex, b, e, false);
          p = e;
          continue;
        }
      }
      if (ch == '0' && p + 2 < n && (s[p + 1] == 'b' || s[p + 1] == 'B') &&
          (s[p + 2] == '0' || s[p + 2] == '1')) {
        size_t e = p + 2;
        while (e < n && (s[e] == '0' || s[e] == '1')) ++e;
        if (e >= n || !is_ident(s[e])) {
          push(TokType::Bit, b, e, false);
          p = e;
          continue;
        }
      }
      size_t e = p;
      while (e < n && is_digit(s[e])) ++e;
      bool fraction = false;
      if (e < n && s[e] == '.') {
        fraction = true;
        ++e;
        while (e < n && is_digit(s[e])) ++e;
      }
      bool exponent = false;
      if (e < n && (s[e] == 'e' || s[e] == 'E')) {
        size_t x = e + 1;
        if (x < n && (s[x] == '+' || s[x] == '-')) ++x;
        if (x < n && is_digit(s[x])) {
          exponent = true;
          e = x;
          while (e < n && is_digit(s[e])) ++e;
        }
      }
      if (!fraction && !exponent && e < n && is_ident(s[e])) {
        // 1abc is an identifier
        while (e < n && is_ident(s[e])) ++e;
        push(TokType::Word, b, e, false);
      } else {
        push(TokType::Number, b, e, false);
      }
      p = e;
      continue;
    }

    if (is_ident(ch)) {
      size_t e = p;
      while (e < n && is_ident(s[e])) ++e;
      push(TokType::Word, p, e, false);
      p = e;
      continue;
    }

    // \N is NULL
    if (ch == '\\' && p + 1 < n && s[p + 1] == 'N') {
      push(TokType::Word, p, p + 2, false);
      p += 2;
      continue;
    }

    if (ch == '@') {
      const size_t b = p;
      if (p + 1 < n && s[p + 1] == '@') {
        size_t e = p + 2;
        while (e < n && (is_ident(s[e]) || s[e] == '.')) ++e;
        push(TokType::SysVariable, b, e, false);
        p = e;
        continue;
      }
      size_t e = p + 1;
      if (e < n && (s[e] == '\'' || s[e] == '"' || s[e] == '`')) {
        bool un = false;
        e = quoted_end(s, e, s[e] != '`', &un);
      } else {
        while (e < n && (is_ident(s[e]) || s[e] == '.')) ++e;
      }
      push(TokType::Variable, b, e, false);
      p = e;
      continue;
    }

    switch (ch) {
      case '(': push(TokType::LParen, p, p + 1, false); ++p; continue;
      case ')': push(TokType::RParen, p, p + 1, false); ++p; continue;
      case ',': push(TokType::Comma, p, p + 1, false); ++p; continue;
      case ';': push(TokType::Semicolon, p, p + 1, false); ++p; continue;
      case '.': push(TokType::Dot, p, p + 1, false); ++p; continue;
      default: break;
    }

    // Operators, longest first.
    static constexpr std::string_view kOps3[] = {"<=>", "->>"};
    static constexpr std::string_view kOps2[] = {"<=", ">=", "<>", "!=", "||",
                                                 "&&", ":=", "<<", ">>", "->"};
    static constexpr std::string_view kOps1 = "=<>!~^&|+-*/%";
    bool matched = false;
    for (std::string_view op : kOps3)
      if (s.compare(p, 3, op) == 0) {
        push(TokType::Op, p, p + 3, false);
        p += 3;
        matched = true;
        break;
      }
    if (matched) continue;
    for (std::string_view op : kOps2)
      if (s.compare(p, 2, op) == 0) {
        push(TokType::Op, p, p + 2, false);
        p += 2;
        matched = true;
        break;
      }
    if (matched) continue;
    if (kOps1.find(ch) != std::string_view::npos) {
      push(TokType::Op, p, p + 1, false);
      ++p;
      continue;
    }

    push(TokType::Other, p, p + 1, false);
    ++p;
  }

  if (line_comment_at != static_cast<size_t>(-1) &&
      line_comment_at == t.size() && !t.empty())
    c.trailing_line = true;
  else
    c.trailing_text = {};
}

}  // namespace sqli_detect
