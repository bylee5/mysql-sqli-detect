/* Copyright (c) 2026, server_audit for MySQL Community 8.4 authors.
   Vendored into sqli_detect: see VENDORED.md.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#include "vendor_format.h"

#include <strings.h>

#include <cstring>

namespace sqli_detect_vendor {

/* Same tokenizer as MariaDB getkey_user()/user_coll_fill(). */
void UserList::parse(std::string_view spec) {
  names_.clear();
  size_t i = 0;
  const size_t n = spec.size();
  while (i < n) {
    while (i < n && spec[i] == ' ') ++i;
    if (i >= n) break;
    size_t start = i;
    while (i < n && spec[i] != ' ' && spec[i] != ',') ++i;
    if (i > start) names_.emplace(spec.substr(start, i - start));
    while (i < n && spec[i] != ',') ++i;
    if (i < n) ++i; /* skip ',' */
  }
}

bool user_selected(const UserList &incl, const UserList &excl,
                   std::string_view user) {
  if (!incl.empty()) return incl.contains(user);
  if (!excl.empty()) return !excl.contains(user);
  return true;
}

std::string_view user_from_general_user(std::string_view general_user) {
  size_t open = general_user.find('[');
  if (open == std::string_view::npos) return {};
  size_t close = general_user.find(']', open + 1);
  if (close == std::string_view::npos) return {};
  return general_user.substr(open + 1, close - open - 1);
}

/* ------------------------------------------------------------------ */
/* Credential masking                                                  */
/* ------------------------------------------------------------------ */

namespace {

inline bool is_space(char c) {
  return c == ' ' || c == '\r' || c == '\n' || c == '\t';
}
inline bool is_quote(char c) { return c == '\'' || c == '"' || c == '`'; }
inline bool is_string_quote(char c) { return c == '\'' || c == '"'; }

inline bool is_word_char(char c) {
  const unsigned char u = static_cast<unsigned char>(c);
  return (u >= '0' && u <= '9') || (u >= 'a' && u <= 'z') ||
         (u >= 'A' && u <= 'Z') || u == '_' || u == '$' || u >= 0x80;
}

size_t skip_spaces(std::string_view s, size_t p) {
  while (p < s.size() && is_space(s[p])) ++p;
  return p;
}

size_t word_end(std::string_view s, size_t p) {
  while (p < s.size() && is_word_char(s[p])) ++p;
  return p;
}

/* p is at the opening quote; returns the position after the closing one. */
size_t literal_end(std::string_view s, size_t p) {
  const char q = s[p++];
  while (p < s.size()) {
    if (s[p] == '\\' && q != '`' && p + 1 < s.size()) {
      p += 2;
      continue;
    }
    if (s[p] == q) {
      if (p + 1 < s.size() && s[p + 1] == q) {
        p += 2;
        continue;
      }
      return p + 1;
    }
    ++p;
  }
  return s.size();
}

bool word_is(std::string_view s, size_t b, size_t e, std::string_view w) {
  return e - b == w.size() && strncasecmp(s.data() + b, w.data(), w.size()) == 0;
}

/* Start of the literal to mask after the keyword [b, e), or npos. */
size_t credential_literal(std::string_view s, size_t b, size_t e) {
  constexpr size_t npos = std::string_view::npos;
  constexpr std::string_view kPassword = "PASSWORD";
  const size_t n = s.size();

  if (e - b >= kPassword.size() &&
      strncasecmp(s.data() + e - kPassword.size(), kPassword.data(),
                  kPassword.size()) == 0) {
    size_t p = skip_spaces(s, e);
    if (p < n && (s[p] == '=' || s[p] == '(')) p = skip_spaces(s, p + 1);
    if (p < n && is_string_quote(s[p])) return p;
    /* SET PASSWORD FOR <user> = 'x' */
    const size_t we = word_end(s, p);
    if (!word_is(s, p, we, "FOR")) return npos;
    for (p = we; p < n && s[p] != '=' && s[p] != ';';)
      p = is_quote(s[p]) ? literal_end(s, p) : p + 1;
    if (p >= n || s[p] != '=') return npos;
    p = skip_spaces(s, p + 1);
    return (p < n && is_string_quote(s[p])) ? p : npos;
  }

  if (word_is(s, b, e, "IDENTIFIED")) {
    size_t p = skip_spaces(s, e);
    size_t we = word_end(s, p);
    if (word_is(s, p, we, "WITH")) { /* skip the plugin name */
      p = skip_spaces(s, we);
      if (p >= n) return npos;
      p = is_quote(s[p]) ? literal_end(s, p) : word_end(s, p);
      p = skip_spaces(s, p);
      we = word_end(s, p);
    }
    if (!word_is(s, p, we, "BY") && !word_is(s, p, we, "AS")) return npos;
    p = skip_spaces(s, we);
    return (p < n && is_string_quote(s[p])) ? p : npos;
  }

  if (word_is(s, b, e, "REPLACE")) {
    const size_t p = skip_spaces(s, e);
    return (p < n && is_string_quote(s[p])) ? p : npos;
  }
  return npos;
}

}  // namespace

void append_masked(std::string &out, std::string_view str) {
  static constexpr std::string_view kSecret = "<secret>";
  const size_t n = str.size();
  out.reserve(out.size() + n + 16);
  size_t pos = 0;
  while (pos < n) {
    const char c = str[pos];
    if (str.compare(pos, kSecret.size(), kSecret) == 0) {
      out.append("*****");
      pos += kSecret.size();
      continue;
    }
    if (is_quote(c)) {
      const size_t e = literal_end(str, pos);
      out.append(str.substr(pos, e - pos));
      pos = e;
      continue;
    }
    if (is_word_char(c)) {
      const size_t e = word_end(str, pos);
      const size_t lit = credential_literal(str, pos, e);
      if (lit == std::string_view::npos) {
        out.append(str.substr(pos, e - pos));
        pos = e;
        continue;
      }
      out.append(str.substr(pos, lit - pos));
      out.append("*****");
      pos = literal_end(str, lit);
      continue;
    }
    out.push_back(c);
    ++pos;
  }
}

}  // namespace sqli_detect_vendor
