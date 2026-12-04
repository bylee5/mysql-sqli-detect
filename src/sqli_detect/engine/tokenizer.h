/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#ifndef SQLI_DETECT_ENGINE_TOKENIZER_H
#define SQLI_DETECT_ENGINE_TOKENIZER_H

// MySQL dialect tokenizer for SQL injection detection.
//
// Produces the significant tokens of one statement text (comments are not
// tokens) plus facts about the comments that injection payloads use:
//   - comments glued between tokens:         UNION/**/SELECT
//   - executable version comments:           /*!50000UNION*/
//   - a trailing line comment that cuts off the rest of the statement:
//                                            WHERE u='admin'-- ' AND p='x'
//
// Version comments are tokenized as code, the way the server executes them.
// Optimizer hints (/*+ ... */) are ordinary comments.
//
// It never fails: any byte sequence yields tokens. It does not depend on
// server internals, so the unit tests build it without the MySQL source.
// Backslash escapes in strings are honoured (default sql_mode, i.e. without
// NO_BACKSLASH_ESCAPES).

#include <cstdint>
#include <string_view>
#include <vector>

namespace sqli_detect {

enum class TokType : uint8_t {
  Number,       // 12, 1.5, 1e3, .5
  String,       // 'x', "x", N'x' (text includes the quotes)
  Hex,          // 0x7e, X'7e'
  Bit,          // 0b01, B'01'
  Word,         // keyword, identifier, function name, \N
  QuotedIdent,  // `name`
  Variable,     // @v, @'v'
  SysVariable,  // @@version, @@session.x
  Op,           // = <=> != <> < > <= >= || && ! ~ ^ & | + - * / % := << >> -> ->>
  LParen,
  RParen,
  Comma,
  Semicolon,
  Dot,
  Other
};

struct Token {
  TokType type = TokType::Other;
  bool unterminated = false;  // String / QuotedIdent without closing quote
  std::string_view text;      // raw text

  // String: the text between the quotes (escapes not processed).
  std::string_view body() const;
  bool is(TokType t) const { return type == t; }
  // Word whose text equals s (ASCII case-insensitive).
  bool word(std::string_view s) const;
  // Op whose text equals s.
  bool op(std::string_view s) const;
};

struct CommentInfo {
  int count = 0;
  // A block comment with no whitespace on either side: UNION/**/SELECT
  bool glued = false;
  // An executable version comment after the first token.
  bool version_mid = false;
  // A version comment that starts the statement (mysqldump style).
  bool version_lead = false;
  bool unterminated_block = false;
  // A line comment (-- or #) after the last token.
  bool trailing_line = false;
  std::string_view trailing_text;  // its content, without the marker
};

struct Tokens {
  std::vector<Token> t;
  CommentInfo c;
};

// Tokenize q into out (cleared first).
void tokenize(std::string_view q, Tokens *out);

// ASCII case-insensitive equality.
bool ieq(std::string_view a, std::string_view b);

}  // namespace sqli_detect

#endif
