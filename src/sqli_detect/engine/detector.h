/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#ifndef SQLI_DETECT_ENGINE_DETECTOR_H
#define SQLI_DETECT_ENGINE_DETECTOR_H

// SQL injection detector: rules over the tokens of one executed statement
// plus the server's result (error code and message). Each matching rule adds
// its score once; the total is capped at 100. A statement is reported when
// the total reaches the threshold (sqli_detect_threshold, default 50).
//
// Scores are set so that no rule that also appears in ordinary application
// queries reaches the threshold on its own (UNION, information_schema,
// a trailing comment, a parse error); injection specific syntax does
// (OR 1=1, EXTRACTVALUE(1,CONCAT(0x7e,..)), LOAD_FILE, ...).
//
// Does not depend on server internals.

#include <bitset>
#include <string>
#include <string_view>

namespace sqli_detect {

enum Rule : unsigned {
  // tautology
  R_OR_TAUTOLOGY,       // OR 1=1, OR 'a'='a', OR TRUE
  R_LITERAL_COMPARE,    // AND 8263=8263, AND 'a'='b', OR 1=2 (literals only)
  R_LITERAL_COMPARE_TRIVIAL,  // AND 1=1, AND 0=1 (only 0 / 1)
  // union
  R_UNION_SELECT,       // UNION [ALL] SELECT
  R_UNION_PADDING,      // UNION SELECT NULL,NULL / 1,2,3 / 1,username
  R_UNION_SYSINFO,      // UNION SELECT ... VERSION(), @@version, USER()
  R_UNION_INFO_SCHEMA,  // UNION SELECT ... FROM information_schema
  // comments
  R_COMMENT_TRAILING,   // ... -- text
  R_COMMENT_SHORT,      // ... -- -   /   ... #
  R_COMMENT_HIDES_CODE, // ... -- ' AND p='x'  (cut off part looks like SQL)
  R_COMMENT_GLUED,      // UNION/**/SELECT
  R_VERSION_COMMENT,    // ... /*!50000UNION*/
  R_COMMENT_UNTERMINATED,
  // time based
  R_TIME_BASED,         // SLEEP / BENCHMARK inside a condition or subquery
  R_TIME_PLAIN,         // SELECT SLEEP(1) on its own
  // error based
  R_ERROR_XPATH,        // EXTRACTVALUE/UPDATEXML(.., CONCAT(0x7e, ..))
  R_ERROR_XML,          // EXTRACTVALUE/UPDATEXML
  R_ERROR_EXP,          // EXP(~(..))
  R_ERROR_GTID,         // GTID_SUBSET(CONCAT(..))
  R_ERROR_FLOOR_RAND,   // COUNT(*), FLOOR(RAND(0)*2) ... GROUP BY
  R_ERROR_NAME_CONST,   // NAME_CONST(VERSION(),1)
  // schema / system information
  R_SCHEMA_PROBE,       // information_schema, mysql.user
  R_SYSINFO,            // VERSION(), USER(), DATABASE(), @@version
  R_FINGERPRINT,        // AND QUARTER(NULL) IS NULL, AND VERSION() LIKE 0x25..
  // blind
  R_BLIND_SUBQUERY,     // AND (SELECT ...)
  R_BLIND_EXTRACT,      // ASCII(SUBSTRING((SELECT ..),1,1)), LENGTH(DATABASE())
  // file access
  R_FILE_READ,          // LOAD_FILE(
  R_FILE_WRITE,         // INTO OUTFILE / DUMPFILE
  // encoding / obfuscation
  R_CHAR_OBFUSCATION,   // CHAR(117,110,105)
  R_CONCAT_MARKER,      // CONCAT(0x71787a71, (SELECT ..), ..)
  R_SQLMAP_MARKER,      // 0x71707a7071 ('qpzpq': sqlmap's result marker)
  // stacked
  R_STACKED,            // 2nd+ statement of a multi-statement packet
  R_SEMICOLON_CHAIN,    // '; DROP TABLE ...' in a statement that failed
  // quotes
  R_UNTERMINATED_STRING,
  R_PAREN_UNBALANCED,   // more ')' than '(' : 1) ORDER BY 1-- -
  // server result
  R_ERR_PARSE,          // 1064
  R_ERR_UNION_COLS,     // 1222
  R_ERR_ORDER_BY,       // 1054 in 'order clause'
  R_ERR_XPATH,          // 1105 XPATH syntax error
  R_ERR_OUT_OF_RANGE,   // 1690
  R_ERR_DUP_GROUP,      // 1062 for 'group_key'
  R_ERR_OPERAND,        // 1241
  R_ERR_SUBQUERY_ROWS,  // 1242
  R_ERR_JSON,           // 3141
  // session correlation (added by the caller, see SessionTracker)
  R_SESSION_BURST,
  R_COUNT
};

struct RuleInfo {
  const char *name;
  const char *group;
  int score;
};

const RuleInfo &rule_info(Rule r);

using RuleSet = std::bitset<64>;
static_assert(R_COUNT <= 64, "RuleSet too small");

// Parse a comma separated list of rule or group names (case-insensitive).
// Unknown names are returned in *unknown (comma separated); the known ones
// are still set.
RuleSet parse_rule_list(std::string_view spec, std::string *unknown);

struct Input {
  std::string_view query;
  int error_code = 0;
  std::string_view error_message;  // may be empty (not known)
  bool stacked = false;            // 2nd+ statement of a multi-statement packet
};

struct Result {
  int score = 0;
  RuleSet hits;
  void add(Rule r, const RuleSet &disabled);
};

// Statements the mysql command line client sends on every connection.
bool is_noise(std::string_view query);

Result analyze(const Input &in, const RuleSet &disabled);

// Whether this statement counts as a signal for session correlation.
bool is_session_signal(const Result &r, int error_code);

// Appends "name1","name2",... (JSON string list without brackets).
void append_rule_names(const RuleSet &hits, std::string *out);

}  // namespace sqli_detect

#endif
