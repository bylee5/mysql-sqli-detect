/* Copyright (c) 2026, server_audit for MySQL Community 8.4 authors.
   Vendored into sqli_detect: see VENDORED.md.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation. */

#ifndef SQLI_DETECT_VENDOR_FORMAT_H
#define SQLI_DETECT_VENDOR_FORMAT_H

// Parts of server_audit's audit_format.{h,cc}: the user filters, the user
// name of a general event and the credential masking. The masking writes
// the masked text without server_audit's CSV escaping; sqli_detect escapes
// for JSON afterwards.

#include <set>
#include <string>
#include <string_view>

namespace sqli_detect_vendor {

/*
  Users list of sqli_detect_incl_users / sqli_detect_excl_users.
  Entries are user names (no host part), separated by commas.
  Comparison is case sensitive, like MariaDB.
*/
class UserList {
 public:
  UserList() = default;
  explicit UserList(std::string_view spec) { parse(spec); }
  void parse(std::string_view spec);
  bool empty() const { return names_.empty(); }
  bool contains(std::string_view name) const {
    return names_.find(name) != names_.end();
  }
  size_t size() const { return names_.size(); }

 private:
  std::set<std::string, std::less<>> names_;
};

/*
  incl_users has priority: when it is not empty only the listed users are
  inspected. Otherwise users in excl_users are skipped.
*/
bool user_selected(const UserList &incl, const UserList &excl,
                   std::string_view user);

/*
  Extract the login user name from the MySQL general event user string:
    "priv_user[user] @ host [ip]"
  Returns an empty view if the string does not have that shape.
*/
std::string_view user_from_general_user(std::string_view general_user);

/*
  Append str to out with credentials masked: every quoted literal after
    <word ending in PASSWORD> [=|(] 'x'
    <word ending in PASSWORD> FOR <user> = 'x'
    IDENTIFIED [WITH <plugin>] BY|AS 'x'
    REPLACE 'x'
  is replaced by "*****" (quotes included), and the server's "<secret>"
  token too. No escaping.
*/
void append_masked(std::string &out, std::string_view str);

}  // namespace sqli_detect_vendor

#endif
