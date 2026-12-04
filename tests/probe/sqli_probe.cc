/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   sqli_probe: investigation tool for phase 0, not shipped.
   Writes every GENERAL class event (LOG, ERROR, RESULT, STATUS) and every
   COMMAND class event (packet start/end) as one line
   to sqli_probe.log in the datadir, so that we can see what the server
   hands to an audit plugin: command names, error codes, query text. */

#include <mysql/plugin.h>
#include <mysql/plugin_audit.h>

#include <cstdio>
#include <mutex>
#include <string>
#include <string_view>

namespace {

std::mutex g_mu;
FILE *g_file = nullptr;

std::string_view sv(const MYSQL_LEX_CSTRING &s) {
  return (s.str && s.length) ? std::string_view(s.str, s.length)
                             : std::string_view();
}

const char *subclass_name(mysql_event_general_subclass_t s) {
  switch (s) {
    case MYSQL_AUDIT_GENERAL_LOG: return "LOG";
    case MYSQL_AUDIT_GENERAL_ERROR: return "ERROR";
    case MYSQL_AUDIT_GENERAL_RESULT: return "RESULT";
    case MYSQL_AUDIT_GENERAL_STATUS: return "STATUS";
  }
  return "?";
}

/* Keep one event per line: escape control characters and the separator. */
void append_field(std::string &out, std::string_view s, size_t limit) {
  size_t n = 0;
  for (char c : s) {
    if (n++ >= limit) { out += "..."; break; }
    switch (c) {
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      case '\\': out += "\\\\"; break;
      case '|': out += "\\|"; break;
      default: out += c;
    }
  }
}

void write_line(const std::string &line) {
  std::lock_guard<std::mutex> lk(g_mu);
  if (g_file) {
    fwrite(line.data(), 1, line.size(), g_file);
    fflush(g_file);
  }
}

/* COMMAND class: packet boundaries (one COM_QUERY may hold many statements) */
int probe_command(const mysql_event_command *e) {
  std::string line;
  line += e->event_subclass == MYSQL_AUDIT_COMMAND_START ? "CMD_START" : "CMD_END";
  line += "|cmd=" + std::to_string(static_cast<int>(e->command_id));
  line += "||" + std::to_string(e->status);
  line += '|' + std::to_string(e->connection_id) + "|||||\n";
  write_line(line);
  return 0;
}

int probe_notify(MYSQL_THD, mysql_event_class_t event_class,
                 const void *event) {
  if (event_class == MYSQL_AUDIT_COMMAND_CLASS)
    return probe_command(static_cast<const mysql_event_command *>(event));
  if (event_class != MYSQL_AUDIT_GENERAL_CLASS) return 0;
  const auto *e = static_cast<const mysql_event_general *>(event);

  std::string line;
  line += subclass_name(e->event_subclass);
  line += '|';
  append_field(line, sv(e->general_command), 64);
  line += '|';
  append_field(line, sv(e->general_sql_command), 64);
  line += '|';
  line += std::to_string(e->general_error_code);
  line += '|';
  line += std::to_string(e->general_thread_id);
  line += '|';
  append_field(line, sv(e->general_user), 128);
  line += '|';
  append_field(line, sv(e->general_ip), 64);
  line += '|';
  line += std::to_string(e->general_rows);
  line += '|';
  line += std::to_string(e->general_query.length);
  line += '|';
  append_field(line, sv(e->general_query), 400);
  line += '\n';

  std::lock_guard<std::mutex> lk(g_mu);
  if (g_file) {
    fwrite(line.data(), 1, line.size(), g_file);
    fflush(g_file);
  }
  return 0;
}

int probe_init(MYSQL_PLUGIN) {
  std::lock_guard<std::mutex> lk(g_mu);
  /* mysqld runs with the datadir as its working directory */
  g_file = fopen("sqli_probe.log", "a");
  if (g_file)
    fputs("# subclass|command|sql_command|error|thread|user|ip|rows|"
          "query_len|query\n", g_file);
  return 0;
}

int probe_deinit(MYSQL_PLUGIN) {
  std::lock_guard<std::mutex> lk(g_mu);
  if (g_file) fclose(g_file);
  g_file = nullptr;
  return 0;
}

st_mysql_audit probe_descriptor = {
    MYSQL_AUDIT_INTERFACE_VERSION,
    nullptr,
    probe_notify,
    {static_cast<unsigned long>(MYSQL_AUDIT_GENERAL_ALL), /* GENERAL */
     0, 0, 0, 0, 0, 0, 0,                                  /* ... SERVER_SHUTDOWN */
     static_cast<unsigned long>(MYSQL_AUDIT_COMMAND_ALL),  /* COMMAND */
     0, 0, 0, 0}};

}  // namespace

mysql_declare_plugin(sqli_probe){
    MYSQL_AUDIT_PLUGIN,
    &probe_descriptor,
    "sqli_probe",
    "sqli_detect authors",
    "Phase 0 investigation: dump GENERAL audit events",
    PLUGIN_LICENSE_GPL,
    probe_init,
    nullptr,
    probe_deinit,
    0x0001,
    nullptr,
    nullptr,
    nullptr,
    0,
} mysql_declare_plugin_end;
