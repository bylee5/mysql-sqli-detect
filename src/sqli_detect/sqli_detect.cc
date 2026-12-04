/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   sqli_detect: SQL injection detection plugin for MySQL Community Server
   8.4 / 9.7 / 26.10 (audit plugin API). Detection only: it never blocks a
   statement.

   Phase 0 skeleton: plugin declaration, sqli_detect_enabled and the
   Sqli_detect_inspected counter. The detection engine comes in phase 1. */

#include <mysql/plugin.h>
#include <mysql/plugin_audit.h>
#include <mysql/service_my_plugin_log.h>

#include <atomic>
#include <cstdint>
#include <string_view>

#define SQLI_DETECT_VERSION 0x0001
#define SQLI_DETECT_VERSION_STR "0.0.1"

namespace {

MYSQL_PLUGIN g_plugin = nullptr;

/* ------------------------------------------------------------------ */
/* System variables                                                    */
/* ------------------------------------------------------------------ */

bool sv_enabled = true;
std::atomic<bool> g_enabled{true};

void update_enabled(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  const bool on = *static_cast<const bool *>(save);
  *static_cast<bool *>(var_ptr) = on;
  g_enabled = on;
}

MYSQL_SYSVAR_BOOL(enabled, sv_enabled, PLUGIN_VAR_OPCMDARG,
                  "Inspect statements for SQL injection.", nullptr,
                  update_enabled, true);

SYS_VAR *system_variables[] = {MYSQL_SYSVAR(enabled), nullptr};

/* ------------------------------------------------------------------ */
/* Status variables                                                    */
/* ------------------------------------------------------------------ */

std::atomic<uint64_t> g_inspected{0};

int show_inspected(MYSQL_THD, SHOW_VAR *var, char *buf) {
  var->type = SHOW_LONGLONG;
  var->value = buf;
  *reinterpret_cast<unsigned long long *>(buf) =
      g_inspected.load(std::memory_order_relaxed);
  return 0;
}

SHOW_VAR status_variables[] = {
    {"Sqli_detect_inspected", reinterpret_cast<char *>(&show_inspected),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {nullptr, nullptr, SHOW_UNDEF, SHOW_SCOPE_UNDEF}};

/* ------------------------------------------------------------------ */
/* Event handling                                                      */
/* ------------------------------------------------------------------ */

inline std::string_view sv(const MYSQL_LEX_CSTRING &s) {
  return (s.str && s.length) ? std::string_view(s.str, s.length)
                             : std::string_view();
}

int audit_notify(MYSQL_THD, mysql_event_class_t event_class,
                 const void *event) {
  if (!g_enabled.load(std::memory_order_relaxed)) return 0;
  if (event_class != MYSQL_AUDIT_GENERAL_CLASS) return 0;
  const auto *e = static_cast<const mysql_event_general *>(event);
  if (e->event_subclass != MYSQL_AUDIT_GENERAL_STATUS) return 0;
  /* Text protocol only: bound parameters (COM_STMT_EXECUTE) cannot inject. */
  if (sv(e->general_command) != "Query") return 0;
  g_inspected.fetch_add(1, std::memory_order_relaxed);
  return 0; /* never block the statement */
}

/* ------------------------------------------------------------------ */
/* Init / deinit                                                       */
/* ------------------------------------------------------------------ */

int sqli_detect_init(MYSQL_PLUGIN plugin) {
  g_plugin = plugin;
  g_enabled = sv_enabled;
  my_plugin_log_message(&g_plugin, MY_INFORMATION_LEVEL,
                        "sqli_detect plugin %s initialized",
                        SQLI_DETECT_VERSION_STR);
  return 0;
}

int sqli_detect_deinit(MYSQL_PLUGIN) {
  my_plugin_log_message(&g_plugin, MY_INFORMATION_LEVEL,
                        "sqli_detect plugin stopped.");
  return 0;
}

st_mysql_audit sqli_detect_descriptor = {
    MYSQL_AUDIT_INTERFACE_VERSION,
    nullptr, /* release_thd */
    audit_notify,
    {
        static_cast<unsigned long>(MYSQL_AUDIT_GENERAL_ERROR |
                                   MYSQL_AUDIT_GENERAL_STATUS), /* GENERAL */
        0, /* CONNECTION */
        0, /* PARSE */
        0, /* AUTHORIZATION */
        0, /* TABLE_ACCESS */
        0, /* GLOBAL_VARIABLE */
        0, /* SERVER_STARTUP */
        0, /* SERVER_SHUTDOWN */
        0, /* COMMAND */
        0, /* QUERY */
        0, /* STORED_PROGRAM */
        0, /* AUTHENTICATION */
        0  /* MESSAGE */
    }};

}  // namespace

mysql_declare_plugin(sqli_detect){
    MYSQL_AUDIT_PLUGIN,
    &sqli_detect_descriptor,
    "sqli_detect",
    "sqli_detect authors",
    "SQL injection detection (detection only, never blocks)",
    PLUGIN_LICENSE_GPL,
    sqli_detect_init,
    nullptr, /* check_uninstall */
    sqli_detect_deinit,
    SQLI_DETECT_VERSION,
    status_variables,
    system_variables,
    nullptr,
    0,
} mysql_declare_plugin_end;
