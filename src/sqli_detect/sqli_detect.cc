/* Copyright (c) 2026, sqli_detect authors.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   sqli_detect: SQL injection detection plugin for MySQL Community Server
   8.4 / 9.7 / 26.10 (audit plugin API). Detection only: it never blocks a
   statement.

   Session threads (audit events) only copy text protocol statements into a
   queue; a worker thread runs the detector and writes detections as JSON
   lines through the log writer (rotation, disk full handling).

   Events (docs/PHASE0.md):
     COMMAND_START (COM_QUERY)  start of a packet: statement counter reset,
                                for multi-statement packets
     GENERAL_ERROR              error message, kept for the STATUS event
     GENERAL_STATUS ("Query")   the executed statement and its error code */

#include <mysql/plugin.h>
#include <mysql/plugin_audit.h>
#include <mysql/service_my_plugin_log.h>
#include <mysql/service_plugin_registry.h>
#include <mysql/components/services/mysql_string.h>
#include <mysql/components/services/mysql_thd_attributes.h>

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "common/audit_log_writer.h"
#include "common/vendor_format.h"
#include "detect_queue.h"
#include "engine/detector.h"
#include "my_command.h"
#include "processor.h"

#define SQLI_DETECT_VERSION 0x0001 /* shown as 0.1 */
#define SQLI_DETECT_VERSION_STR "0.1.0"

using sqli_detect::DetectQueue;
using sqli_detect::Processor;
using sqli_detect::Record;
using sqli_detect::Settings;
using sqli_detect_vendor::LogWriter;
using sqli_detect_vendor::UserList;
using sqli_detect_vendor::WriterConfig;
using sqli_detect_vendor::WriteStrategy;

namespace {

MYSQL_PLUGIN g_plugin = nullptr;
LogWriter g_writer;
DetectQueue g_queue;
Settings g_settings;
std::unique_ptr<Processor> g_processor;
std::string g_servhost;

std::atomic<bool> g_enabled{true};
std::atomic<unsigned> g_query_limit{4096};
std::atomic<uint64_t> g_inspected{0};

struct UserFilters {
  UserList incl;
  UserList excl;
};
/*
  Current user filters, read on every statement without a lock (same scheme
  as server_audit). nullptr means "no filter". Replaced versions are kept
  until the plugin is unloaded, so a session that still reads an old version
  never sees freed memory; filters change only through SET GLOBAL.
*/
std::atomic<const UserFilters *> g_filters{nullptr};
std::mutex g_filters_mutex;
std::vector<std::unique_ptr<const UserFilters>> g_filters_versions;

/* Component services used to read the current database of a session. */
SERVICE_TYPE(registry) *g_registry = nullptr;
SERVICE_TYPE(mysql_thd_attributes) *g_thd_attr = nullptr;
SERVICE_TYPE(mysql_string_converter) *g_str_conv = nullptr;
SERVICE_TYPE(mysql_string_factory) *g_str_factory = nullptr;

/*
  Per connection state. Community Server runs each connection in its own
  thread, so a command and its events stay on one thread (as in server_audit).
*/
struct ThreadState {
  unsigned statements_in_packet = 0;
  std::string error_message;
  /* Current database, cached: asking the server for it on every statement
     (thd attribute service + charset conversion) costs about 2 % TPS on a
     point-select load. Refreshed for a new connection on this thread and
     after anything that can change it (COM_INIT_DB, COM_CHANGE_USER,
     COM_RESET_CONNECTION, USE). */
  unsigned long db_conn_id = 0;
  bool db_valid = false;
  std::string db;
};
thread_local ThreadState t_state;

void report(int level, const char *msg) {
  plugin_log_level l = level >= 2   ? MY_ERROR_LEVEL
                       : level == 1 ? MY_WARNING_LEVEL
                                    : MY_INFORMATION_LEVEL;
  my_plugin_log_message(&g_plugin, l, "%s", msg);
}

/* ------------------------------------------------------------------ */
/* System variables                                                    */
/* ------------------------------------------------------------------ */

bool sv_enabled = true;
uint sv_threshold = 50;
char *sv_incl_users = nullptr;
char *sv_excl_users = nullptr;
char *sv_disabled_rules = nullptr;
uint sv_query_limit = 4096;
uint sv_session_window = 60;
uint sv_session_burst = 5;
char *sv_file_path = nullptr;
ulonglong sv_file_rotate_size = 10000000;
uint sv_file_rotations = 9;
bool sv_file_rotate_now = false;
ulong sv_queue_size = 16 * 1024 * 1024;
char *sv_file_mode = nullptr;

/* Storage for string variables changed with SET GLOBAL. */
char incl_users_buf[1024];
char excl_users_buf[1024];
char disabled_rules_buf[1024];
char file_path_buf[1024];

void copy_str_var(void *var_ptr, const void *save, char *buf, size_t buf_size) {
  const char *val = *static_cast<const char *const *>(save);
  if (!val) val = "";
  strncpy(buf, val, buf_size - 1);
  buf[buf_size - 1] = 0;
  *static_cast<char **>(var_ptr) = buf;
}

void rebuild_filters() {
  auto f = std::make_unique<UserFilters>();
  if (sv_incl_users) f->incl.parse(sv_incl_users);
  if (sv_excl_users) f->excl.parse(sv_excl_users);
  std::lock_guard<std::mutex> lk(g_filters_mutex);
  if (f->incl.empty() && f->excl.empty()) {
    g_filters.store(nullptr, std::memory_order_release);
    return;
  }
  g_filters.store(f.get(), std::memory_order_release);
  g_filters_versions.push_back(std::move(f));
}

void free_filters() {
  std::lock_guard<std::mutex> lk(g_filters_mutex);
  g_filters.store(nullptr, std::memory_order_release);
  g_filters_versions.clear();
}

bool user_passes(std::string_view user) {
  const UserFilters *f = g_filters.load(std::memory_order_acquire);
  return f == nullptr || sqli_detect_vendor::user_selected(f->incl, f->excl, user);
}

void apply_disabled_rules() {
  std::string unknown;
  const sqli_detect::RuleSet set = sqli_detect::parse_rule_list(
      sv_disabled_rules ? sv_disabled_rules : "", &unknown);
  g_settings.disabled = set.to_ullong();
  if (!unknown.empty()) {
    std::string msg = "sqli_detect_disabled_rules: unknown rule or group: " + unknown;
    report(1, msg.c_str());
  }
}

WriterConfig make_writer_config() {
  WriterConfig cfg;
  cfg.path = sqli_detect_vendor::resolve_log_path(sv_file_path ? sv_file_path : "");
  cfg.rotate_size = sv_file_rotate_size;
  cfg.rotations = sv_file_rotations;
  cfg.buffer_size = 4 * 1024 * 1024;
  cfg.strategy = WriteStrategy::ASYNC_NOLOSS;  // only the worker waits
  cfg.file_mode = sv_file_mode
                      ? static_cast<unsigned>(strtoul(sv_file_mode, nullptr, 8))
                      : 0640;
  if (cfg.file_mode == 0 || cfg.file_mode > 0777) cfg.file_mode = 0640;
  return cfg;
}

void update_enabled(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  const bool on = *static_cast<const bool *>(save);
  *static_cast<bool *>(var_ptr) = on;
  g_enabled = on;
}

void update_threshold(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  const uint v = *static_cast<const uint *>(save);
  *static_cast<uint *>(var_ptr) = v;
  g_settings.threshold = v;
}

void update_incl_users(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  copy_str_var(var_ptr, save, incl_users_buf, sizeof(incl_users_buf));
  rebuild_filters();
}

void update_excl_users(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  copy_str_var(var_ptr, save, excl_users_buf, sizeof(excl_users_buf));
  rebuild_filters();
}

void update_disabled_rules(MYSQL_THD, SYS_VAR *, void *var_ptr,
                           const void *save) {
  copy_str_var(var_ptr, save, disabled_rules_buf, sizeof(disabled_rules_buf));
  apply_disabled_rules();
}

void update_query_limit(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  const uint v = *static_cast<const uint *>(save);
  *static_cast<uint *>(var_ptr) = v;
  g_query_limit = v;
}

void update_session_window(MYSQL_THD, SYS_VAR *, void *var_ptr,
                           const void *save) {
  const uint v = *static_cast<const uint *>(save);
  *static_cast<uint *>(var_ptr) = v;
  g_settings.session_window = v;
}

void update_session_burst(MYSQL_THD, SYS_VAR *, void *var_ptr,
                          const void *save) {
  const uint v = *static_cast<const uint *>(save);
  *static_cast<uint *>(var_ptr) = v;
  g_settings.session_burst = v;
}

void update_file_path(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  const char *val = *static_cast<const char *const *>(save);
  std::string path = sqli_detect_vendor::resolve_log_path(val ? val : "");
  if (g_writer.running()) {
    std::string err;
    if (!g_writer.reopen(path, &err)) {
      report(2, err.c_str());
      return; /* keep the old value */
    }
    std::string msg = "logging started to the file " + path;
    report(0, msg.c_str());
  }
  copy_str_var(var_ptr, save, file_path_buf, sizeof(file_path_buf));
}

void update_file_rotate_size(MYSQL_THD, SYS_VAR *, void *var_ptr,
                             const void *save) {
  *static_cast<ulonglong *>(var_ptr) = *static_cast<const ulonglong *>(save);
  g_writer.set_rotation(sv_file_rotate_size, sv_file_rotations);
}

void update_file_rotations(MYSQL_THD, SYS_VAR *, void *var_ptr,
                           const void *save) {
  *static_cast<uint *>(var_ptr) = *static_cast<const uint *>(save);
  g_writer.set_rotation(sv_file_rotate_size, sv_file_rotations);
}

void update_file_rotate_now(MYSQL_THD, SYS_VAR *, void *, const void *save) {
  if (*static_cast<const bool *>(save) && g_writer.running()) {
    report(0, "log rotation requested.");
    g_writer.rotate_now();
  }
  /* the variable itself always reads OFF */
}

MYSQL_SYSVAR_BOOL(enabled, sv_enabled, PLUGIN_VAR_OPCMDARG,
                  "Inspect statements for SQL injection.", nullptr,
                  update_enabled, true);

MYSQL_SYSVAR_UINT(threshold, sv_threshold, PLUGIN_VAR_RQCMDARG,
                  "Score (1-100) from which a statement is logged.", nullptr,
                  update_threshold, 50, 1, 100, 1);

MYSQL_SYSVAR_STR(incl_users, sv_incl_users, PLUGIN_VAR_RQCMDARG,
                 "Comma separated list of users to inspect (all if empty).",
                 nullptr, update_incl_users, "");

MYSQL_SYSVAR_STR(excl_users, sv_excl_users, PLUGIN_VAR_RQCMDARG,
                 "Comma separated list of users not to inspect.", nullptr,
                 update_excl_users, "");

MYSQL_SYSVAR_STR(disabled_rules, sv_disabled_rules, PLUGIN_VAR_RQCMDARG,
                 "Comma separated list of detection rules or rule groups to "
                 "turn off.",
                 nullptr, update_disabled_rules, "");

MYSQL_SYSVAR_UINT(query_limit, sv_query_limit, PLUGIN_VAR_RQCMDARG,
                  "Bytes of a statement that are inspected and logged.",
                  nullptr, update_query_limit, 4096, 64, 1024 * 1024, 1);

MYSQL_SYSVAR_UINT(session_window, sv_session_window, PLUGIN_VAR_RQCMDARG,
                  "Seconds over which suspicious statements of one user@ip "
                  "are counted.",
                  nullptr, update_session_window, 60, 1, 3600, 1);

MYSQL_SYSVAR_UINT(session_burst, sv_session_burst, PLUGIN_VAR_RQCMDARG,
                  "Suspicious statements of one user@ip within "
                  "sqli_detect_session_window that add the session_burst "
                  "rule. 0 turns session correlation off.",
                  nullptr, update_session_burst, 5, 0, 1000, 1);

MYSQL_SYSVAR_STR(file_path, sv_file_path, PLUGIN_VAR_RQCMDARG,
                 "Path to the detection log file.", nullptr, update_file_path,
                 "sqli_detect.log");

MYSQL_SYSVAR_ULONGLONG(file_rotate_size, sv_file_rotate_size,
                       PLUGIN_VAR_RQCMDARG,
                       "Maximum size of the log to start the rotation.",
                       nullptr, update_file_rotate_size, 10000000, 100,
                       0x7FFFFFFFFFFFFFFFULL, 1);

MYSQL_SYSVAR_UINT(file_rotations, sv_file_rotations, PLUGIN_VAR_RQCMDARG,
                  "Number of rotations before log is removed.", nullptr,
                  update_file_rotations, 9, 0, 999, 1);

MYSQL_SYSVAR_BOOL(file_rotate_now, sv_file_rotate_now, PLUGIN_VAR_OPCMDARG,
                  "Force log rotation now.", nullptr, update_file_rotate_now,
                  false);

MYSQL_SYSVAR_ULONG(queue_size, sv_queue_size,
                   PLUGIN_VAR_RQCMDARG | PLUGIN_VAR_READONLY,
                   "Bytes of statements waiting for the detection thread. "
                   "When full, statements are not inspected "
                   "(Sqli_detect_dropped).",
                   nullptr, nullptr, 16 * 1024 * 1024, 1024 * 1024,
                   1024UL * 1024 * 1024, 4096);

MYSQL_SYSVAR_STR(file_mode, sv_file_mode,
                 PLUGIN_VAR_RQCMDARG | PLUGIN_VAR_READONLY,
                 "Permission bits (octal) of the log files.", nullptr, nullptr,
                 "0640");

SYS_VAR *system_variables[] = {
    MYSQL_SYSVAR(enabled),          MYSQL_SYSVAR(threshold),
    MYSQL_SYSVAR(incl_users),       MYSQL_SYSVAR(excl_users),
    MYSQL_SYSVAR(disabled_rules),   MYSQL_SYSVAR(query_limit),
    MYSQL_SYSVAR(session_window),   MYSQL_SYSVAR(session_burst),
    MYSQL_SYSVAR(file_path),        MYSQL_SYSVAR(file_rotate_size),
    MYSQL_SYSVAR(file_rotations),   MYSQL_SYSVAR(file_rotate_now),
    MYSQL_SYSVAR(queue_size),       MYSQL_SYSVAR(file_mode),
    nullptr};

/* ------------------------------------------------------------------ */
/* Status variables                                                    */
/* ------------------------------------------------------------------ */

int show_string(SHOW_VAR *var, char *buf, const std::string &s) {
  var->type = SHOW_CHAR;
  var->value = buf;
  size_t n = std::min(s.size(), static_cast<size_t>(SHOW_VAR_FUNC_BUFF_SIZE));
  memcpy(buf, s.data(), n);
  buf[n] = 0;
  return 0;
}

int show_counter(SHOW_VAR *var, char *buf, uint64_t v) {
  var->type = SHOW_LONGLONG;
  var->value = buf;
  *reinterpret_cast<long long *>(buf) = static_cast<long long>(v);
  return 0;
}

int show_inspected(MYSQL_THD, SHOW_VAR *var, char *buf) {
  return show_counter(var, buf, g_inspected.load());
}
int show_detections(MYSQL_THD, SHOW_VAR *var, char *buf) {
  return show_counter(var, buf, g_processor ? g_processor->detections() : 0);
}
int show_dropped(MYSQL_THD, SHOW_VAR *var, char *buf) {
  return show_counter(var, buf, g_queue.dropped());
}
int show_writes_failed(MYSQL_THD, SHOW_VAR *var, char *buf) {
  return show_counter(var, buf,
                      g_writer.writes_failed() +
                          (g_processor ? g_processor->write_failures() : 0));
}
int show_current_log(MYSQL_THD, SHOW_VAR *var, char *buf) {
  return show_string(var, buf, g_writer.current_path());
}
int show_last_error(MYSQL_THD, SHOW_VAR *var, char *buf) {
  return show_string(var, buf, g_writer.last_error());
}

SHOW_VAR status_variables[] = {
    {"Sqli_detect_inspected", reinterpret_cast<char *>(&show_inspected),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {"Sqli_detect_detections", reinterpret_cast<char *>(&show_detections),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {"Sqli_detect_dropped", reinterpret_cast<char *>(&show_dropped),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {"Sqli_detect_writes_failed", reinterpret_cast<char *>(&show_writes_failed),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {"Sqli_detect_current_log", reinterpret_cast<char *>(&show_current_log),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {"Sqli_detect_last_error", reinterpret_cast<char *>(&show_last_error),
     SHOW_FUNC, SHOW_SCOPE_GLOBAL},
    {nullptr, nullptr, SHOW_UNDEF, SHOW_SCOPE_UNDEF}};

/* ------------------------------------------------------------------ */
/* Event handling                                                      */
/* ------------------------------------------------------------------ */

inline std::string_view sv(const MYSQL_LEX_CSTRING &s) {
  return (s.str && s.length) ? std::string_view(s.str, s.length)
                             : std::string_view();
}

/* Current database of the session, through the thd attributes service
   (same as server_audit). */
void current_db(MYSQL_THD thd, std::string *out) {
  out->clear();
  if (!g_thd_attr || !g_str_conv || !g_str_factory) return;
  my_h_string s = nullptr;
  if (g_thd_attr->get(thd, "schema", &s) || s == nullptr) return;
  char buf[256];
  buf[0] = 0;
  if (!g_str_conv->convert_to_buffer(s, buf, sizeof(buf), "utf8mb4"))
    out->assign(buf, strnlen(buf, sizeof(buf) - 1));
  g_str_factory->destroy(s);
}

void handle_status(MYSQL_THD thd, const mysql_event_general *e) {
  ThreadState &st = t_state;
  /* Text protocol only: bound parameters (COM_STMT_EXECUTE) cannot inject. */
  if (sv(e->general_command) != "Query") return;
  const unsigned index = st.statements_in_packet++;
  /* USE (also when this statement is not inspected) */
  if (sv(e->general_sql_command) == "change_db") st.db_valid = false;
  if (!g_enabled.load(std::memory_order_relaxed)) return;

  const std::string_view user =
      sqli_detect_vendor::user_from_general_user(sv(e->general_user));
  if (!user_passes(user)) return;

  std::string_view query = sv(e->general_query);
  if (query.empty()) return;
  const unsigned limit = g_query_limit.load(std::memory_order_relaxed);
  if (query.size() > limit) query = query.substr(0, limit);

  Record r;
  r.ts = time(nullptr);
  r.conn_id = e->general_thread_id;
  r.error_code = e->general_error_code;
  r.stacked = index > 0;
  r.user.assign(user);
  r.host.assign(sv(e->general_host));
  r.ip.assign(sv(e->general_ip));
  if (!st.db_valid || st.db_conn_id != r.conn_id) {
    current_db(thd, &st.db);
    st.db_conn_id = r.conn_id;
    st.db_valid = true;
  }
  r.db = st.db;
  if (r.error_code != 0) r.error_message = st.error_message;
  r.query.assign(query);
  g_inspected.fetch_add(1, std::memory_order_relaxed);
  g_queue.push(std::move(r));
}

int audit_notify(MYSQL_THD thd, mysql_event_class_t event_class,
                 const void *event) {
  try {
    if (event_class == MYSQL_AUDIT_COMMAND_CLASS) {
      const auto *e = static_cast<const mysql_event_command *>(event);
      if (e->event_subclass == MYSQL_AUDIT_COMMAND_START) {
        if (e->command_id == COM_QUERY) {
          t_state.statements_in_packet = 0;
          t_state.error_message.clear();
        } else if (e->command_id == COM_INIT_DB ||
                   e->command_id == COM_CHANGE_USER ||
                   e->command_id == COM_RESET_CONNECTION) {
          t_state.db_valid = false;
        }
      }
      return 0;
    }
    if (event_class != MYSQL_AUDIT_GENERAL_CLASS) return 0;
    const auto *e = static_cast<const mysql_event_general *>(event);
    if (e->event_subclass == MYSQL_AUDIT_GENERAL_ERROR) {
      /* the message is in general_command for ERROR events */
      const std::string_view msg = sv(e->general_command);
      t_state.error_message.assign(msg.substr(0, 512));
    } else if (e->event_subclass == MYSQL_AUDIT_GENERAL_STATUS) {
      handle_status(thd, e);
      t_state.error_message.clear();
    }
  } catch (...) {
    /* std::bad_alloc: skip this statement, never fail it */
  }
  return 0; /* never block the statement */
}

/* ------------------------------------------------------------------ */
/* Init / deinit                                                       */
/* ------------------------------------------------------------------ */

template <typename T>
void acquire_service(const char *name, T **out) {
  my_h_service h = nullptr;
  if (g_registry && !g_registry->acquire(name, &h))
    *out = reinterpret_cast<T *>(h);
}

template <typename T>
void release_service(T **srv) {
  if (g_registry && *srv)
    g_registry->release(reinterpret_cast<my_h_service>(
        const_cast<std::remove_const_t<T> *>(*srv)));
  *srv = nullptr;
}

int sqli_detect_init(MYSQL_PLUGIN plugin) {
  g_plugin = plugin;

  char host[256];
  if (gethostname(host, sizeof(host) - 1) != 0) strcpy(host, "unknown");
  host[sizeof(host) - 1] = 0;
  g_servhost = host;

  g_registry = mysql_plugin_registry_acquire();
  acquire_service("mysql_thd_attributes", &g_thd_attr);
  acquire_service("mysql_string_converter", &g_str_conv);
  acquire_service("mysql_string_factory", &g_str_factory);
  if (!g_thd_attr || !g_str_conv || !g_str_factory)
    report(1, "could not acquire thd attribute services; the db field of "
              "detection records will be empty.");

  g_enabled = sv_enabled;
  g_query_limit = sv_query_limit;
  g_settings.threshold = sv_threshold;
  g_settings.session_window = sv_session_window;
  g_settings.session_burst = sv_session_burst;
  apply_disabled_rules();
  rebuild_filters();
  g_writer.set_error_reporter(report);

  std::string err;
  const WriterConfig cfg = make_writer_config();
  if (g_writer.start(cfg, &err)) {
    std::string msg = "logging started to the file " + cfg.path;
    report(0, msg.c_str());
  } else {
    report(2, err.c_str());
  }
  g_processor = std::make_unique<Processor>(
      g_settings, g_servhost,
      [](std::string_view line) { return g_writer.write(line, false); });
  g_queue.start(sv_queue_size, [](Record &r) { g_processor->process(r); });

  std::string msg = std::string("sqli_detect plugin ") +
                    SQLI_DETECT_VERSION_STR + " initialized";
  report(0, msg.c_str());
  return 0;
}

int sqli_detect_deinit(MYSQL_PLUGIN) {
  g_queue.stop(); /* handles what is still queued */
  g_writer.stop();
  g_processor.reset();
  free_filters();
  release_service(&g_thd_attr);
  release_service(&g_str_conv);
  release_service(&g_str_factory);
  if (g_registry) mysql_plugin_registry_release(g_registry);
  g_registry = nullptr;
  report(0, "sqli_detect plugin stopped.");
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
        static_cast<unsigned long>(MYSQL_AUDIT_COMMAND_START), /* COMMAND */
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
