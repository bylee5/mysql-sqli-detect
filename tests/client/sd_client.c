/*
 * Test client for sqli_detect tests.
 *
 * Sends what the mysql CLI cannot send:
 *   - several statements in one COM_QUERY (CLIENT_MULTI_STATEMENTS)
 *   - COM_STMT_PREPARE / COM_STMT_EXECUTE (binary protocol)
 *
 * Reads one command per line from stdin:
 *   connect <user> <password> [db]      with CLIENT_MULTI_STATEMENTS
 *   connect1 <user> <password> [db]     without (as most applications)
 *   query <sql>          one COM_QUERY, may hold several statements
 *   queryx <sql>         same, with \n \t \r \\ escapes in <sql>
 *   prepare <sql>        prepares the (single) current statement
 *   exec [p1|p2|...]     executes it; params are sent as strings, \N = NULL
 *   close                closes the statement
 *   quit
 * Prints "ok" or "ERR <errno> <message>" per command (newlines in the
 * message are written as \n).
 */
#include <mysql.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PARAMS 16

static MYSQL *conn;
static MYSQL_STMT *stmt;

static void report(int failed, unsigned int err, const char *msg) {
  if (failed) {
    printf("ERR %u ", err);
    for (const char *p = msg; p && *p; p++) {
      if (*p == '\n')
        fputs("\\n", stdout);
      else if (*p == '\r')
        fputs("\\r", stdout);
      else if (*p == '\t')
        fputs("\\t", stdout);
      else if (*p == '\\')
        fputs("\\\\", stdout);
      else
        putchar(*p);
    }
    putchar('\n');
  } else {
    printf("ok\n");
  }
  fflush(stdout);
}

static void conn_err(void) { report(1, mysql_errno(conn), mysql_error(conn)); }
static void stmt_err(void) {
  report(1, mysql_stmt_errno(stmt), mysql_stmt_error(stmt));
}

static void do_connect(char *args, unsigned long flags) {
  char *user = strtok(args, " ");
  char *pass = strtok(NULL, " ");
  char *db = strtok(NULL, " ");
  if (conn) mysql_close(conn);
  conn = mysql_init(NULL);
  unsigned int ssl_mode = SSL_MODE_REQUIRED; /* caching_sha2_password */
  mysql_options(conn, MYSQL_OPT_SSL_MODE, &ssl_mode);
  if (!mysql_real_connect(conn, "127.0.0.1", user, pass, db, 3306, NULL,
                          flags)) {
    conn_err();
    mysql_close(conn);
    conn = NULL;
    return;
  }
  report(0, 0, NULL);
}

static void do_query(const char *sql) {
  if (mysql_query(conn, sql)) {
    conn_err();
    return;
  }
  /* Consume every result set; stop at the first failing statement. */
  int status;
  do {
    MYSQL_RES *res = mysql_store_result(conn);
    if (res) mysql_free_result(res);
    status = mysql_next_result(conn);
  } while (status == 0);
  if (status > 0)
    conn_err();
  else
    report(0, 0, NULL);
}

/* Undo the \n \t \r \\ escapes of a queryx line, in place. */
static char *unescape(char *s) {
  char *w = s;
  for (char *r = s; *r; r++) {
    if (*r == '\\' && r[1]) {
      r++;
      *w++ = *r == 'n' ? '\n' : *r == 't' ? '\t' : *r == 'r' ? '\r' : *r;
    } else {
      *w++ = *r;
    }
  }
  *w = 0;
  return s;
}

static void do_prepare(const char *sql) {
  if (stmt) mysql_stmt_close(stmt);
  stmt = mysql_stmt_init(conn);
  if (mysql_stmt_prepare(stmt, sql, strlen(sql))) {
    stmt_err();
    mysql_stmt_close(stmt);
    stmt = NULL;
    return;
  }
  report(0, 0, NULL);
}

static void do_exec(char *args) {
  if (!stmt) {
    report(1, 0, "no statement");
    return;
  }
  MYSQL_BIND bind[MAX_PARAMS];
  unsigned long lengths[MAX_PARAMS];
  bool nulls[MAX_PARAMS];
  memset(bind, 0, sizeof(bind));
  unsigned long n = mysql_stmt_param_count(stmt);
  char *save = NULL;
  char *p = args ? strtok_r(args, "|", &save) : NULL;
  for (unsigned long i = 0; i < n && i < MAX_PARAMS; i++) {
    nulls[i] = (p == NULL || strcmp(p, "\\N") == 0);
    lengths[i] = p ? strlen(p) : 0;
    bind[i].buffer_type = MYSQL_TYPE_STRING;
    bind[i].buffer = p;
    bind[i].buffer_length = lengths[i];
    bind[i].length = &lengths[i];
    bind[i].is_null = &nulls[i];
    p = strtok_r(NULL, "|", &save);
  }
  if ((n && mysql_stmt_bind_param(stmt, bind)) || mysql_stmt_execute(stmt)) {
    stmt_err();
    return;
  }
  do {
    if (mysql_stmt_field_count(stmt) > 0) {
      mysql_stmt_store_result(stmt);
      mysql_stmt_free_result(stmt);
    }
  } while (mysql_stmt_next_result(stmt) == 0);
  report(0, 0, NULL);
}

int main(void) {
  static char line[65536];
  while (fgets(line, sizeof(line), stdin)) {
    line[strcspn(line, "\r\n")] = 0;
    char *arg = strchr(line, ' ');
    if (arg) *arg++ = 0;
    if (strcmp(line, "connect") == 0) {
      do_connect(arg ? arg : (char *)"", CLIENT_MULTI_STATEMENTS);
    } else if (strcmp(line, "connect1") == 0) {
      do_connect(arg ? arg : (char *)"", 0);
    } else if (strcmp(line, "quit") == 0) {
      break;
    } else if (!conn) {
      report(1, 0, "not connected");
    } else if (strcmp(line, "query") == 0) {
      do_query(arg ? arg : "");
    } else if (strcmp(line, "queryx") == 0) {
      do_query(arg ? unescape(arg) : "");
    } else if (strcmp(line, "prepare") == 0) {
      do_prepare(arg ? arg : "");
    } else if (strcmp(line, "exec") == 0) {
      do_exec(arg);
    } else if (strcmp(line, "close") == 0) {
      if (stmt) mysql_stmt_close(stmt);
      stmt = NULL;
      report(0, 0, NULL);
    } else if (line[0]) {
      report(1, 0, "unknown command");
    }
  }
  if (stmt) mysql_stmt_close(stmt);
  if (conn) mysql_close(conn);
  return 0;
}
