# sqli_detect plugin for MySQL Community Server 8.4 / 9.7 / 26.10.
# Mounted at <mysql-source>/plugin/sqli_detect by scripts/build.sh.

MYSQL_ADD_PLUGIN(sqli_detect
  sqli_detect.cc
  detect_queue.cc
  processor.cc
  engine/tokenizer.cc
  engine/detector.cc
  engine/session_tracker.cc
  common/audit_log_writer.cc
  common/vendor_format.cc
  MODULE_ONLY
  MODULE_OUTPUT_NAME "sqli_detect"
  )

# Test builds only (scripts/sanitize.sh): instrument the plugin, e.g.
# -DSQLI_DETECT_SANITIZE=address,undefined or =thread. The server itself is
# not instrumented; the sanitizer runtime is LD_PRELOADed into mysqld.
IF(SQLI_DETECT_SANITIZE)
  TARGET_COMPILE_OPTIONS(sqli_detect PRIVATE
    -fsanitize=${SQLI_DETECT_SANITIZE} -fno-omit-frame-pointer -O1 -g)
  TARGET_LINK_OPTIONS(sqli_detect PRIVATE -fsanitize=${SQLI_DETECT_SANITIZE})
  IF(SQLI_DETECT_SANITIZE MATCHES "thread")
    # libtsan of GCC 11 does not intercept pthread_cond_clockwait, which
    # libstdc++ uses for condition_variable::wait_for (same workaround as
    # server_audit). Test builds only.
    FILE(WRITE ${CMAKE_CURRENT_BINARY_DIR}/tsan_compat.h
      "#include <bits/c++config.h>\n#undef _GLIBCXX_USE_PTHREAD_COND_CLOCKWAIT\n")
    TARGET_COMPILE_OPTIONS(sqli_detect PRIVATE
      -include ${CMAKE_CURRENT_BINARY_DIR}/tsan_compat.h)
  ENDIF()
ENDIF()
