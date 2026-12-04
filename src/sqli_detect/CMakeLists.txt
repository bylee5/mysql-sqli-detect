# sqli_detect plugin for MySQL Community Server 8.4 / 9.7 / 26.10.
# Mounted at <mysql-source>/plugin/sqli_detect by scripts/build.sh.

MYSQL_ADD_PLUGIN(sqli_detect
  sqli_detect.cc
  MODULE_ONLY
  MODULE_OUTPUT_NAME "sqli_detect"
  )
