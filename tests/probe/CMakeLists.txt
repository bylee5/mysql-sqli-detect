# sqli_probe: phase 0 investigation plugin (not shipped).
# Mounted at <mysql-source>/plugin/sqli_probe by scripts/build.sh.

MYSQL_ADD_PLUGIN(sqli_probe
  sqli_probe.cc
  MODULE_ONLY
  MODULE_OUTPUT_NAME "sqli_probe"
  )
