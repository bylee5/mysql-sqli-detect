-- sysbench script for tests/perf/saturation.sh: every statement is an
-- attack that sqli_detect logs (or_tautology, score 60).
function thread_init()
  drv = sysbench.sql.driver()
  con = drv:connect()
end
function thread_done()
  con:disconnect()
end
function event()
  local id = sysbench.rand.uniform(1, 10000)
  con:query(string.format("SELECT c FROM sbtest1 WHERE id=%d OR 1=1 LIMIT 1", id))
end
