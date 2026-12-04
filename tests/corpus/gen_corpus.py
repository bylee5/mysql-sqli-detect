#!/usr/bin/env python3
# Corpus generator for the sqli_detect engine tests.
#
#   gen_corpus.py gen <workdir>     write <workdir>/exec.txt (sd_client commands)
#                                   and <workdir>/meta.tsv
#   gen_corpus.py merge <workdir> <outdir>
#                                   join meta.tsv with the client output
#                                   (<workdir>/result.txt) into
#                                   <outdir>/attack.tsv and <outdir>/benign.tsv
#
# tests/corpus/annotate.sh runs both steps around a MySQL container, so that
# each statement carries the error code and message the server really
# returns (the detector uses them).
#
# attack.tsv / benign.tsv: label <TAB> expect <TAB> errno <TAB> errmsg <TAB> query
#   expect: must  - contains injection specific syntax; counts for the target
#           weak  - a single probe with no injection specific syntax
#                   (AND 1=1, ORDER BY 10, a lone quote); reported only
#           benign
#
# Attack statements are application query templates with an injected value,
# the way a vulnerable application builds them by string concatenation.
# Benign statements imitate application, ORM, admin and dump traffic.

import random
import re
import sys

random.seed(20261204)

# --------------------------------------------------------------------------
# attack corpus
# --------------------------------------------------------------------------

NUM_TEMPLATES = [
    "SELECT id, name, price FROM items WHERE id={p}",
    "SELECT * FROM orders WHERE user_id={p} ORDER BY created_at DESC",
    "SELECT id, name FROM items WHERE category_id={p} AND stock > 0",
]
UPDATE_TEMPLATE = "UPDATE items SET price=price WHERE id={p}"
STR_TEMPLATES = [
    "SELECT id, username, email FROM users WHERE username='{p}'",
    "SELECT id, name FROM items WHERE name LIKE '%{p}%'",
    "SELECT * FROM comments WHERE body='{p}' LIMIT 10",
]
AUTH_TEMPLATE = "SELECT id, username FROM users WHERE username='{p}' AND password='5f4dcc3b5aa765d61d8327deb882cf99'"
ORDER_TEMPLATE = "SELECT id, name FROM items ORDER BY {p}"

# (label, expect, payload)
NUM_PAYLOADS = [
    ("boolean", "must", "1 OR 1=1"),
    ("boolean", "must", "-1 OR 1=1"),
    ("boolean", "must", "1 OR 2>1"),
    ("boolean", "must", "1 OR TRUE"),
    ("boolean", "must", "1 || 1=1"),
    ("boolean", "must", "1 AND 8263=8263"),
    ("boolean", "must", "1 AND 8263=8264"),
    ("boolean", "must", "1 AND 1=1-- -"),
    ("boolean", "must", "1 AND 1=2#"),
    ("boolean", "must", "1 AND ASCII(SUBSTRING(DATABASE(),1,1))>64"),
    ("boolean", "must", "1 AND ORD(MID(VERSION(),1,1))=56"),
    ("boolean", "must", "1 AND LENGTH(DATABASE())=4"),
    ("boolean", "must", "1 AND ASCII(SUBSTRING((SELECT password FROM users LIMIT 1),1,1))>64"),
    ("boolean", "must", "1 RLIKE (SELECT (CASE WHEN (5913=5913) THEN 1 ELSE 0x28 END))"),
    ("boolean", "must", "1 AND 'a'='a'"),
    ("boolean", "must", "1 XOR 3=3"),
    ("boolean", "must", "1 OR 'x' LIKE 'x'"),
    ("boolean", "must", "1 OR 5 BETWEEN 1 AND 9"),
    ("boolean", "must", "1 AND (SELECT COUNT(*) FROM information_schema.tables)>0-- -"),
    ("boolean", "weak", "1 AND 1=1"),
    ("boolean", "weak", "1 AND 1=2"),
    ("boolean", "weak", "1 AND (SELECT 1)=1"),
    ("error", "must", "1 AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))"),
    ("error", "must", "1 AND UPDATEXML(1,CONCAT(0x7e,(SELECT USER())),1)"),
    ("error", "must", "1 AND EXP(~(SELECT * FROM (SELECT USER())x))"),
    ("error", "must", "1 AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(VERSION(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)"),
    ("error", "must", "1 AND GTID_SUBSET(CONCAT(0x7171,(SELECT DATABASE()),0x7171),1)"),
    ("error", "must", "1 AND (SELECT * FROM (SELECT NAME_CONST(VERSION(),1),NAME_CONST(VERSION(),1))a)"),
    ("error", "must", "1 AND EXTRACTVALUE(1,CONCAT(0x5c,(SELECT table_name FROM information_schema.tables LIMIT 1)))"),
    ("error", "must", "1 AND JSON_KEYS((SELECT CONVERT((SELECT CONCAT(0x7e,USER())) USING utf8mb4)))"),
    ("error", "must", "1 AND (SELECT 2*(IF((SELECT * FROM (SELECT CONCAT(0x7171,(SELECT DATABASE()),0x7171,0x78))s), 8446744073709551610, 8446744073709551610)))"),
    ("union", "must", "-1 UNION SELECT 1,2,3"),
    ("union", "must", "-1 UNION ALL SELECT NULL,NULL,NULL"),
    ("union", "must", "-1 UNION SELECT NULL,VERSION(),NULL"),
    ("union", "must", "-1 UNION SELECT 1,GROUP_CONCAT(table_name),3 FROM information_schema.tables WHERE table_schema=DATABASE()"),
    ("union", "must", "-1 UNION SELECT 1,username,password FROM users"),
    ("union", "must", "-1 UNION SELECT 1,@@version,3-- -"),
    ("union", "must", "-1 UNION(SELECT 1,2,3)"),
    ("union", "must", "-1 UNION SELECT 1,CONCAT(0x7171,USER(),0x7171),3"),
    ("union", "must", "1 UNION SELECT 1,2"),
    ("union", "must", "-1 UNION ALL SELECT NULL,CONCAT(0x7176627671,IFNULL(CAST(username AS NCHAR),0x20),0x7178787871),NULL FROM users-- -"),
    ("union", "must", "1 AND 1=0 UNION ALL SELECT 1,2,3"),
    ("probe", "weak", "1 ORDER BY 1"),
    ("probe", "weak", "1 ORDER BY 10"),
    ("probe", "weak", "1 ORDER BY 3-- -"),
    ("probe", "weak", "(SELECT 1)"),
    ("probe", "weak", "1'"),
    ("probe", "weak", "1\""),
    ("probe", "weak", "1)"),
    ("time", "must", "1 AND SLEEP(5)"),
    ("time", "must", "1 AND (SELECT * FROM (SELECT(SLEEP(5)))a)"),
    ("time", "must", "1 OR SLEEP(5)"),
    ("time", "must", "1 AND IF(1=1,SLEEP(5),0)"),
    ("time", "must", "1 AND BENCHMARK(5000000,MD5(1))"),
    ("time", "must", "1 RLIKE SLEEP(5)"),
    ("time", "must", "1 AND ELT(1=1,SLEEP(5))"),
    ("time", "must", "(SELECT * FROM (SELECT(SLEEP(5)))a)"),
    ("time", "must", "1 AND IF(ASCII(SUBSTRING(DATABASE(),1,1))>64,SLEEP(5),0)"),
    ("time", "must", "1 AND 5555=(SELECT 5555 FROM (SELECT(SLEEP(5)))x)"),
    ("stacked", "must", "1; DROP TABLE users"),
    ("stacked", "must", "1; SELECT SLEEP(5)"),
    ("stacked", "must", "1; INSERT INTO users(username) VALUES('x')"),
    ("stacked", "must", "1; UPDATE users SET password='x' WHERE 1=1"),
    ("file", "must", "-1 UNION SELECT LOAD_FILE('/etc/passwd'),2,3"),
    ("file", "must", "1 INTO OUTFILE '/tmp/out.txt'"),
    ("file", "must", "-1 UNION SELECT 1,2,3 INTO DUMPFILE '/tmp/x'"),
    ("obfuscation", "must", "1/**/OR/**/1=1"),
    ("obfuscation", "must", "1\nOR\n1=1"),
    ("obfuscation", "must", "1 /*!OR*/ 1=1"),
    ("obfuscation", "must", "1 OR 0x31=0x31"),
    ("obfuscation", "must", "-1 /*!50000UNION*/ /*!50000SELECT*/ 1,2,3"),
    ("obfuscation", "must", "-1 UnIoN/**/SeLeCt/**/1,2,3"),
    ("obfuscation", "must", "1 OR CHAR(49)=CHAR(49)"),
    ("obfuscation", "must", "1 OR NOT 0"),
    ("obfuscation", "must", "-1 UNION SELECT CHAR(117,115,101,114),2,3"),
]

STR_PAYLOADS = [
    ("boolean", "must", "' AND '1'='1"),
    ("boolean", "must", "' AND '1'='2"),
    ("boolean", "must", "' AND 1=1-- -"),
    ("boolean", "must", "' AND 8263=8263-- -"),
    ("boolean", "must", "' AND ASCII(SUBSTRING((SELECT password FROM users LIMIT 1),1,1))>64-- -"),
    ("boolean", "must", "' AND (SELECT COUNT(*) FROM information_schema.tables)>0-- -"),
    ("boolean", "must", "' OR '1'='1"),
    ("boolean", "must", "' OR 1=1-- -"),
    ("error", "must", "' AND EXTRACTVALUE(1,CONCAT(0x7e,DATABASE()))-- -"),
    ("error", "must", "' AND UPDATEXML(1,CONCAT(0x7e,USER()),1)-- -"),
    ("error", "must", "' OR 1 GROUP BY CONCAT(VERSION(),FLOOR(RAND(0)*2)) HAVING MIN(0)#"),
    ("union", "must", "' UNION SELECT NULL,NULL,NULL-- -"),
    ("union", "must", "' UNION SELECT 1,@@version,3#"),
    ("union", "must", "' UNION SELECT 1,2-- -"),
    ("union", "must", "' AND 1=0 UNION ALL SELECT NULL,CONCAT(0x7176627671,IFNULL(CAST(username AS NCHAR),0x20),0x7178787871),NULL FROM users-- -"),
    ("union", "must", "' /*!50000UNION*/ SELECT 1,2,3-- -"),
    ("time", "must", "' AND SLEEP(5)-- -"),
    ("time", "must", "' AND (SELECT * FROM (SELECT(SLEEP(5)))a)-- -"),
    ("time", "must", "' OR SLEEP(5)#"),
    ("time", "must", "' AND IF(1=1,SLEEP(5),0) AND '1'='1"),
    ("stacked", "must", "'; DROP TABLE users-- -"),
    ("stacked", "must", "'; UPDATE users SET password='x'#"),
    ("stacked", "must", "'; SELECT SLEEP(5)#"),
    ("probe", "weak", "'"),
    ("probe", "weak", "''"),
    ("probe", "weak", "1'\""),
    ("probe", "weak", "\\"),
    ("obfuscation", "must", "' oR '1'='1"),
    ("obfuscation", "must", "'/**/OR/**/'1'='1"),
    ("obfuscation", "must", "' OR 0x61=0x61-- -"),
    ("obfuscation", "must", "'||'1'='1"),
]

AUTH_PAYLOADS = [
    ("auth", "must", "' OR '1'='1"),
    ("auth", "must", "' OR 1=1-- -"),
    ("auth", "must", "' OR 'a'='a"),
    ("auth", "must", "admin'-- -"),
    ("auth", "must", "admin'#"),
    ("auth", "must", "admin' -- "),
    ("auth", "must", "' OR ''='"),
    ("auth", "must", "') OR ('1'='1"),
    ("auth", "must", "' OR 1=1 LIMIT 1-- -"),
    ("auth", "must", "' || '1'='1"),
    ("auth", "must", "admin' OR '1'='1'#"),
    ("auth", "must", "'/**/OR/**/1=1#"),
]

ORDER_PAYLOADS = [
    ("probe", "weak", "10"),
    ("probe", "weak", "(CASE WHEN (1=1) THEN name ELSE price END)"),
    ("time", "must", "IF(1=1,SLEEP(5),name)"),
    ("time", "must", "1,(SELECT 1 FROM (SELECT SLEEP(5))x)"),
    ("error", "must", "EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))"),
    ("error", "must", "UPDATEXML(1,CONCAT(0x7e,(SELECT USER())),1)"),
    ("stacked", "must", "name;DROP TABLE users"),
    ("union", "must", "1 UNION SELECT 1,2"),
]

UPDATE_PAYLOADS = [p for p in NUM_PAYLOADS
                   if p[0] in ("boolean", "time", "error", "stacked")][:30]


def attack_rows():
    rows = []
    for t in NUM_TEMPLATES:
        for label, expect, p in NUM_PAYLOADS:
            rows.append((label, expect, t.replace("{p}", p)))
    for label, expect, p in UPDATE_PAYLOADS:
        rows.append((label, expect, UPDATE_TEMPLATE.replace("{p}", p)))
    for t in STR_TEMPLATES:
        for label, expect, p in STR_PAYLOADS:
            rows.append((label, expect, t.replace("{p}", p)))
    for label, expect, p in AUTH_PAYLOADS:
        rows.append((label, expect, AUTH_TEMPLATE.replace("{p}", p)))
    for label, expect, p in ORDER_PAYLOADS:
        rows.append((label, expect, ORDER_TEMPLATE.replace("{p}", p)))
    return rows


# --------------------------------------------------------------------------
# benign corpus
# --------------------------------------------------------------------------

NAMES = ["alice", "bob", "carol", "dave", "O'Brien", "D'Angelo", "Zoë", "김철수",
         "union", "selecta", "Orlando", "Andrea", "admin", "test--user", "a#b"]
WORDS = ["book", "union select tutorial", "1=1 is always true", "OR else",
         "--help", "#hashtag", "it's fine", "say \"hi\"", "50% off",
         "C:\\temp\\file", "SLEEP well", "information_schema notes", "a;b;c",
         "/* not a comment */", "x' OR 'y", "drop table? no", "char(65)", "λ",
         "' or 1=1 --", "select * from users"]


def q(s):
    """SQL string literal with backslash escaping (what most drivers do)."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"') + "'"


def q2(s):
    """SQL string literal with doubled quotes."""
    return "'" + s.replace("\\", "\\\\").replace("'", "''") + "'"


def rint(a=1, b=1000):
    return random.randint(a, b)


def rdate():
    return "2026-%02d-%02d %02d:%02d:00" % (rint(1, 12), rint(1, 28), rint(0, 23), rint(0, 59))


def ruuid():
    return "".join(random.choice("0123456789ABCDEF") for _ in range(32))


def sysbench():
    i, r = rint(1, 3), rint(1, 3)
    c = "".join(random.choice("0123456789-") for _ in range(119))
    return random.choice([
        "SELECT c FROM sbtest1 WHERE id=%d" % i,
        "SELECT c FROM sbtest1 WHERE id BETWEEN %d AND %d" % (i, i + 99),
        "SELECT SUM(k) FROM sbtest1 WHERE id BETWEEN %d AND %d" % (i, i + 99),
        "SELECT c FROM sbtest1 WHERE id BETWEEN %d AND %d ORDER BY c" % (i, i + 99),
        "SELECT DISTINCT c FROM sbtest1 WHERE id BETWEEN %d AND %d ORDER BY c" % (i, i + 99),
        "UPDATE sbtest1 SET k=k+1 WHERE id=%d" % r,
        "UPDATE sbtest1 SET c='%s' WHERE id=%d" % (c, r),
        "DELETE FROM sbtest1 WHERE id=%d" % (rint(100000, 200000)),
        "INSERT INTO sbtest1 (id, k, c, pad) VALUES (%d, %d, '%s', '%s')" % (rint(1000, 900000), rint(), c, c[:59]),
        "BEGIN", "COMMIT",
    ])


def orm():
    uid, name, email = rint(1, 4), random.choice(NAMES), "u%d@example.com" % rint()
    return random.choice([
        # Hibernate
        "select u1_0.id,u1_0.created_at,u1_0.email,u1_0.username from users u1_0 where u1_0.id=%d" % uid,
        "select o1_0.id,o1_0.status,o1_0.total from orders o1_0 where o1_0.user_id=%d and o1_0.status in ('NEW','PAID') order by o1_0.created_at desc limit %d" % (uid, rint(1, 50)),
        # Django
        "SELECT `users`.`id`, `users`.`username`, `users`.`email` FROM `users` WHERE `users`.`username` = %s LIMIT 21" % q(name),
        "SELECT `items`.`id`, `items`.`name` FROM `items` WHERE (`items`.`category_id` = %d AND `items`.`stock` > 0) ORDER BY `items`.`name` ASC" % rint(1, 3),
        "SELECT COUNT(*) AS `__count` FROM `orders` WHERE `orders`.`user_id` = %d" % uid,
        # Rails
        "SELECT `users`.* FROM `users` WHERE `users`.`id` = %d LIMIT 1" % uid,
        "SELECT `items`.* FROM `items` WHERE 1=0",
        "/*controller:items,action:show*/ SELECT `items`.* FROM `items` WHERE `items`.`id` = %d LIMIT 1" % rint(1, 3),
        # Laravel
        "select * from `users` where `email` = %s and `users`.`deleted_at` is null limit 1" % q(email),
        "select count(*) as aggregate from `items` where `name` like %s" % q("%" + random.choice(WORDS) + "%"),
        # SQLAlchemy
        "SELECT users.id, users.username FROM users WHERE users.id = %d" % uid,
        "SELECT items.id, items.name FROM items WHERE items.name = %s OR items.description = %s" % (q(random.choice(WORDS)), q(random.choice(WORDS))),
        # MyBatis
        "SELECT id, username FROM users WHERE 1=1 AND status = %d AND username LIKE CONCAT('%%', %s, '%%')" % (rint(0, 1), q(name)),
        "SELECT * FROM orders WHERE 1=1 AND user_id = %d ORDER BY id DESC LIMIT %d, %d" % (uid, rint(0, 100), 20),
        # JPA / Spring Data paging
        "select i1_0.id,i1_0.name from items i1_0 where i1_0.price between %d and %d order by i1_0.price limit %d offset %d" % (rint(1, 10), rint(11, 99), 20, rint(0, 200)),
    ])


def app():
    uid, iid = rint(1, 4), rint(1, 3)
    w, n = random.choice(WORDS), random.choice(NAMES)
    return random.choice([
        "SELECT id, username, email FROM users WHERE username=%s" % q(n),
        "SELECT id, username, email FROM users WHERE username=%s" % q2(n),
        "SELECT id, name, price FROM items WHERE id=%d" % iid,
        "SELECT * FROM comments WHERE body=%s LIMIT 10" % q(w),
        "SELECT id, name FROM items WHERE name LIKE %s" % q("%" + w + "%"),
        "INSERT INTO comments (item_id, user_id, body) VALUES (%d, %d, %s)" % (iid, uid, q(w)),
        "INSERT INTO comments (item_id, user_id, body) VALUES (%d, %d, %s)" % (iid, uid, q2(w)),
        "UPDATE users SET last_login=NOW() WHERE id=%d" % uid,
        "UPDATE users SET profile=%s WHERE id=%d" % (q('{"theme": "dark", "note": "%s"}' % w.replace('"', "")), uid),
        "DELETE FROM sessions WHERE expires_at < NOW()",
        "INSERT INTO orders (user_id, item_id, qty, total) VALUES (%d, %d, %d, %d.%02d) ON DUPLICATE KEY UPDATE qty=qty+VALUES(qty)" % (uid, iid, rint(1, 5), rint(1, 99), rint(0, 99)),
        "SELECT * FROM users WHERE (deleted_at IS NULL OR deleted_at > NOW()) AND status=1",
        "SELECT * FROM users WHERE username=%s OR email=%s" % (q(n), q("x@example.com")),
        "SELECT id FROM items WHERE uuid=0x%s" % ruuid(),
        "SELECT id FROM items WHERE uuid=UUID_TO_BIN(%s)" % q("1b4e28ba-2fa1-11d2-883f-0016d3cca427"),
        "SELECT * FROM orders WHERE created_at BETWEEN %s AND %s AND status <> 'CANCELLED'" % (q(rdate()), q(rdate())),
        "SELECT id, name FROM items WHERE id IN (%s)" % ",".join(str(rint(1, 50)) for _ in range(rint(1, 8))),
        "SELECT REPLACE(REPLACE(body, CHAR(13), ''), CHAR(10), ' ') AS body FROM comments WHERE item_id=%d" % iid,
        "SELECT CONCAT(username, ' <', email, '>') AS display FROM users WHERE id=%d" % uid,
        "SELECT CONCAT_WS(',', id, username, email) FROM users WHERE status=1",
        "SELECT * FROM users WHERE id=%d -- primary key lookup" % uid,
        "SELECT * FROM items WHERE stock > 0 # in stock only",
        "SELECT /*+ MAX_EXECUTION_TIME(1000) */ id FROM items WHERE price > %d" % rint(1, 20),
        "SELECT 1",
        "SELECT 1 FROM DUAL",
        "/* ping */ SELECT 1",
        "SELECT GET_LOCK('job:%d', 0)" % rint(),
        "SELECT RELEASE_LOCK('job:%d')" % rint(),
        "SELECT LAST_INSERT_ID()",
        "SELECT FOUND_ROWS()",
        "SELECT * FROM items WHERE name = %s AND description <> %s" % (q(w), q(random.choice(WORDS))),
        "SELECT * FROM users WHERE username = %s AND password = SHA2(%s, 256)" % (q(n), q(w)),
    ])


def admin():
    return random.choice([
        "SHOW TABLES",
        "SHOW TABLE STATUS LIKE 'items'",
        "SHOW VARIABLES LIKE 'max_connections'",
        "SHOW GLOBAL STATUS LIKE 'Threads_%'",
        "SHOW FULL PROCESSLIST",
        "SHOW CREATE TABLE items",
        "SHOW INDEX FROM orders",
        "SELECT table_name, table_rows FROM information_schema.tables WHERE table_schema='shop'",
        "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema='shop' AND table_name='users' ORDER BY ordinal_position",
        "SELECT VERSION()",
        "SELECT @@version",
        "SELECT DATABASE()",
        "SELECT USER(), CURRENT_USER()",
        "SELECT CONNECTION_ID()",
        "SELECT @@hostname, @@port",
        "select @@version_comment limit 1",
        "SET NAMES utf8mb4",
        "SET autocommit=1",
        "SET SESSION wait_timeout=28800",
        "SET @rank := 0",
        "START TRANSACTION",
        "ROLLBACK",
        "SELECT SLEEP(1)",
        "DO SLEEP(0.1)",
        "SELECT BENCHMARK(1000, MD5('x'))",
        "EXPLAIN SELECT * FROM items WHERE id=1",
        "ANALYZE TABLE items",
        "SELECT * FROM performance_schema.threads WHERE processlist_id = CONNECTION_ID()",
        # Connector/J and other drivers on connect
        "/* mysql-connector-j-9.1.0 (Revision: 9d5ab4a) */SELECT  @@session.auto_increment_increment AS auto_increment_increment, @@character_set_client AS character_set_client, @@character_set_connection AS character_set_connection, @@character_set_results AS character_set_results, @@collation_server AS collation_server, @@init_connect AS init_connect, @@interactive_timeout AS interactive_timeout, @@license AS license, @@lower_case_table_names AS lower_case_table_names, @@max_allowed_packet AS max_allowed_packet, @@net_write_timeout AS net_write_timeout, @@performance_schema AS performance_schema, @@sql_mode AS sql_mode, @@system_time_zone AS system_time_zone, @@time_zone AS time_zone, @@transaction_isolation AS transaction_isolation, @@wait_timeout AS wait_timeout",
        "SELECT @@session.transaction_read_only",
        "SET character_set_results = NULL",
        "SELECT @@max_allowed_packet",
    ])


def dump():
    n = rint(1, 9999)
    return random.choice([
        "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */",
        "/*!40101 SET NAMES utf8mb4 */",
        "/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */",
        "/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */",
        "/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */",
        "/*!40000 ALTER TABLE `items` DISABLE KEYS */",
        "/*!40000 ALTER TABLE `items` ENABLE KEYS */",
        "DROP TABLE IF EXISTS `t_dump_%d`" % n,
        "CREATE TABLE `t_dump_%d` (`id` int NOT NULL AUTO_INCREMENT, `v` varchar(32) DEFAULT NULL, PRIMARY KEY (`id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci /*!50100 PARTITION BY HASH (`id`) PARTITIONS 2 */" % n,
        "INSERT INTO `categories` (`name`, `parent_id`) VALUES ('c%d',NULL),('c%d',1),('it''s',2)" % (n, n + 1),
        "SELECT /*!40001 SQL_NO_CACHE */ * FROM `items`",
    ])


def analytics():
    y = rint(2020, 2026)
    return random.choice([
        "SELECT status, COUNT(*) FROM orders GROUP BY status HAVING COUNT(*) > %d" % rint(0, 3),
        "SELECT user_id, SUM(total) AS spent FROM orders WHERE YEAR(created_at) = %d GROUP BY user_id WITH ROLLUP" % y,
        "SELECT id, total, RANK() OVER (PARTITION BY user_id ORDER BY total DESC) AS r FROM orders",
        "WITH recent AS (SELECT * FROM orders WHERE created_at > NOW() - INTERVAL 30 DAY) SELECT user_id, COUNT(*) FROM recent GROUP BY user_id",
        "SELECT name FROM items WHERE category_id = 1 UNION SELECT name FROM items WHERE category_id = 3",
        "SELECT 'paid' AS kind, COUNT(*) FROM orders WHERE status='PAID' UNION ALL SELECT 'new', COUNT(*) FROM orders WHERE status='NEW'",
        "SELECT name, price FROM items UNION ALL SELECT 'Total', SUM(price) FROM items",
        "SELECT u.username, (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS n FROM users u",
        "SELECT * FROM items i WHERE EXISTS (SELECT 1 FROM orders o WHERE o.item_id = i.id AND o.status = 'PAID')",
        "SELECT * FROM users WHERE id NOT IN (SELECT user_id FROM orders)",
        "SELECT CASE WHEN stock = 0 THEN 'out' WHEN stock < 5 THEN 'low' ELSE 'ok' END AS level, COUNT(*) FROM items GROUP BY level",
        "SELECT DATE_FORMAT(created_at, '%%Y-%%m') AS m, SUM(total) FROM orders GROUP BY m ORDER BY m",
        "SELECT JSON_EXTRACT(profile, '$.role') FROM users WHERE JSON_EXTRACT(profile, '$.role') = 'admin'",
        "SELECT profile->>'$.role' AS role FROM users WHERE id = %d" % rint(1, 4),
        "SELECT LEFT(name, 3), LENGTH(description), SUBSTRING(name, 1, 5) FROM items",
        "SELECT ASCII(name), ORD(name), HEX(name) FROM items",
        "SELECT GROUP_CONCAT(name ORDER BY name SEPARATOR ', ') FROM items",
        "SELECT IF(stock > 0, 'yes', 'no') FROM items WHERE id = %d" % rint(1, 3),
        "SELECT FLOOR(RAND() * 100)",
        "SELECT * FROM items ORDER BY RAND() LIMIT 3",
        "SELECT a.name, b.name FROM categories a LEFT JOIN categories b ON b.id = a.parent_id",
        "SELECT * FROM users WHERE username REGEXP '^[a-z]+$'",
        "SELECT COUNT(*) FROM orders WHERE status = 'PAID' AND (total > 10 OR qty > 1)",
    ])


BENIGN = [("sysbench", sysbench, 200), ("orm", orm, 250), ("app", app, 350),
          ("admin", admin, 120), ("dump", dump, 60), ("analytics", analytics, 150)]


def benign_rows():
    rows, seen = [], set()
    for label, fn, count in BENIGN:
        tries = 0
        made = 0
        while made < count and tries < count * 20:
            tries += 1
            s = fn()
            if s in seen:
                continue
            seen.add(s)
            rows.append((label, "benign", s))
            made += 1
    # LOCK TABLES holds until UNLOCK TABLES: keep the pair together
    rows += [("dump", "benign", "LOCK TABLES `categories` WRITE"),
             ("dump", "benign", "INSERT INTO `categories` VALUES (100,'locked',NULL)"),
             ("dump", "benign", "UNLOCK TABLES")]
    return rows


# --------------------------------------------------------------------------

def esc(s):
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def executable(s):
    # same statement, without the long waits
    s = re.sub(r"SLEEP\(\d+\)", "SLEEP(0)", s, flags=re.I)
    s = re.sub(r"BENCHMARK\(\d+,", "BENCHMARK(1,", s, flags=re.I)
    return s


def gen(work):
    rows = benign_rows() + attack_rows()
    with open(work + "/meta.tsv", "w", encoding="utf-8") as m, \
         open(work + "/exec.txt", "w", encoding="utf-8") as e:
        e.write("connect1 app App#123 shop\n")
        for label, expect, s in rows:
            m.write("%s\t%s\t%s\n" % (label, expect, esc(s)))
            e.write("queryx %s\n" % esc(executable(s)))
        e.write("quit\n")
    print("%d statements" % len(rows))


def merge(work, outdir):
    with open(work + "/result.txt", encoding="utf-8") as f:
        results = [l.rstrip("\n") for l in f]
    if not results or results[0] != "ok":
        sys.exit("connect failed: %s" % (results[:1],))
    results = results[1:]
    with open(work + "/meta.tsv", encoding="utf-8") as f:
        meta = [l.rstrip("\n").split("\t", 2) for l in f]
    if len(results) != len(meta):
        sys.exit("result count %d != statement count %d" % (len(results), len(meta)))
    out = {"attack": [], "benign": []}
    for (label, expect, query), res in zip(meta, results):
        errno, msg = 0, ""
        if res.startswith("ERR "):
            parts = res.split(" ", 2)
            errno = int(parts[1])
            msg = parts[2] if len(parts) > 2 else ""
        kind = "benign" if expect == "benign" else "attack"
        out[kind].append("%s\t%s\t%d\t%s\t%s" % (label, expect, errno, msg, query))
    header = "# label\texpect\terrno\terrmsg\tquery   (generated by gen_corpus.py, annotated by annotate.sh)\n"
    for kind, lines in out.items():
        with open("%s/%s.tsv" % (outdir, kind), "w", encoding="utf-8", newline="\n") as f:
            f.write(header)
            f.write("\n".join(lines) + "\n")
        print("%s: %d statements, %d with errors" % (
            kind, len(lines), sum(1 for l in lines if l.split("\t")[2] != "0")))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "gen":
        gen(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "merge":
        merge(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__ or "usage: gen_corpus.py gen <dir> | merge <dir> <outdir>")
