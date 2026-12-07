# 규칙과 오탐 튜닝

sqli_detect는 쿼리 하나마다 아래 규칙의 점수를 더해(최대 100) `sqli_detect_threshold`(기본 50) 이상이면 기록합니다. 기록에는 맞은 규칙 이름이 `rules` 배열로 남습니다.

## 점수 설계

- 규칙 하나만으로 임계값을 넘는 것은 거의 확실한 공격 형태뿐입니다(`or_tautology`, `error_xpath`, `time_based` 등).
- 약한 신호(주석, `UNION SELECT`, 파싱 오류 등)는 단독으로 기록되지 않고, 다른 신호와 겹칠 때 기록됩니다.
- 서버가 돌려준 에러 코드(`err_*`)는 쿼리 텍스트 규칙에 더해집니다. 공격 도구가 내는 오류(UNION 열 수 불일치, ORDER BY 열 번호 초과, XPATH 오류)는 정상 앱에서 드뭅니다.
- `session_burst`: 같은 `user@ip`에서 `sqli_detect_session_window`초 안에 신호(점수 20 이상 또는 공격 관련 에러 코드)가 `sqli_detect_session_burst`번째 쌓이면 그 쿼리에 30점을 더합니다. 하나씩은 약한 탐침을 자동 스캐너 패턴으로 잡기 위한 것입니다. 정상 다중 문장 패킷(`stacked` 단독)은 신호로 세지 않습니다.

## 규칙

| 규칙 | 그룹 | 점수 | 예 |
|---|---|---|---|
| `or_tautology` | tautology | 60 | `OR 1=1`, `OR 'a'='a'`, `OR TRUE` |
| `literal_compare` | tautology | 50 | `AND 8263=8263`, `AND 'a'='b'` (상수끼리 비교) |
| `literal_compare_trivial` | tautology | 35 | `AND 1=1`, `AND 0=1` (0/1만) |
| `union_select` | union | 15 | `UNION [ALL] SELECT` |
| `union_padding` | union | 35 | `UNION SELECT NULL,NULL` / `1,2,3` |
| `union_sysinfo` | union | 35 | `UNION SELECT ... VERSION()` |
| `union_info_schema` | union | 30 | `UNION SELECT ... FROM information_schema` |
| `comment_trailing` | comment | 10 | `... -- 설명` |
| `comment_short` | comment | 20 | `... -- -`, `... #` |
| `comment_hides_code` | comment | 50 | `... -- ' AND p='x'` (주석 뒤가 SQL처럼 보임) |
| `comment_glued` | comment | 30 | `UNION/**/SELECT` |
| `version_comment` | comment | 35 | `/*!50000UNION*/` |
| `comment_unterminated` | comment | 25 | 닫히지 않은 `/*` |
| `time_based` | time | 50 | 조건·서브쿼리 안의 `SLEEP`, `BENCHMARK` |
| `time_plain` | time | 10 | `SELECT SLEEP(1)` 단독 |
| `error_xpath` | error | 60 | `EXTRACTVALUE(1, CONCAT(0x7e, ...))` |
| `error_xml` | error | 20 | `EXTRACTVALUE`, `UPDATEXML` |
| `error_exp` | error | 50 | `EXP(~(...))` |
| `error_gtid` | error | 50 | `GTID_SUBSET(CONCAT(...))` |
| `error_floor_rand` | error | 50 | `COUNT(*), FLOOR(RAND(0)*2) ... GROUP BY` |
| `error_name_const` | error | 40 | `NAME_CONST(VERSION(),1)` |
| `schema_probe` | schema | 10 | `information_schema`, `mysql.user` |
| `sysinfo` | schema | 10 | `VERSION()`, `USER()`, `@@version` |
| `fingerprint` | schema | 50 | `AND QUARTER(NULL) IS NULL`, `AND VERSION() LIKE 0x25...` (DBMS 식별 탐침) |
| `blind_subquery` | blind | 25 | `AND (SELECT ...)` |
| `blind_extract` | blind | 50 | `ASCII(SUBSTRING((SELECT ..),1,1))` |
| `file_read` | file | 50 | `LOAD_FILE(` |
| `file_write` | file | 50 | `INTO OUTFILE`, `INTO DUMPFILE` |
| `char_obfuscation` | encoding | 30 | `CHAR(117,110,105)` |
| `concat_marker` | encoding | 35 | `CONCAT(0x71787a71, (SELECT ...))` |
| `sqlmap_marker` | encoding | 50 | `0x71707a7071` ('q' + 영문 3자 + 'q', sqlmap 결과 표지) |
| `stacked` | stacked | 30 | 다중 문장 패킷의 두 번째 이후 문장 |
| `semicolon_chain` | stacked | 35 | 실패한 문장 안의 `'; DROP TABLE ...` |
| `unterminated_string` | quote | 25 | 닫히지 않은 따옴표 |
| `paren_unbalanced` | quote | 20 | 여는 괄호 없는 `)`: `1) ORDER BY 1-- -` |
| `err_parse` | errcode | 20 | 1064 문법 오류 |
| `err_union_cols` | errcode | 40 | 1222 UNION 열 수 불일치 |
| `err_order_by` | errcode | 35 | 1054 `in 'order clause'` |
| `err_xpath` | errcode | 50 | 1105 XPATH syntax error |
| `err_out_of_range` | errcode | 30 | 1690 값 범위 초과 |
| `err_dup_group` | errcode | 40 | 1062 `for key 'group_key'` |
| `err_operand` | errcode | 20 | 1241 |
| `err_subquery_rows` | errcode | 15 | 1242 |
| `err_json` | errcode | 25 | 3141 |
| `session_burst` | session | 30 | 세션 상관분석 (위 참고) |

엔진만으로 쿼리를 확인하려면 단위 테스트 바이너리의 `--explain`을 씁니다.

```bash
UNIT_ONLY=1 bash scripts/build.sh
docker run --rm -v "$PWD/out/mysql-8.4.13:/o" sqli-detect-build:8.4.13 \
  /o/unit_tests --explain "SELECT * FROM t WHERE id=1 ORDER BY 9" 1054 "Unknown column '9' in 'order clause'"
# score=35 rules=["err_order_by"]
```

## 오탐이 나올 때

1. 기록의 `user`, `rules`, `query`를 봅니다. 같은 계정·같은 규칙이 반복되는지 확인합니다.
2. 계정 단위로 빼는 것이 가장 안전합니다. 관리 도구, 배치, 모니터링 계정은 `sqli_detect_excl_users`에 넣습니다.
   ```sql
   SET GLOBAL sqli_detect_excl_users = 'dba,batch_etl,monitor';
   ```
   앱 계정만 보려면 `sqli_detect_incl_users`를 씁니다(지정하면 `excl_users`보다 우선).
3. 특정 규칙이 원인이면 그 규칙(또는 그룹)만 끕니다. 모르는 이름은 에러 로그에 경고가 남습니다.
   ```sql
   SET GLOBAL sqli_detect_disabled_rules = 'stacked,time_plain';
   SET GLOBAL sqli_detect_disabled_rules = 'comment';   -- 그룹 전체
   ```
4. 세션 상관분석이 원인이면(`session_burst`와 약한 규칙 조합) `sqli_detect_session_burst`를 올리거나 `0`으로 끕니다.
5. 임계값을 올리는 것은 마지막 수단입니다. 60으로 올리면 단독 50점 규칙(`literal_compare`, `time_based`, `comment_hides_code` 등)만 맞은 공격을 놓칩니다.

설정은 `my.cnf`에도 같은 이름으로 둘 수 있습니다(`loose-` 접두사를 붙이면 플러그인이 없을 때도 서버가 뜹니다).

## 자주 보는 정상 패턴

| 패턴 | 결과 | 비고 |
|---|---|---|
| ORM의 `WHERE 1=1 AND ...` | 기록 안 함 | `1=1`을 `AND`로 쓰는 것은 정상 앱 관례. `OR 1=1`만 강하게 봄 |
| `mysqldump`의 `/*!40101 SET ... */` | 기록 안 함 | 문장 맨 앞의 버전 주석은 정상 |
| 앱 주석 `SELECT ... -- report q1` | 기록 안 함 | `comment_trailing` 10점 |
| 다중 문장을 쓰는 앱 | 기록 안 함 | `stacked` 30점 단독, 세션 신호 아님 |
| mysql 클라이언트의 `select $$` | 무시 | 노이즈 목록 |
| 사용자가 입력한 문자열 안의 `' OR '1'='1` | 기록 안 함 | 따옴표 안은 문자열로 토큰화 |
