# 0단계 조사 결과: 감사 플러그인이 받는 이벤트

> 조사일: 2026-12-04
> 대상: MySQL Community 8.4.7 / 9.7.4 / 26.10.0 (공식 Docker 이미지)
> 도구: `tests/probe/sqli_probe.cc` (GENERAL, COMMAND 클래스 이벤트를 모두 기록), `tests/client/sd_client.c` (다중 문장, 바이너리 프로토콜)
> 재현: `MYSQL_VERSION=<버전> bash tests/probe/run.sh` → `out/probe/mysql-<버전>.log`

## 요약

| # | 확인 항목 | 결과 | 설계 영향 |
|---|---|---|---|
| 1 | 플러그인 적재 | 3개 버전 모두 `--plugin-load-add`, `UNINSTALL`/`INSTALL PLUGIN` 정상 | 없음 |
| 2 | 버전 간 차이 | `plugin_audit.h`의 `mysql_event_general`이 3개 버전에서 같음(API `0x0401`). 시나리오 이벤트 678줄(GENERAL + COMMAND)이 스레드 ID를 빼면 3개 버전에서 같음 | 코드 하나로 3개 버전 지원 |
| 3 | 텍스트 프로토콜 | `GENERAL_STATUS`의 `general_command = "Query"`. 쿼리 원문, 에러 코드, `general_sql_command`(예: `select`, 구문 오류는 `error`)가 들어 있음 | 계획대로 STATUS에서 검사 |
| 4 | 에러 메시지 | STATUS에는 에러 코드만 있음. **메시지는 `GENERAL_ERROR` 이벤트의 `general_command` 필드**에 들어 있음 | `1054 ... in 'order clause'`처럼 메시지로 구분하는 신호는 ERROR 이벤트에서 스레드별로 보관했다가 STATUS에서 사용 |
| 5 | 바이너리 프로토콜 | `COM_STMT_EXECUTE`는 `general_command = "Execute"`. 서버가 파라미터를 이스케이프한 리터럴로 채운 문장을 넘김. 예: `id='1\' OR \'1\'=\'1'` | 계획대로 제외. 검사하면 오탐 |
| 6 | 실패한 `COM_STMT_PREPARE` | STATUS(`Prepare`)의 쿼리는 비어 있고, ERROR 이벤트에 원문(`SELEC ?`)이 있음 | 제외 (파라미터 자리에는 주입 불가) |
| 7 | SQL `PREPARE`/`EXECUTE` | `PREPARE s FROM ...` (서버가 원문을 가림). `EXECUTE s USING @a`는 `general_command = "Query"`, 쿼리는 **값이 채워진 실제 문장** | `EXECUTE`는 검사 대상이 됨. 사용자 변수 값은 서버 안에서 채워진 것이므로 오탐 가능성을 1단계 코퍼스에서 확인 |
| 8 | 저장 프로시저 | `CALL shop.p()`만 오고 **프로시저 안의 문장은 GENERAL 이벤트가 없음** | 한계: 프로시저 안에서 `CONCAT`으로 만든 동적 SQL은 볼 수 없음. 필요하면 QUERY 클래스(`QUERY_NESTED_START`)를 검토 |
| 9 | **다중 문장** (`CLIENT_MULTI_STATEMENTS`) | 한 패킷의 문장마다 STATUS가 따로 오고, 텍스트는 **그 문장만** 들어 있음. 구문 오류가 나면 그 지점부터 나머지 전체(`SELEC 2; SELECT 3`) | 문장별 텍스트만으로는 stacked query를 알 수 없음 → 아래 10번으로 해결 |
| 10 | 패킷 경계 | COMMAND 클래스의 `CMD_START(COM_QUERY=3)` ~ `CMD_END` 사이에 STATUS(`Query`)가 2개 이상이면 다중 문장 패킷. `CMD_END`의 `status`에 마지막 에러 코드 | stacked query 신호: COMMAND 클래스도 구독하고 스레드별로 패킷당 문장 수를 센다 |
| 11 | 주석 | `/* */`, `-- `, `#` 주석이 원문 그대로 전달됨 (`mysql` CLI는 `--comments`를 줘야 주석을 보냄) | 주석 기반 규칙 사용 가능 |
| 12 | 긴 쿼리 | 5,009바이트 쿼리가 잘리지 않고 그대로 전달됨 | 길이 제한은 플러그인에서 (`sqli_detect_query_limit`) |
| 13 | 멀티바이트 | 한글 리터럴이 그대로 전달됨 | 토크나이저는 바이트 단위로 안전하게 처리 |
| 14 | 사용자 | `general_user`는 `app[app] @  [127.0.0.1]` 형식, `general_ip`는 별도 | `server_audit`의 `user_from_general_user` 재사용 |

## 에러 코드 신호 (실측)

| 시나리오 | 쿼리 | 에러 | ERROR 이벤트 메시지 |
|---|---|---|---|
| 따옴표 깨짐 | `... WHERE id='1''` | 1064 | `You have an error in your SQL syntax; ...` |
| UNION 컬럼 수 탐색 | `... UNION SELECT 1,2` | 1222 | `The used SELECT statements have a different number of columns` |
| ORDER BY 컬럼 수 탐색 | `... ORDER BY 5` | 1054 | `Unknown column '5' in 'order clause'` |
| 에러 기반 추출 | `EXTRACTVALUE(1, CONCAT(0x7e, VERSION()))` | 1105 | `XPATH syntax error: '~8.4.7'` (**추출된 값이 메시지에 들어 있음**) |
| 에러 기반 추출 | `EXP(~(SELECT * FROM (SELECT USER()) x))` | 1690 | `DOUBLE value is out of range in 'exp(~((select ...` |
| 비교용 일반 오류 | `SELECT * FROM shop.nope` | 1146 | `Table 'shop.nope' doesn't exist` |

## 알려진 노이즈

- `mysql` 8.4 / 9.7 / 26.10 클라이언트는 접속할 때마다 `select @@version_comment limit 1`과 **`select $$` (1064)** 를 보낸다. 1064 신호에서 제외해야 한다.
- 공식 이미지의 초기화 과정(타임존 적재 등)에서 쿼리 수만 건이 실행된다 (probe 로그 약 27,000줄). 사용자 `root`, 접속 정보가 비어 있는 내부 실행이다.

## 조사 중 겪은 문제

- **첫 실행에서 mysqld 컨테이너가 종료됨.** 원인은 플러그인이 아니라 **Docker Desktop VM(메모리 6GB) 재시작**이었다. 같은 시각에 9.7.4·26.10.0 빌드 이미지의 `make -j16`이 함께 돌았고, 26.10.0 빌드도 `error reading from server: EOF`로 끊겼다. VM 가동 시간으로 재시작 시각(02:07:34 UTC)을 확인했다. 그 뒤 단독 실행, 빌드 부하 동시 실행에서 모두 재현되지 않았다.
  → 빌드 이미지는 **한 번에 한 버전씩** 만든다.
- `pipefail`에서 `docker logs | grep -q`는 SIGPIPE로 실패한다 → 로그를 변수에 담아 검사.
- 플러그인의 INFO 메시지는 기본 `log_error_verbosity=2`에서 기록되지 않는다 → 테스트는 `--log-error-verbosity=3`.
