# MySQL SQL Injection 탐지 플러그인 (`sqli_detect`) 개발 계획

> 문서 상태: v1 (결정 사항 반영, 착수 전)
> 대상 서버: MySQL Community Server **8.4.13**, **9.7.4**, **26.10.0** / **Amazon Linux 2023** (x86_64)
> 플러그인 이름: `sqli_detect`
> 관련 프로젝트: [mysql-server-audit](https://github.com/bylee5/mysql-server-audit) (`server_audit`, 별도 저장소)

---

## 1. 배경 및 목표

### 1.1 배경
- MySQL Community에는 SQL Injection(SQLi) 공격을 서버 측에서 탐지하는 기능이 없다.
- 감사 플러그인 API(`MYSQL_AUDIT_PLUGIN`)를 쓰면 서버가 실행한 모든 쿼리의 원문, 사용자, 접속 호스트, 실행 결과 에러 코드를 받을 수 있다.
- 쿼리를 파라미터 바인딩 없이 문자열 연결로 만드는 애플리케이션은 SQLi에 취약하다. DB 서버에서 탐지하면 애플리케이션 종류와 관계없이 공격 시도를 한곳에서 볼 수 있다.

### 1.2 목표
1. Community 8.4.13 / 9.7.4 / 26.10.0에 `INSTALL PLUGIN` 또는 `--plugin-load-add`로 적재할 수 있는 **탐지 전용** 플러그인 개발
2. 쿼리 텍스트 규칙 + **실행 결과 에러 코드** + **세션 단위 상관분석**으로 SQLi 시도를 탐지
3. 탐지 결과를 JSON Lines 로그로 기록하여 수집기(Fluent Bit / CloudWatch Agent / Filebeat)와 바로 연동
4. 서비스 영향 최소화: 탐지는 백그라운드 스레드에서 수행, 쿼리 스레드는 복사만 한다. 목표: sysbench OLTP 기준 TPS 저하 **3% 이내**
5. 탐지 품질 목표: 공격 코퍼스 탐지율 **95% 이상**, 정상 코퍼스 및 sysbench 전체 실행에서 **오탐 0건**

### 1.3 비목표 (1차 범위 제외)
- **쿼리 차단(abort)**. 탐지만 한다. 오탐으로 서비스 쿼리가 실패하는 위험을 지지 않는다.
- AWS RDS / Aurora 적용. RDS는 사용자 플러그인 설치를 허용하지 않는다. (RDS용 오프라인 로그 분석기는 6단계 선택 과제)
- 바이너리 프로토콜(`COM_STMT_EXECUTE`) 검사. 바인딩된 파라미터는 구조적으로 injection이 불가능하고, 서버가 값을 채운 문장을 넘겨주므로 검사하면 오탐만 생긴다.
- 감사 로그 기능. `server_audit`가 담당한다. 두 플러그인은 함께 적재할 수 있다.

---

## 2. 설계 결정

| 결정 | 내용 | 이유 |
|---|---|---|
| `server_audit`과 분리 | 별도 플러그인, 별도 저장소 | RDS 호환 로그 포맷(10필드) 유지, 감사만 쓰는 사용자에게 탐지 비용을 지우지 않음, 탐지 규칙은 감사 기능보다 자주 바뀜, 탐지 엔진 장애가 감사에 영향을 주지 않음 |
| 이벤트 | `MYSQL_AUDIT_GENERAL_STATUS`, `MYSQL_AUDIT_GENERAL_ERROR` (실행 후) + `MYSQL_AUDIT_COMMAND_START/END` (패킷 경계) | 탐지 전용이라 실행 전(`QUERY_START`)일 필요가 없음. 에러 코드를 탐지 신호로 쓸 수 있음. `server_audit`에서 검증된 지점. COMMAND 클래스는 다중 문장 패킷 판별용 ([docs/PHASE0.md](docs/PHASE0.md) 9·10번) |
| 비동기 탐지 | 쿼리 스레드는 큐에 넣기만, 워커 스레드가 탐지 | 쿼리 지연 최소화. 큐가 가득 차면 버리고 카운트만 올린다(best-effort) |
| 탐지된 것만 기록 | 임계값 이상만 로그에 쓴다 | 모든 쿼리를 쓰는 감사 로그보다 디스크 I/O가 훨씬 적음 |
| 공통 코드 | `server_audit`의 `LogWriter`, `UserList`, 이스케이프·마스킹 함수를 복사(vendoring) | 별도 저장소라 직접 참조 불가. 출처 커밋을 기록하고 변경 사항을 추적한다 |

---

## 3. 아키텍처

```
[쿼리 스레드]  GENERAL_STATUS / GENERAL_ERROR
   ├─ 필터: sqli_detect_enabled, 사용자(incl/excl), 명령 종류(Query만), 무시 목록
   ├─ 레코드 복사: ts, user, host, ip, conn_id, db, retcode, query(최대 query_limit)
   └─ 큐에 넣기 ── 가득 차면 버리고 Sqli_detect_dropped 증가 (쿼리 스레드는 절대 대기하지 않음)
                         │
[탐지 워커 스레드]  큐에서 꺼냄
   ├─ 정규화 (주석·공백·대소문자, hex/CHAR() 디코딩)
   ├─ 토큰화 (문자열 리터럴 경계 추적)
   ├─ 규칙 평가 → 점수 합산
   ├─ 에러 코드 신호 반영
   ├─ 세션 상관분석 (같은 conn_id / user@host 의 최근 신호)
   └─ score >= threshold 이면 JSON 한 줄 생성 (쿼리는 마스킹·길이 제한)
                         │
[LogWriter (server_audit에서 복사)]  sqli_detect.log  (로테이션, 디스크 풀 처리)
```

### 3.1 명령 구분
- `general_command == "Query"`: 검사 대상 (텍스트 프로토콜, `COM_QUERY`)
- `"Execute"`, `"Prepare"` 등: 제외 (1.3 참고). 단, SQL 문 `PREPARE s FROM '...'`은 `Query`로 들어오며 검사 대상이다.
- 0단계에서 3개 버전 모두 확인했다 ([docs/PHASE0.md](docs/PHASE0.md)). SQL `EXECUTE s USING @a`는 `Query`로 들어오고 쿼리는 값이 채워진 실제 문장이다.
- 에러 메시지는 STATUS가 아니라 `GENERAL_ERROR` 이벤트의 `general_command` 필드에 있다. 메시지가 필요한 신호(1054 `order clause` 등)는 ERROR 이벤트에서 스레드별로 보관했다가 STATUS에서 쓴다.

### 3.1.1 다중 문장 패킷 (stacked query)
- 한 `COM_QUERY`에 문장이 여러 개면 STATUS가 문장마다 따로 오고, 텍스트에는 그 문장만 들어 있다. 문장별 텍스트만으로는 stacked query를 알 수 없다.
- `COMMAND_START(COM_QUERY)` ~ `COMMAND_END` 사이의 STATUS(`Query`) 수를 스레드별로 세어 2개 이상이면 `stacked` 신호를 붙인다.

### 3.1.2 한계
- 저장 프로시저 안의 문장은 GENERAL 이벤트가 없다(`CALL`만 보인다). 프로시저 안에서 `CONCAT`으로 만든 동적 SQL은 1차 범위에서 탐지하지 못한다. 필요하면 QUERY 클래스(`QUERY_NESTED_START`)를 검토한다.

### 3.2 무시 목록 (알려진 노이즈)
- `mysql` 8.4 / 9.7 / 26.10 클라이언트가 접속할 때마다 보내는 `select $$` (1064), `select @@version_comment limit 1`
- 운영 중 오탐이 확인된 문장은 `sqli_detect_disabled_rules`로 규칙 단위로 끈다.

---

## 4. 탐지 로직

### 4.1 쿼리 텍스트 규칙 (점수 합산)

| 그룹 | 예 |
|---|---|
| `tautology` | `OR 1=1`, `' OR 'a'='a`, `OR 1 LIKE 1`, `OR TRUE` |
| `union` | `UNION [ALL] SELECT`, `NULL,NULL,...` 반복 |
| `comment_trunc` | 문자열을 닫은 직후의 `--`, `#`, `/*`, 버전 주석 `/*!50000...*/` |
| `time_based` | `SLEEP()`, `BENCHMARK()` |
| `error_based` | `EXTRACTVALUE`, `UPDATEXML`, `EXP(~(...))`, `GTID_SUBSET` |
| `schema_probe` | `information_schema`, `mysql.user`, `@@version`, `DATABASE()`, `USER()` |
| `file_access` | `LOAD_FILE`, `INTO OUTFILE`, `INTO DUMPFILE` |
| `encoding` | 긴 hex 리터럴, `CHAR(..)` 연결, 마커 형태의 `CONCAT(0x..., ..., 0x...)` |
| `stacked` | 한 `COM_QUERY` 패킷 안의 두 번째 이후 문장 (3.1.1, 패킷 경계로 판별) |

- 규칙 하나만으로는 임계값을 넘지 않도록 점수를 배분한다. 예: `information_schema`는 정상 관리 쿼리에도 쓰이므로 단독으로는 낮은 점수.
- 정규식 대신 토큰 기반으로 평가하여 문자열 리터럴 안의 키워드(예: `WHERE memo = 'union select'`)는 무시한다.

### 4.2 에러 코드 신호

| 에러 | 의미 |
|---|---|
| 1064 `ER_PARSE_ERROR` | 따옴표를 깨뜨리는 시도 |
| 1222 `ER_WRONG_NUMBER_OF_COLUMNS_IN_SELECT` | UNION 컬럼 수 탐색 |
| 1054 `ER_BAD_FIELD_ERROR` (`order clause`) | `ORDER BY n` 컬럼 수 탐색 |
| 1105 XPATH 오류 | 에러 기반 데이터 추출 (메시지에 추출된 값이 들어 있음. 로그에 메시지를 남길 때 주의) |
| 1690 `ER_DATA_OUT_OF_RANGE` | `EXP(~...)` 류 에러 기반 추출 |

### 4.3 세션 상관분석
- conn_id 및 user@host 별로 최근 N초 동안의 신호 수를 링 버퍼로 유지한다.
- 짧은 시간에 신호가 반복되면 자동 스캐너(sqlmap 등) 패턴으로 보고 점수를 더한다.
- 메모리 상한을 둔다(추적 키 최대 개수, 오래된 키부터 제거).

### 4.4 libinjection 검토 (1단계 결과: 채택하지 않음)
- 같은 코퍼스로 비교했다 (`tests/eval/libinjection_compare.sh`, libinjection 4.0.3).
- 쿼리 전체를 넣으면 정상 쿼리의 **52.4%를 오탐**한다 (sysbench `SELECT c FROM sbtest1 WHERE id=1`도 탐지). `must` 탐지율도 91.6%로 엔진(100%)보다 낮다.
- libinjection은 입력값 하나를 검사하도록 설계되었고, 감사 플러그인은 쿼리 전체만 볼 수 있으므로 맞지 않는다.

---

## 5. 로그와 변수

### 5.1 로그 포맷 (JSON Lines)

```json
{"ts":"2026-12-04T10:12:20","serverhost":"db-01","user":"app","host":"","ip":"10.0.0.9","conn_id":23,"db":"shop","retcode":1222,"score":90,"rules":["union_select","union_padding","err_union_cols"],"query":"SELECT name FROM item WHERE id='1' UNION SELECT 1,2"}
```

- 필드 순서는 고정. `host`는 클라이언트가 보낸 호스트 이름(대개 빈 값), `ip`는 접속 IP. `rules`는 4.1·4.2의 규칙 이름.
- 쿼리는 `sqli_detect_query_limit` 바이트까지만 검사·기록하고, `server_audit`과 같은 방식으로 비밀번호를 마스킹한 뒤 JSON 이스케이프한다 (잘못된 UTF-8 바이트는 U+FFFD).
- 타임스탬프는 mysqld 로컬 시간대 (`server_audit`과 동일). UTC 옵션은 필요 시 추가.

### 5.2 시스템 변수

| 변수 | 기본값 | 동적 | 설명 |
|---|---|---|---|
| `sqli_detect_enabled` | `ON` | O | 탐지 켜기/끄기 |
| `sqli_detect_threshold` | `50` | O | 이 점수 이상만 기록 (1~100) |
| `sqli_detect_incl_users` | (빈 값) | O | 검사할 사용자. 지정하면 `excl_users`보다 우선 |
| `sqli_detect_excl_users` | (빈 값) | O | 제외할 사용자 (DBA, 배치 계정) |
| `sqli_detect_disabled_rules` | (빈 값) | O | 끌 규칙 또는 규칙 그룹 (쉼표 구분). 모르는 이름은 에러 로그에 경고 |
| `sqli_detect_query_limit` | `4096` | O | 검사·기록할 쿼리 최대 길이(바이트, 64~1M) |
| `sqli_detect_session_window` | `60` | O | 세션 상관분석 창(초) |
| `sqli_detect_session_burst` | `5` | O | 창 안에서 이 수만큼 신호가 쌓이면 `session_burst`. `0`이면 끔 |
| `sqli_detect_file_path` | `sqli_detect.log` | O | 로그 파일 경로 (상대 경로는 datadir 기준) |
| `sqli_detect_file_rotate_size` | `10000000` | O | 로테이션 크기 |
| `sqli_detect_file_rotations` | `9` | O | 보관 파일 개수 |
| `sqli_detect_file_rotate_now` | `OFF` | O | `ON`이면 즉시 로테이션 |
| `sqli_detect_queue_size` | `16777216` | X | 탐지 큐 상한(바이트). 넘으면 버리고 `Sqli_detect_dropped` 증가 |
| `sqli_detect_file_mode` | `0640` | X | 로그 파일 권한 (8진수) |

### 5.3 상태 변수

| 변수 | 설명 |
|---|---|
| `Sqli_detect_inspected` | 검사한 쿼리 수 |
| `Sqli_detect_detections` | 탐지(기록)한 수 |
| `Sqli_detect_dropped` | 큐가 가득 차서 검사하지 못한 수 |
| `Sqli_detect_writes_failed` | 로그 쓰기 실패 수 |
| `Sqli_detect_current_log` | 현재 로그 파일 경로 |
| `Sqli_detect_last_error` | 마지막 오류 메시지 |

---

## 6. 저장소 구성

```
sqlinjection/
├─ PLAN.md, README.md, LICENSE (GPLv2)
├─ src/sqli_detect/                # <mysql-source>/plugin/sqli_detect 로 마운트
│  ├─ CMakeLists.txt               # SQLI_DETECT_SANITIZE 옵션 포함
│  ├─ sqli_detect.cc               # 진입점, 변수, 이벤트 처리 (세션 스레드는 복사만)
│  ├─ detect_queue.{h,cc}          # 세션 → 워커 큐 (바이트 상한, 가득 차면 버림)
│  ├─ processor.{h,cc}             # 워커: 엔진 + 세션 상관분석 + JSON 기록
│  ├─ engine/                      # MySQL 의존 없음
│  │  ├─ tokenizer.{h,cc}          # 정규화 포함
│  │  ├─ detector.{h,cc}           # 규칙 45개 + 점수
│  │  └─ session_tracker.{h,cc}
│  └─ common/                      # server_audit에서 복사 (VENDORED.md)
│     ├─ audit_log_writer.{h,cc}
│     └─ vendor_format.{h,cc}      # UserList, 마스킹
├─ src/sqli_scan/sqli_scan.cc      # 6단계: RDS 감사 로그 오프라인 분석 CLI
├─ docker/                         # build(AL2023 + MySQL 소스), client(sd_client), sysbench
├─ scripts/                        # build.sh, sanitize.sh, release.sh
├─ docs/                           # PHASE0, TUNING(규칙표), RESULTS, sqlmap 결과
└─ tests/
   ├─ unit/                        # 엔진·큐·processor 단위 테스트, --corpus, --explain, --bench
   ├─ corpus/                      # 공격·정상 코퍼스 생성(gen_corpus.py), 에러 코드 주석(annotate.sh)
   ├─ eval/                        # libinjection 비교
   ├─ probe/                       # 0단계 감사 이벤트 조사 플러그인
   ├─ client/                      # sd_client (다중 문장, 바이너리 프로토콜)
   ├─ integration/                 # features.sh, sanitize.sh
   ├─ sqlmap/                      # 취약 앱 + sqlmap (internal 네트워크)
   ├─ perf/                        # sysbench, 큐 포화
   └─ scan/                        # sqli_scan 검증
```

### 6.1 vendoring 규칙
- 출처: `bylee5/mysql-server-audit` 커밋 `7fc8872` (2026-12-04)
- 복사한 파일의 변경은 최소화하고, 변경하면 `VENDORED.md`에 기록한다.
- `server_audit` 쪽에서 버그가 고쳐지면 `VENDORED.md`를 보고 반영 여부를 판단한다.
- 이름 충돌 방지: 두 플러그인이 같은 mysqld에 적재되므로 복사한 코드는 `sqli_detect` 네임스페이스로 감싼다.

---

## 7. 빌드

- `server_audit`과 같은 방식: AL2023 Docker 이미지에 해당 버전 MySQL 소스를 받아 한 번 configure해 두고, 이후에는 플러그인 타깃만 컴파일한다.
- `MYSQL_VERSION=8.4.13|9.7.4|26.10.0 bash scripts/build.sh` → `out/mysql-<버전>/sqli_detect.so`
- 플러그인은 서버와 같은 버전의 소스로 빌드해야 한다.
- 엔진 단위 테스트는 같은 컨테이너에서 g++로 빌드·실행한다.

---

## 8. 테스트 (모두 Docker)

| 종류 | 내용 | 통과 기준 |
|---|---|---|
| 엔진 단위 테스트 | 정규화·토큰화·규칙별 테스트, 코퍼스 탐지율/오탐율 리포트 | 탐지율 ≥ 95%, 정상 코퍼스 오탐 0건 |
| 통합 테스트 | MySQL 컨테이너에 플러그인 적재, 변수 동적 변경, 로그 내용, 로테이션, 사용자 필터, 무시 목록, 바이너리 프로토콜 제외 | 전체 통과 |
| sqlmap 시나리오 | 외부와 차단된 Docker 내부 네트워크에서 sqlmap → 취약 웹앱 → MySQL. 기법(`B/E/U/S/T/Q`)별, `--tamper` 조합별로 실행 | 기법별 탐지 확인, 결과표 작성 |
| 오탐 | sysbench OLTP 전체 실행, `server_audit` 테스트 시나리오 재사용 | 탐지 0건 |
| 성능 | sysbench, 플러그인 없음 / 적재(OFF) / 적재(ON) 비교 | TPS 저하 ≤ 3% |
| 큐 포화 | 큐를 작게 하고 고부하 | 쿼리 지연 없음, `dropped` 집계 정확 |
| sanitizer | ASAN+UBSAN, TSAN 빌드로 단위·통합·동시 부하 | 플러그인 관련 보고 0건 |
| 버전 | 8.4.13 / 9.7.4 / 26.10.0 | 모두 통과 |

### 8.1 코퍼스
- 공격: 공개 SQLi 페이로드 목록 + sqlmap 시나리오에서 수집한 실제 쿼리. 기법 라벨을 붙인다.
- 정상: sysbench 쿼리, ORM 스타일 쿼리, 주석·따옴표·`information_schema`가 들어간 정상 관리 쿼리, `mysql` 클라이언트 자동 쿼리.
- 코퍼스 출처와 라이선스를 `tests/corpus/README.md`에 기록한다.

### 8.2 테스트 환경 주의
- 취약 웹앱과 sqlmap은 `internal: true` Docker 네트워크에서만 실행하고, 포트를 호스트에 공개하지 않는다.
- sqlmap은 이 테스트 환경 외의 시스템에 사용하지 않는다.

---

## 9. 단계

| 단계 | 작업 | 완료 기준 |
|---|---|---|
| 0 | 저장소 골격, Docker 빌드 환경, 빈 플러그인 적재 확인. 8.4.7에서 `general_command` 값과 에러 시 쿼리 텍스트 확인 | 3개 버전에서 `INSTALL PLUGIN` 성공, 확인 결과 기록 |
| 1 | 탐지 엔진 (정규화, 토큰화, 규칙, 점수) + 코퍼스 + 단위 테스트. libinjection 비교 | 탐지율·오탐 기준 충족, threshold 기본값 결정 |
| 2 | 플러그인: 큐, 워커, `LogWriter` 연동, 시스템·상태 변수 | 통합 테스트 통과 |
| 3 | 에러 코드 신호, 세션 상관분석, sqlmap 시나리오 | 기법별 탐지 결과표 |
| 4 | 성능, 큐 포화, sanitizer, 3개 버전 검증 | 8장 기준 충족 |
| 5 | 문서 (README, 설치, 운영 가이드, 오탐 튜닝 가이드), 릴리스 0.1.0 | 릴리스 산출물 |
| 6 | (선택) 같은 엔진으로 RDS 감사 로그(`MARIADB_AUDIT_PLUGIN` 포맷) 오프라인 분석 CLI | RDS 로그 샘플 분석 |

---

## 10. 위험과 대응

| 위험 | 대응 |
|---|---|
| 플러그인 버그로 mysqld 장애 | 쿼리 스레드 작업 최소화, 예외를 밖으로 던지지 않음, sanitizer 검증, 운영은 테스트 인스턴스 검증 후 적용 |
| 오탐이 많아 로그가 무시됨 | 정상 코퍼스와 sysbench 오탐 0건 기준, 규칙 단위 끄기, 단독 규칙으로는 임계값을 넘지 않게 점수 배분 |
| 우회 기법에 의한 탐지 누락 | 정규화 단계 강화, sqlmap `--tamper` 시나리오로 측정, 에러 코드·세션 신호로 보완 |
| 탐지 워커가 부하를 못 따라감 | 큐 포화 시 버림 + 집계, 워커 처리량 측정, 필요 시 워커 수를 늘림 |
| 로그에 민감정보 노출 | 비밀번호 마스킹, 로그 파일 권한 0640, 쿼리 길이 제한 |
| vendoring 코드와 원본의 차이 | `VENDORED.md`에 출처 커밋과 변경 기록 |

---

## 11. 진행 상황

- 2026-12-04: 계획 수립. 결정 사항: 탐지 전용, 이름 `sqli_detect`, 별도 저장소, AL2023 빌드, Docker 테스트.
- 2026-12-07: **6단계(선택) 완료**: `src/sqli_scan/` — RDS/MariaDB 감사 로그(`MARIADB_AUDIT_PLUGIN`, `server_audit` 포맷)를 같은 엔진으로 분석하는 CLI. 서버별 세션 상관분석, 사용자 필터, 규칙 끄기, `--summary`. `tests/scan/run.sh` 11/11: 정상 코퍼스 탐지 0, sqlmap 주입 문장 94.6%(감사 로그에 에러 메시지와 다중 문장 정보가 없어 플러그인보다 낮음)
- 2026-12-07: **5단계 완료**: README(동작 방식, 로그, 설치, 설정, 운영, 한계, 오프라인 분석), [docs/TUNING.md](docs/TUNING.md)(규칙 45개 표, 오탐 대응 순서), [docs/RESULTS.md](docs/RESULTS.md)(검증 결과 전체), `scripts/release.sh`(버전별 tar.gz + SHA256SUMS), 로컬 태그 `v0.1.0`
- 2026-12-07: **4단계 완료** ([docs/RESULTS.md](docs/RESULTS.md))
  - sysbench(4 vCPU, tmpfs, 텍스트 프로토콜, 중앙값): 정상 상태 손실 point select 4~5%, read/write 2~4%. **목표 3%는 이 최악 조건에서 약간 초과**(테스트 PC 측정 흔들림 ±3%). 바이너리 프로토콜 앱은 검사 대상이 아니라 비용이 거의 없다
  - 개선: 워커를 문장마다 깨우지 않고 10 ms 주기 묶음 처리(큐 1/4 이상이면 즉시), 현재 DB를 연결 단위로 캐시(`COM_INIT_DB`, `COM_CHANGE_USER`, `COM_RESET_CONNECTION`, `USE` 뒤에 다시 조회). 통합 테스트에 DB 추적 2건 추가(62건)
  - 큐 포화(`tests/perf/saturation.sh`): 로그가 막혀도 TPS 유지(78.7k → 77.5k), 못 본 문장은 `Sqli_detect_dropped`로 집계. 7/7
  - sanitizer: ASAN+UBSAN, TSAN 모두 단위 131, 통합 62/62, 60초 동시 부하(변수 계속 변경), 정상 종료, 플러그인 관련 보고 0
  - 측정 주의: Docker Desktop VM이 가끔 통째로 멈춰 한 회차의 p99가 65 ms로 튄다. 평균 대신 중앙값을 쓴다
- 2026-12-04: **3단계 완료** ([docs/sqlmap-mysql-8.4.7.md](docs/sqlmap-mysql-8.4.7.md))
  - `tests/sqlmap/`: 일부러 취약하게 만든 앱(숫자·문자열·LIKE·blind·ORDER BY·다중 문장 6개 엔드포인트)과 sqlmap 1.10.12. 세 컨테이너는 `--internal` 네트워크에만 붙고 포트를 열지 않는다
  - 18개 시나리오(기법별, level 5, 덤프, tamper 5종, `--hex`)에서 sqlmap은 모두 주입에 성공했고, 플러그인은 서로 다른 주입 문장 1123개 중 **1081개(96.3%)**를 기록했다. 시나리오마다 처음 수 초 안에 기록이 시작된다. 주입 전 정상 요청 50건 탐지 0건, 버림 0건
  - 첫 실행(82.5%)에서 찾은 누락을 규칙 3개로 보완: `fingerprint`(DBMS 식별 탐침), `sqlmap_marker`(`0x71...71` 결과 표지), `paren_unbalanced`. 괄호로 감싼 상수 비교(`AND (4257)=4257`)도 `literal_compare`로 처리. 코퍼스 결과는 그대로(must 100%, 오탐 0)
  - 남은 누락: 각 실행 첫 휴리스틱 탐침 1~2개(점수 45, 세션 신호가 쌓이기 전), `AURORA_VERSION()`, `CONVERT(n USING ..)`, 문자열 리터럴 안에 갇혀 실제로는 주입되지 않은 페이로드
- 2026-12-04: **2단계 완료** (플러그인 0.1.0)
  - 세션 스레드는 복사만 하고 큐(`detect_queue`)에 넣는다. 워커 1개가 엔진 실행, 세션 상관분석, JSON 기록(`processor`)
  - `LogWriter` vendoring (`common/`, `VENDORED.md`), 시스템 변수 14개, 상태 변수 6개 (5장)
  - 통합 테스트 `tests/integration/features.sh`: 3개 버전 모두 60/60. 단위 테스트 121개 (JSON 이스케이프, 마스킹, 큐, processor 포함)
  - 발견·수정: `stacked` 규칙 단독(정상 다중 문장 패킷)이 세션 신호로 세어져 다중 문장을 쓰는 앱이 `session_burst`로 오탐될 수 있었다. 세션 신호 점수에서 `stacked`를 뺀다
  - 비밀번호 문장(`CREATE USER ... IDENTIFIED BY`)은 서버가 다시 쓴 문장을 넘겨주므로 주석 속 공격 문자열로 탐지되지 않았고, 평문 비밀번호가 로그에 남지 않음을 확인
- 2026-12-04: **1단계 완료**
  - 탐지 엔진 `src/sqli_detect/engine/`: `tokenizer` (정규화 포함: 버전 주석은 코드로, 대소문자 무시, 주석 정보 수집), `detector` (규칙 42개, 3단계에서 45개 + 점수 합산, 계획의 rules/scorer), `session_tracker`
  - 코퍼스 `tests/corpus/`: 공격 368건(취약 쿼리 템플릿 × 페이로드), 정상 932건(sysbench, ORM, 앱, 관리, 덤프, 분석). MySQL 8.4.7에서 실제로 실행해 에러 코드와 메시지를 붙였다 (`annotate.sh`)
  - 결과: `must` 321/321 (100%), 정상 오탐 0/932, `weak`(단독 탐침) 6/47 (세션 상관분석 대상). 기본 임계값 50
  - 주의: 코퍼스와 규칙을 함께 만들었으므로 이 수치는 낙관적이다. 독립 검증은 3단계 sqlmap 시나리오
  - libinjection: 채택하지 않음 (4.4)
- 2026-12-04: **0단계 완료** ([docs/PHASE0.md](docs/PHASE0.md))
  - 저장소 골격, AL2023 빌드 이미지(`sqli-detect-build:<버전>`), `scripts/build.sh`
  - 골격 플러그인 0.0.1: `sqli_detect_enabled`, `Sqli_detect_inspected`. 3개 버전에서 `--plugin-load-add`, `UNINSTALL`/`INSTALL PLUGIN` 확인 (`tests/probe/run.sh` 8/8)
  - 조사 도구: `sqli_probe` 플러그인, `sd_client` (다중 문장, 바이너리 프로토콜)
  - 3개 버전의 이벤트가 같음. 설계 반영: COMMAND 클래스로 다중 문장 판별(3.1.1), 에러 메시지는 ERROR 이벤트에서 보관(3.1), 저장 프로시저 내부 문장은 1차 범위 밖(3.1.2)
  - 빌드 이미지는 한 번에 한 버전씩 만든다 (동시에 만들다가 Docker VM 6GB가 재시작됨)
