# sqli_detect for MySQL Community 8.4 / 9.7 / 26.10

MySQL Community Server용 SQL Injection **탐지** 플러그인입니다. 감사 플러그인 API로 서버가 실행한 쿼리와 그 결과(에러 코드)를 받아 SQL Injection 시도로 보이는 쿼리를 JSON 로그로 남깁니다. **쿼리를 차단하거나 바꾸지 않습니다.**

- 대상: MySQL Community **8.4.13**, **9.7.4**, **26.10.0** / Amazon Linux 2023 (x86_64). 서버 버전마다 따로 빌드합니다
- 버전: 0.1.0
- 라이선스: GPLv2 ([LICENSE](LICENSE))
- 설계와 진행 기록: [PLAN.md](PLAN.md), 규칙과 오탐 튜닝: [docs/TUNING.md](docs/TUNING.md), 검증 결과: [docs/RESULTS.md](docs/RESULTS.md)

## 동작 방식

```
세션 스레드 ── 쿼리 종료(GENERAL_STATUS) ──> 복사해서 큐에 넣기만 함 (가득 차면 버리고 집계)
                                                  │
                                    탐지 워커 1개: 토큰화 → 규칙 점수 → 세션 상관분석
                                                  │ 점수 >= threshold
                                                  ▼
                                         sqli_detect.log (JSON Lines)
```

- 텍스트 프로토콜 쿼리(`COM_QUERY`)만 검사합니다. Prepared statement의 바인드 값(`COM_STMT_EXECUTE`)은 주입될 수 없으므로 보지 않습니다.
- 다중 문장 패킷의 두 번째 이후 문장에는 `stacked` 신호가 붙습니다.
- 저장 프로시저 안에서 실행되는 문장은 감사 이벤트가 없어 보지 않습니다. `CALL`을 만드는 쿼리 자체는 검사합니다.
- 서버가 돌려준 에러 코드와 메시지(UNION 열 수 불일치, ORDER BY 열 초과, XPATH 오류 등)를 함께 봅니다.
- 같은 `user@ip`에서 짧은 시간에 약한 신호가 반복되면(자동 스캐너) 점수를 더합니다.

## 로그

기본 경로는 datadir의 `sqli_detect.log`, 권한 `0640`, 크기 기준 로테이션입니다. 한 줄이 탐지 하나입니다.

```json
{"ts":"2026-12-04T10:12:20","serverhost":"db-01","user":"app","host":"","ip":"10.0.0.9","conn_id":23,"db":"shop","retcode":1222,"score":90,"rules":["union_select","union_padding","err_union_cols"],"query":"SELECT name FROM item WHERE id=1 UNION SELECT 1,2"}
```

| 필드 | 내용 |
|---|---|
| `ts` | mysqld 로컬 시간 |
| `serverhost` | 서버 호스트 이름 |
| `user`, `host`, `ip` | 접속 계정, 클라이언트 호스트 이름(대개 빈 값), 접속 IP |
| `conn_id` | 연결 ID (`SHOW PROCESSLIST`의 Id) |
| `db` | 현재 데이터베이스 |
| `retcode` | 쿼리의 에러 코드 (0: 성공) |
| `score`, `rules` | 점수(최대 100)와 맞은 규칙 ([docs/TUNING.md](docs/TUNING.md)) |
| `query` | 쿼리 (`query_limit` 바이트까지, 비밀번호 마스킹) |

에러 기반 공격의 쿼리 결과(에러 메시지에 실린 데이터)는 로그에 남기지 않습니다.

## 내려받기

빌드된 파일은 [Releases](https://github.com/bylee5/mysql-sqli-detect/releases/latest)에 있습니다. 운영 서버와 **정확히 같은 버전**의 파일을 받으세요(Amazon Linux 2023 x86_64).

| 서버 | 0.1.0 |
|---|---|
| MySQL 8.4.13 | [sqli_detect-0.1.0-mysql-8.4.13-al2023-x86_64.tar.gz](https://github.com/bylee5/mysql-sqli-detect/releases/download/v0.1.0/sqli_detect-0.1.0-mysql-8.4.13-al2023-x86_64.tar.gz) |
| MySQL 9.7.4 | [sqli_detect-0.1.0-mysql-9.7.4-al2023-x86_64.tar.gz](https://github.com/bylee5/mysql-sqli-detect/releases/download/v0.1.0/sqli_detect-0.1.0-mysql-9.7.4-al2023-x86_64.tar.gz) |
| MySQL 26.10.0 | [sqli_detect-0.1.0-mysql-26.10.0-al2023-x86_64.tar.gz](https://github.com/bylee5/mysql-sqli-detect/releases/download/v0.1.0/sqli_detect-0.1.0-mysql-26.10.0-al2023-x86_64.tar.gz) |

체크섬: [SHA256SUMS](https://github.com/bylee5/mysql-sqli-detect/releases/download/v0.1.0/SHA256SUMS). 압축 파일에는 `sqli_detect.so`, `sqli_scan`, 문서가 들어 있습니다.

```bash
V=8.4.13
curl -fLO https://github.com/bylee5/mysql-sqli-detect/releases/download/v0.1.0/sqli_detect-0.1.0-mysql-$V-al2023-x86_64.tar.gz
curl -fLO https://github.com/bylee5/mysql-sqli-detect/releases/download/v0.1.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf sqli_detect-0.1.0-mysql-$V-al2023-x86_64.tar.gz
cp sqli_detect-0.1.0-mysql-$V-al2023-x86_64/sqli_detect.so "$(mysql -N -e 'SELECT @@plugin_dir')"
```

다른 서버 버전이 필요하면 아래처럼 직접 빌드합니다.

## 빌드

Docker만 있으면 됩니다. Windows에서는 Git Bash에서 실행합니다.

```bash
bash scripts/build.sh                         # MySQL 8.4.13용 → out/mysql-8.4.13/sqli_detect.so
MYSQL_VERSION=9.7.4 bash scripts/build.sh     # MySQL 9.7.4용
MYSQL_VERSION=26.10.0 bash scripts/build.sh   # MySQL 26.10.0용
```

- 버전마다 처음 실행할 때 Amazon Linux 2023 이미지에 MySQL 소스를 받아 configure합니다(수십 분). 그 뒤로는 플러그인만 다시 컴파일합니다.
- **플러그인은 서버와 같은 버전의 소스로 빌드해야 합니다.**
- 빌드 이미지는 한 번에 한 버전씩 만드세요. 동시에 만들면 Docker VM 메모리가 부족할 수 있습니다.
- 빌드할 때 단위 테스트도 함께 실행됩니다.

## 설치

```bash
cp out/mysql-8.4.13/sqli_detect.so "$(mysql -N -e 'SELECT @@plugin_dir')"
```

`my.cnf`:

```ini
[mysqld]
plugin-load-add = sqli_detect.so
# 선택
loose-sqli-detect-excl-users = dba,monitor
```

또는 실행 중에:

```sql
INSTALL PLUGIN sqli_detect SONAME 'sqli_detect.so';
SHOW GLOBAL STATUS LIKE 'Sqli_detect%';
```

에러 로그에 `sqli_detect plugin 0.1.0 initialized`가 남습니다. 제거는 `UNINSTALL PLUGIN sqli_detect;`입니다.

- RDS/Aurora MySQL에는 사용자 플러그인을 설치할 수 없습니다. 자체 운영(EC2, 온프레미스) MySQL Community용입니다.
- `server_audit`과 같은 서버에 함께 올릴 수 있습니다(코드 공유 부분은 네임스페이스가 다릅니다).

## 설정

| 변수 | 기본값 | 동적 | 설명 |
|---|---|---|---|
| `sqli_detect_enabled` | `ON` | O | 검사 켜기/끄기 |
| `sqli_detect_threshold` | `50` | O | 이 점수 이상만 기록 (1~100) |
| `sqli_detect_incl_users` | (빈 값) | O | 검사할 계정 (쉼표 구분). 지정하면 `excl_users`보다 우선 |
| `sqli_detect_excl_users` | (빈 값) | O | 제외할 계정 |
| `sqli_detect_disabled_rules` | (빈 값) | O | 끌 규칙 또는 그룹 (쉼표 구분) |
| `sqli_detect_query_limit` | `4096` | O | 검사·기록할 쿼리 최대 바이트 (64~1M) |
| `sqli_detect_session_window` | `60` | O | 세션 상관분석 창(초) |
| `sqli_detect_session_burst` | `5` | O | 창 안의 신호 수 기준. `0`이면 끔 |
| `sqli_detect_file_path` | `sqli_detect.log` | O | 로그 경로 (상대 경로는 datadir 기준, 디렉터리면 그 안에 `sqli_detect.log`) |
| `sqli_detect_file_rotate_size` | `10000000` | O | 로테이션 크기(바이트) |
| `sqli_detect_file_rotations` | `9` | O | 보관할 이전 파일 수 (`.1` ~ `.9`) |
| `sqli_detect_file_rotate_now` | `OFF` | O | `ON`이면 즉시 로테이션 |
| `sqli_detect_queue_size` | `16777216` | X | 탐지 큐 상한(바이트, 1 MiB~1 GiB) |
| `sqli_detect_file_mode` | `0640` | X | 로그 파일 권한 |

| 상태 변수 | 설명 |
|---|---|
| `Sqli_detect_inspected` | 큐에 넣은(검사 대상) 쿼리 수 |
| `Sqli_detect_detections` | 기록한 탐지 수 |
| `Sqli_detect_dropped` | 큐가 가득 차서 검사하지 못한 쿼리 수 |
| `Sqli_detect_writes_failed` | 로그 쓰기 실패 수 |
| `Sqli_detect_current_log` | 현재 로그 파일 |
| `Sqli_detect_last_error` | 마지막 오류 메시지 |

## 운영

- **모니터링**: `Sqli_detect_dropped`와 `Sqli_detect_writes_failed`가 늘면 검사 누락입니다. 디스크 상태와 로그 경로를 확인하고, 필요하면 `queue_size`를 늘립니다(재시작 필요).
- **수집**: JSON Lines이므로 Fluent Bit, Filebeat, CloudWatch Agent로 그대로 보낼 수 있습니다. 로테이션은 `name` → `name.1` 이름 바꾸기 방식입니다.
- **경보 기준 예**: `score >= 80`, 또는 같은 `ip`에서 5분에 10건 이상, 또는 `rules`에 `session_burst`, `file_write`, `stacked`가 있을 때.
- **로그 권한**: 쿼리 원문(마스킹 후)이 남습니다. 파일 권한과 수집 경로의 접근 권한을 감사 로그와 같은 수준으로 관리하세요.
- **성능**: 세션 스레드는 쿼리를 복사해 큐에 넣기만 합니다. 측정 결과는 [docs/RESULTS.md](docs/RESULTS.md).
- **오탐**: [docs/TUNING.md](docs/TUNING.md)

## 오프라인 분석: sqli_scan (RDS 감사 로그)

RDS/Aurora MySQL처럼 플러그인을 올릴 수 없는 서버는 감사 로그(`MARIADB_AUDIT_PLUGIN`, `server_audit`과 같은 포맷)를 같은 엔진으로 분석할 수 있습니다. 출력은 플러그인과 같은 JSON Lines입니다.

```bash
bash scripts/build.sh            # out/mysql-8.4.13/sqli_scan 도 만들어짐 (AL2023용 실행 파일)
sqli_scan --summary audit/server_audit.log* > detections.jsonl
aws rds download-db-log-file-portion --db-instance-identifier mydb \
  --log-file-name audit/server_audit.log --starting-token 0 --output text | sqli_scan
```

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `--threshold N` | 50 | 기록할 최소 점수 |
| `--disabled-rules LIST` | | 끌 규칙·그룹 |
| `--session-window S` / `--session-burst N` | 60 / 5 | 세션 상관분석 (`user@host`, 서버별) |
| `--incl-users LIST` / `--excl-users LIST` | | 사용자 필터 |
| `--summary` | | 규칙별·사용자별 건수를 stderr로 |

- `operation`이 `QUERY`로 시작하는 줄만 봅니다. 감사 로그에 `QUERY` 이벤트가 켜져 있어야 합니다(`server_audit_events`에 `QUERY`).
- 감사 로그에는 에러 메시지와 다중 문장 여부가 없어 플러그인보다 조금 덜 잡습니다(sqlmap 문장 기준 94.6%, 플러그인 96.3%).
- 시간 필드는 서버 로컬 시간이므로 서버와 같은 `TZ`로 실행하면 출력 시각이 같습니다.

## 한계

- 탐지 전용입니다. 차단하지 않으며, 탐지는 쿼리가 실행된 뒤에 일어납니다.
- 쿼리 텍스트와 에러 코드만 봅니다. 주입이 정상 쿼리와 같은 모양이면(예: `id=2` 대신 `id=3`) 구분할 수 없습니다.
- 바이너리 프로토콜, 저장 프로시저 내부 문장, `query_limit` 뒤의 쿼리 부분은 보지 않습니다.
- 우회 기법(인코딩, 주석, 대소문자)은 토큰화로 상당 부분 정규화하지만 모든 변형을 보장하지 않습니다. sqlmap 결과는 [docs/RESULTS.md](docs/RESULTS.md).

## 테스트 (모두 Docker)

```bash
UNIT_ONLY=1 bash scripts/build.sh                       # 단위 테스트 + 코퍼스 평가
MYSQL_VERSION=8.4.13 bash tests/integration/features.sh  # 통합 테스트
MYSQL_VERSION=8.4.13 bash tests/sqlmap/run.sh            # sqlmap 시나리오 (내부 전용 네트워크)
MYSQL_VERSION=8.4.13 bash tests/perf/run.sh              # sysbench 성능
MYSQL_VERSION=8.4.13 bash tests/perf/saturation.sh       # 큐 포화
bash scripts/sanitize.sh && bash tests/integration/sanitize.sh   # ASAN/UBSAN/TSAN
MYSQL_VERSION=8.4.13 bash tests/probe/run.sh             # 감사 이벤트 조사 (0단계)
bash scripts/results.sh                                 # 최신 결과 모음 → out/results/SUMMARY.md, DETAILS.md
```

각 테스트는 실행 출력 전체를 `out/results/<테스트>-mysql-<버전>.txt`에 남깁니다(예: `integration-mysql-9.7.4.txt`). 실행 중에도 이 파일을 열어 진행 상황을 볼 수 있습니다. `bash scripts/results.sh`는 이 파일들과 각 테스트의 보고서(`out/sqlmap`, `out/perf`, `out/sanitize`, `out/scan`)에서 결과를 모아 두 파일로 만듭니다. `out/results/SUMMARY.md`는 테스트당 한 줄(통과 여부, 핵심 수치, 시각, 원본 링크)이고, `out/results/DETAILS.md`는 테스트별 결과 줄 전체입니다. 정리된 해설은 [docs/RESULTS.md](docs/RESULTS.md)입니다.

`tests/sqlmap/`의 앱은 일부러 취약하게 만든 테스트 전용 앱입니다. `run.sh`는 앱, MySQL, sqlmap을 외부로 나가는 경로가 없는 Docker 내부 네트워크(`--internal`)에만 붙이고 포트를 열지 않습니다.
