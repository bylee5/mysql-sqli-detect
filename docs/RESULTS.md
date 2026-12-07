# 검증 결과 (0.1.0)

모든 측정은 Windows 11 + Docker Desktop(VM 메모리 6 GB)의 테스트 PC에서 했습니다. 서버는 공식 `mysql:<버전>` 이미지, 플러그인은 Amazon Linux 2023에서 빌드한 `sqli_detect.so`입니다.

## 1. 탐지: 코퍼스 (엔진 단위)

`UNIT_ONLY=1 bash scripts/build.sh` — 공격 368건, 정상 932건. 모든 문장을 MySQL 8.4.7에서 실제로 실행해 에러 코드와 메시지를 붙였습니다(`tests/corpus/annotate.sh`).

| 항목 | 결과 | 목표 |
|---|---|---|
| `must` 공격(단독으로 잡혀야 하는 것) | 321/321 (100%) | 95% 이상 |
| 정상 쿼리 오탐 (sysbench, ORM, 앱, 관리, 덤프, 분석) | 0/932 | 0 |
| `weak` 공격(단독 탐침: `ORDER BY 5`, `'` 하나 등) | 6/47 | 세션 상관분석 대상 |

코퍼스와 규칙을 함께 만들었으므로 낙관적인 수치입니다. 독립 검증은 아래 sqlmap 결과입니다. 비교한 libinjection 4.0.3은 같은 코퍼스에서 `must` 91.6%, 정상 오탐 52.4%였습니다(쿼리 전체를 넣는 방식에는 맞지 않음, [PLAN.md](../PLAN.md) 4.4).

## 2. 탐지: sqlmap

`tests/sqlmap/run.sh` — 취약 앱(숫자·문자열·LIKE·blind·ORDER BY·다중 문장), sqlmap 1.10.12, `--internal` 네트워크. 상세: [sqlmap-mysql-8.4.7.md](sqlmap-mysql-8.4.7.md)

- 18개 시나리오 모두 sqlmap이 주입에 성공했고, 플러그인은 서로 다른 주입 문장 **1123개 중 1081개(96.3%)**를 기록했습니다.
- 기법별: boolean 97%, error 95%, UNION 97%, time 98%, stacked 98%, ORDER BY 94%, 덤프 97~99%, tamper(space2comment, between+randomcase, versionedmorekeywords, space2mysqldash+equaltolike, `--hex`) 91~97%.
- 기록되지 않은 것: 각 실행의 첫 휴리스틱 탐침 1~2개(`1'abc<'">)def`, 점수 45), `AURORA_VERSION()`·`CONVERT(n USING ..)` 탐침, 그리고 LIKE 문자열 안에 갇혀 실제로는 주입되지 않은 페이로드 8개.
- 실행마다 처음 몇 개의 문장 안에서 기록이 시작되므로, **sqlmap 실행 자체를 놓친 경우는 없습니다.**
- 주입 전 정상 요청 50건: 탐지 0건.

## 3. 성능: sysbench

`tests/perf/run.sh` — 서버 4 vCPU, 데이터는 tmpfs(CPU 바운드, 플러그인 비용이 가장 크게 보이는 조건), **`--db-ps-mode=disable`**(모든 문장이 텍스트 프로토콜이라 전부 검사됨). 30초 × 5회, 중앙값.

| workload | none (TPS) | on | attack (초당 ~100건 공격 추가) |
|---|---|---|---|
| oltp_read_write, 16 threads (25k 문장/s 검사) | 1318 | 1265 (-4.0%) | 1290 (-2.1%) |
| oltp_point_select, 32 threads (35k 문장/s 검사) | 38170 | 35446 (-7.1%) | 36566 (-4.2%) |

- `on`은 매 회 `INSTALL PLUGIN` 직후에 측정되는데, 설치 직후 첫 측정은 한 번 더 느립니다(별도 측정: 설치 직후 -12%, 이후 4회 평균 -4~5%). 운영에서는 기동 시 적재하므로 정상 상태 손실은 **point select 4~5%, read/write 2~4%**로 봅니다. 테스트 PC의 측정 흔들림이 ±3% 수준입니다.
- 목표(3% 이하)는 이 최악 조건(아주 짧은 쿼리만, CPU 포화)에서 약간 넘습니다. 원인은 세션 스레드의 문장 복사와 큐 잠금, 같은 4 vCPU를 쓰는 탐지 워커(문장당 약 1.2 µs)입니다.
- 줄인 것: 워커를 문장마다 깨우지 않고 10 ms마다 묶어서 처리, 현재 DB 조회를 연결 단위로 캐시(문장마다 서비스 호출 시 약 2%p 추가 손실).
- Prepared statement(바이너리 프로토콜)를 쓰는 앱은 검사하지 않으므로 비용이 거의 없습니다. 트래픽이 많은 신뢰 계정은 `sqli_detect_excl_users`로 제외할 수 있습니다.

워커 처리량(`unit_tests --bench`, 단일 스레드): 정상 문장 약 86만 건/s(1.2 µs), 공격 문장 약 35만 건/s(2.8 µs, JSON 기록 포함).

## 4. 큐 포화

`tests/perf/saturation.sh` — 큐 최소(1 MiB), 32 클라이언트가 공격 문장만 전송(모두 탐지 기록 대상).

| 조건 | TPS | 검사 | 기록 | 버림 |
|---|---|---|---|---|
| 일반 파일 | 78,678 | 2,360,751 | 2,360,729 | 0 |
| 로그를 640 KB/s로만 빠지는 FIFO로 (디스크 정체) | 77,491 | 2,325,130 | 113,823 | 2,211,300 |

로그가 막혀도 클라이언트 TPS는 그대로이고, 검사하지 못한 문장은 `Sqli_detect_dropped`로 집계됩니다. 세션은 워커를 기다리지 않습니다. 일반 파일로 되돌리면 다시 탐지합니다. 7/7 통과.

## 5. 안정성: sanitizer

`scripts/sanitize.sh` + `tests/integration/sanitize.sh` (MySQL 8.4.7). mysqld는 계측하지 않고 런타임을 LD_PRELOAD합니다(`server_audit`과 같은 방식).

| 항목 | ASAN + UBSAN | TSAN |
|---|---|---|
| 단위 테스트 131개 + 코퍼스 | 통과 | 통과 |
| 통합 테스트 (계측된 플러그인) | 62/62 | 62/62 |
| 동시 부하 60초 (sysbench + 공격 클라이언트 + 변수 전부 계속 변경, 로그 로테이션·경로 전환) | 플러그인 관련 보고 0, 정상 종료 | 플러그인 관련 보고 0, 정상 종료 |

TSAN이 보고한 데이터 경쟁은 모두 계측되지 않은 mysqld 내부(`memcpy`, `pthread_mutex_*` 등)이고 플러그인 프레임이 없습니다.

## 6. 버전별 통합 테스트

`tests/integration/features.sh` — 적재, 변수 14개·상태 변수 6개, JSON 기록, 현재 DB 추적, 에러 코드, 임계값, 규칙 끄기, 사용자 필터, 노이즈, 바이너리 프로토콜 제외, 다중 문장, 세션 상관분석, 마스킹, `query_limit`, 로테이션, 경로 전환, 재설치.

| 버전 | 결과 |
|---|---|
| 8.4.7 | 62/62 |
| 9.7.4 | 62/62 |
| 26.10.0 | 62/62 |

## 7. 오프라인 분석: sqli_scan

`tests/scan/run.sh` — 3단계 sqlmap 문장과 정상 코퍼스를 RDS 감사 로그 포맷(에러 코드 없음, `server_audit` 이스케이프)으로 만들어 분석.

| 항목 | 결과 |
|---|---|
| 파싱 (이스케이프된 따옴표·줄바꿈·리터럴 끝 백슬래시, 다른 operation, 깨진 줄, 옵션) | 9/9 |
| 정상 코퍼스 932건 | 탐지 0 |
| sqlmap 주입 문장(서로 다른 1030개) | 974개 (94.6%) |
