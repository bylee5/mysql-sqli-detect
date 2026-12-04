# sqli_detect for MySQL Community 8.4 / 9.7 / 26.10

MySQL Community Server용 SQL Injection **탐지** 플러그인입니다. 감사 플러그인 API로 서버가 실행한 쿼리와 결과를 받아 SQL Injection 시도를 찾아 로그로 남깁니다. 쿼리를 차단하지는 않습니다.

- 대상: MySQL Community **8.4.7**, **9.7.4**, **26.10.0** / Amazon Linux 2023 (x86_64). 서버 버전마다 따로 빌드합니다
- 라이선스: GPLv2 ([LICENSE](LICENSE))
- 현재 버전: 0.1.0 (개발 중. 문서는 5단계에서 정리)
- 계획과 진행 상황: [PLAN.md](PLAN.md)

## 빌드

Docker만 있으면 됩니다. Windows에서는 Git Bash에서 실행합니다.

```bash
bash scripts/build.sh                         # MySQL 8.4.7용 → out/mysql-8.4.7/sqli_detect.so
MYSQL_VERSION=9.7.4 bash scripts/build.sh     # MySQL 9.7.4용
MYSQL_VERSION=26.10.0 bash scripts/build.sh   # MySQL 26.10.0용
```

- 버전마다 처음 실행할 때는 Amazon Linux 2023 이미지에 해당 MySQL 소스를 받아 configure합니다(수십 분 소요). 그 뒤로는 플러그인만 다시 컴파일합니다.
- **플러그인은 서버와 같은 버전의 소스로 빌드해야 합니다.**
- 빌드 이미지는 한 번에 한 버전씩 만드세요. 동시에 만들면 Docker VM 메모리가 부족해질 수 있습니다.
- `sqli_probe.so`는 0단계 조사용 플러그인입니다. 배포하지 않습니다.

## 테스트

```bash
UNIT_ONLY=1 bash scripts/build.sh                      # 단위 테스트 + 코퍼스 평가만
MYSQL_VERSION=8.4.7 bash tests/integration/features.sh # 통합 테스트 (변수, 로그, 필터, 로테이션 등)
MYSQL_VERSION=8.4.7 bash tests/probe/run.sh            # 감사 이벤트 조사 (0단계) → out/probe/
```
