# Backend Logging

backend logging은 `backend/utils/logging_config.py`에서 설정한다. `backend/main.py`와 `backend/db.py`가 import 시 `configure_logging()`을 호출한다.

## 출력 위치

항상 stdout에 로그를 남긴다. `LOG_FILE_ENABLED=true`이면 파일 로그도 함께 남긴다.

파일 로그 기본 위치:

```text
backend/logs/YYYY-MM-DD.log
```

Docker 컨테이너에서는 작업 디렉터리 기준 `logs/`에 생성된다. 로그 날짜와 timestamp는 `TIMEZONE` 환경값을 따른다.

## 포맷

```text
2026-06-30T12:00:00.000+09:00 INFO [logger.name] message
```

기본 포맷:

```text
%(asctime)s %(levelname)s [%(name)s] %(message)s
```

## 환경값

| 환경값 | 기본값 | 설명 |
| --- | --- | --- |
| `LOGGING_LEVEL` | `INFO` | root, `uvicorn`, `uvicorn.access` logger level |
| `LOG_FILE_ENABLED` | `true` | 파일 로그 사용 여부 |
| `LOG_DIR` | `logs` | 로그 파일 디렉터리 |
| `LOG_FILE_RETENTION_DAYS` | `14` | 지정 일수보다 오래된 `*.log` 삭제 |
| `LOG_FILE_MAX_TOTAL_BYTES` | `104857600` | 로그 디렉터리 총량 제한. 초과 시 오래된 파일부터 삭제 |
| `TIMEZONE` | `UTC` | 로그 timestamp와 일별 파일명 기준 timezone |

## 보관 정책

파일 handler는 현재 날짜 파일을 보호하면서 cleanup을 수행한다.

- `LOG_FILE_RETENTION_DAYS`보다 오래된 `*.log` 삭제
- 전체 `*.log` 용량이 `LOG_FILE_MAX_TOTAL_BYTES`를 넘으면 오래된 파일부터 삭제
- cleanup은 파일 open 시와 이후 주기적으로 수행

## 요청 로그

`backend/main.py`는 `utils.request_logging.log_requests` middleware를 등록한다. API 요청과 처리 결과는 backend logger로 기록된다.
