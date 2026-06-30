# Backend Bootstrap

backend는 FastAPI lifespan 시작 시 DB bootstrap을 수행한다. 코드는 `backend/bootstrap.py`와 Alembic migration에 있다.

## 시작 순서

1. logging 설정
2. MySQL bootstrap lock 획득
3. `DB_AUTO_MIGRATE=true`이면 Alembic `upgrade head`
4. `DB_AUTO_SEED=true`이면 seed 및 app 보정 수행
5. FastAPI app 시작

bootstrap lock은 여러 backend 인스턴스가 동시에 migration 또는 seed를 실행하는 것을 막는다.

## 환경값

| 환경값 | 기본값 | 설명 |
| --- | --- | --- |
| `DB_AUTO_MIGRATE` | `true` | 시작 시 Alembic migration 자동 실행 |
| `DB_AUTO_SEED` | `true` | 시작 시 seed 및 app key 보정 실행 |
| `DB_BOOTSTRAP_LOCK_ENABLED` | `true` | MySQL `GET_LOCK` 사용 여부 |
| `DB_BOOTSTRAP_LOCK_TIMEOUT_SECONDS` | `60` | bootstrap lock 획득 대기 시간 |
| `DB_LOCK_WAIT_TIMEOUT_SECONDS` | `30` | bootstrap/migration 세션의 lock wait timeout |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `5` | app token 기본 access 만료 시간 |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `15` | app token 기본 refresh 만료 기간 |
| `CONSOLE_APP_UID` | `1` | console 로그인 token 발급에 사용할 app uid |
| `PASSWORD_HASH_ITERATIONS` | `210000` | console user password PBKDF2 반복 횟수 |

## DB 연결 환경값

`DATABASE_URL`이 있으면 우선 사용한다. 없으면 아래 MySQL 환경값으로 URL을 구성한다.

| 환경값 | 기본값 | 설명 |
| --- | --- | --- |
| `MYSQL_HOST` | 없음 | MySQL host |
| `MYSQL_PORT` | `3306` | MySQL port |
| `MYSQL_DATABASE` | 없음 | database name |
| `MYSQL_USER` | 없음 | database user |
| `MYSQL_PASSWORD` | 없음 | database password |
| `MYSQL_CHARSET` | `utf8mb4` | connection charset |
| `SQL_ECHO` | `false` | SQLAlchemy SQL logging |
| `SQL_POOL_RECYCLE` | `1800` | SQLAlchemy pool recycle seconds |

## Seed 파일

실제 seed 파일 경로:

```text
backend/alembic/seed-data
```

예시 파일:

```text
backend/alembic/seed-data.example
```

`backend/alembic/seed-data`는 secret, private key, 초기 계정 정보를 담을 수 있으므로 git에 올리지 않는다. `.gitignore`에 등록되어 있다.

seed는 두 위치에서 참조된다.

| 위치 | 동작 |
| --- | --- |
| `backend/alembic/versions/20260625_000001_create_auth_tables.py` | 최초 auth table 생성 직후 seed SQL 실행 |
| `backend/bootstrap.py` | 시작 시 `app` table이 비어 있으면 seed SQL 실행 |

seed 파일은 `;` 기준으로 statement를 나누어 실행한다.

## 자동 보정

bootstrap seed 단계는 다음 보정을 수행한다.

- `app.access_token_expire_minutes`가 비어 있으면 `ACCESS_TOKEN_EXPIRE_MINUTES` 값으로 채움
- `app.refresh_token_expire_days`가 비어 있으면 `REFRESH_TOKEN_EXPIRE_DAYS` 값으로 채움
- `app_key`가 없는 app마다 RS512 key pair 자동 생성

seed 파일에 `app_key`를 직접 넣지 않아도 backend가 app별 signing key를 생성한다.

## 주의

운영 환경에서는 `backend/alembic/seed-data`에 실제 secret을 넣기 전에 권한과 배포 방식을 확인해야 한다. seed 파일은 초기 환경 구성용이며, 이미 app table에 row가 있으면 bootstrap seed는 다시 실행하지 않는다.