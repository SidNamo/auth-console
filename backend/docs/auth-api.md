# Auth Backend API

이 문서는 현재 backend 코드 기준의 API 동작을 정리한다. FastAPI `root_path`는 `BACKEND_BASE_PATH` 환경값을 따른다. 로컬 Docker 구성에서는 보통 Traefik을 통해 `/api` 하위로 노출된다.

## 공통 엔드포인트

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/health` | 애플리케이션 상태 확인 |
| `GET` | `/health/db` | DB 연결 상태 확인 |
| `GET` | `/docs` | `SYSTEM=loc` 또는 `SYSTEM=dev`일 때만 활성화 |

## 외부 앱 인증

`/token`, `/refresh`, `/verify`, `/revoke`, `/keys/*`는 등록된 app의 `client_id`와 `client_secret`으로 요청 본문을 HMAC 서명해야 한다.

필수 헤더:

| Header | 값 |
| --- | --- |
| `X-Client-Id` | `app.client_id` |
| `X-Signature` | raw request body를 `client_secret`으로 HMAC-SHA512 서명한 hex 값. `sha512=` prefix 허용 |

서명 계산:

```text
signature = hex(hmac_sha512(raw_body, client_secret))
```

요청 본문에는 `timestamp`가 포함되어야 하며, 서버 현재 시각 기준 300초 이내여야 한다.

`app.allowed_ips`가 비어 있으면 모든 호출 IP를 허용한다. 값이 있으면 FastAPI request client IP가 목록에 포함되어야 한다. 단일 IPv4/IPv6와 CIDR 표기를 모두 지원한다.

예:

```json
["127.0.0.1", "10.10.0.0/16", "2001:db8::/32"]
```

## Token API

### `POST /token`

새 access token과 refresh token을 발급한다. 같은 `client_id`, `unique_key`, `session_id`의 active token이 이미 있으면 먼저 revoke 처리한 뒤 새 token pair를 저장한다.

Request:

```json
{
  "unique_key": "user:1",
  "session_id": "optional-existing-session-id",
  "timestamp": 1782796800,
  "meta": {
    "actor": "console"
  }
}
```

| Field | 설명 |
| --- | --- |
| `unique_key` | 앱 내부 사용자 또는 주체의 고유 키. 최대 128자 |
| `session_id` | 선택값. 없으면 서버가 생성한다. BFF는 HttpOnly session cookie 값을 전달한다 |
| `timestamp` | Unix timestamp seconds |
| `meta` | 선택값. DB `token.meta`에 저장할 부가 정보 |

Response:

```json
{
  "token_type": "Bearer",
  "access_token": "<jwt>",
  "refresh_token": "<jwt>",
  "expires_in": 300,
  "refresh_expires_in": 1296000,
  "session_id": "session-id"
}
```

### `POST /refresh`

refresh token으로 같은 `session_id`의 새 token pair를 발급한다. 성공 시 기존 active token은 session 단위로 revoke된다.

Request:

```json
{
  "refresh_token": "<refresh-jwt>",
  "timestamp": 1782796800,
  "meta": {
    "actor": "console"
  }
}
```

refresh token 검증은 다음을 확인한다.

- JWT header의 `kid`
- RS512 서명
- `iss`, `aud`, `sub`, `unique_key`, `session_id`, `jti`, `typ`, `iat`, `exp` claim
- DB `token` row 존재 여부
- DB 저장 hash와 token 원문 hash 일치 여부
- revoked 및 만료 여부

refresh token이 만료, revoke, 누락, hash mismatch 상태이면 해당 `unique_key`의 active token 전체를 revoke하고 `401 Invalid refresh token`을 반환한다.

### `POST /verify`

access token을 backend DB까지 포함해서 검증한다. 현재 frontend BFF는 가능한 경우 이 API 대신 `/jwks.json` 기반 RS512 검증을 먼저 사용한다.

Request:

```json
{
  "token": "<access-jwt>",
  "timestamp": 1782796800
}
```

Response:

```json
{
  "active": true,
  "client_id": "client-id",
  "unique_key": "user:1",
  "session_id": "session-id",
  "jti": "jwt-id",
  "typ": "access",
  "iat": 1782796800,
  "exp": 1782797100
}
```

### `POST /revoke`

active token을 revoke한다. 범위는 요청 필드 조합으로 결정된다.

Request:

```json
{
  "unique_key": "user:1",
  "session_id": "session-id",
  "timestamp": 1782796800
}
```

| 요청 필드 | scope | 동작 |
| --- | --- | --- |
| 없음 | `app` | 해당 app의 active token 전체 revoke |
| `unique_key` | `user` | 해당 app에서 해당 unique key의 active token 전체 revoke |
| `unique_key` + `session_id` | `session` | 해당 app, unique key, session의 active token만 revoke |
| `session_id`만 전달 | 없음 | `400 session_id requires unique_key` |

Response:

```json
{
  "revoked": true,
  "client_id": "client-id",
  "unique_key": "user:1",
  "session_id": "session-id",
  "scope": "session",
  "revoked_count": 2
}
```

## Key API

### `GET /jwks.json`

`X-Client-Id` 헤더로 app을 식별하고, 해당 app의 아직 만료되지 않은 public key 목록을 JWKS로 반환한다. private key와 client secret은 반환하지 않는다.

```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS512",
      "kid": "20260630-...",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

### `POST /keys/rotate`

새 RS512 key pair를 생성한다. 기존 signing key는 `signing_enabled=false`로 바꾸고, 현재 app의 `refresh_token_expire_days` 뒤에 만료되도록 예약한다. 이렇게 하면 기존 refresh token이 살아 있는 동안 이전 public key가 JWKS에 남아 검증 가능하다.

Request:

```json
{
  "timestamp": 1782796800
}
```

### `POST /keys/expire`

지정한 `kid`를 즉시 만료 처리한다. 비상 폐기용이며, 해당 key로 서명된 기존 token 검증이 즉시 실패할 수 있다.

Request:

```json
{
  "kid": "20260630-...",
  "timestamp": 1782796800
}
```

## JWT Claim

access token과 refresh token은 모두 RS512 JWT다.

Header:

```json
{
  "alg": "RS512",
  "typ": "JWT",
  "kid": "key-id"
}
```

Payload:

```json
{
  "iss": "auth-server",
  "aud": "client-id",
  "sub": "user:1",
  "session_id": "session-id",
  "jti": "jwt-id",
  "iat": 1782796800,
  "exp": 1782797100,
  "typ": "access",
  "unique_key": "user:1"
}
```

## Console API

관리자 console API는 `/console` prefix를 사용한다. `POST /console/login`과 `POST /console/signup`은 사용자 DB 검증 및 생성만 수행하고 token을 직접 발급하지 않는다. frontend BFF가 응답받은 `uid`로 `unique_key=user:{uid}`를 만들고, backend `/token`을 호출해 token pair를 발급받는다.

브라우저에는 access token, refresh token, session id, `client_secret`을 직접 노출하지 않는다. BFF는 token과 session id를 HttpOnly cookie로 저장하고, console API 호출 시 서버에서 Bearer access token을 붙여 backend로 proxy한다.

콘솔 token은 `CONSOLE_APP_UID` 환경값의 app으로 발급된다. 기본값은 `1`이다.

### Public console endpoints

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/console/config` | `{ timezone }` 반환 |
| `POST` | `/console/signup` | 사용자 생성. token 미발급 |
| `POST` | `/console/login` | 이메일/비밀번호 검증. token 미발급 |
| `POST` | `/console/refresh` | refresh token으로 console token pair 재발급. BFF에서는 보통 `/refresh`를 직접 호출 |
| `POST` | `/console/session/revoke` | refresh token 검증 후 해당 console user의 모든 session revoke |

### Authenticated console endpoints

아래 API는 Bearer access token이 필요하다. backend는 console app의 RS512 key와 DB token row를 함께 확인한다.

| Method | Path | 설명 |
| --- | --- | --- |
| `POST` | `/console/logout` | 현재 console session token revoke |
| `GET` | `/console/me` | 현재 사용자 조회 |
| `GET` | `/console/apps` | 연결된 app 목록. 최신순, `q`, `limit<=100` |
| `POST` | `/console/apps` | app 생성, 생성자를 admin으로 등록, 초기 RS512 app key 생성 |
| `GET` | `/console/apps/{app_uid}` | app 상세. admin이면 `client_secret` 포함 |
| `PATCH` | `/console/apps/{app_uid}` | app 이름, allowed IP, token 만료 설정 수정 |
| `GET` | `/console/apps/{app_uid}/admins` | app admin 목록 |
| `POST` | `/console/apps/{app_uid}/admins` | 기존 console user를 admin으로 추가 |
| `POST` | `/console/apps/{app_uid}/admins/{user_uid}/remove` | admin 제거. 마지막 admin은 제거 불가 |
| `GET` | `/console/apps/{app_uid}/keys` | app key 목록. private key 미반환 |
| `POST` | `/console/apps/{app_uid}/keys/rotate` | app key rotate |
| `POST` | `/console/apps/{app_uid}/keys/expire` | app key 즉시 만료 |
| `GET` | `/console/tokens` | 모든 연결 app의 최근 token 목록. `app_uid`, `q`, `typ`, `active_only`, `limit<=100` |
| `GET` | `/console/apps/{app_uid}/tokens` | 특정 app token 목록. `unique_key`, `session_id`, `typ`, `active_only`, `limit<=500` |
| `POST` | `/console/apps/{app_uid}/tokens/revoke` | app, user, session 범위 token revoke |
| `GET` | `/console/usage` | app별 access token 발급 count. `bucket=month|day|hour|minute` |

## Console 주요 스키마

`AppResponse`:

```json
{
  "uid": 1,
  "name": "Console App",
  "client_id": "client-id",
  "client_secret": "admin-only-secret",
  "allowed_ips": ["127.0.0.1", "10.0.0.0/8"],
  "access_token_expire_minutes": 5,
  "refresh_token_expire_days": 15,
  "created_at": "2026-06-30T12:00:00+09:00",
  "updated_at": "2026-06-30T12:00:00+09:00",
  "is_admin": true
}
```

`TokenRowResponse`:

```json
{
  "app_uid": 1,
  "typ": "access",
  "unique_key": "user:1",
  "session_id": "session-id",
  "jti": "jwt-id",
  "meta": {"actor": "console"},
  "revoked": false,
  "created_at": "2026-06-30T12:00:00+09:00",
  "expired_at": "2026-06-30T12:05:00+09:00"
}
```

`UsageResponse`:

```json
{
  "bucket": "minute",
  "items": [
    {
      "app_uid": 1,
      "name": "Console App",
      "client_id": "client-id",
      "total": 10,
      "points": [
        {"bucket": "2026-06-30 12:00", "count": 10}
      ]
    }
  ]
}
```

## 주요 에러

| Status | Detail | 의미 |
| --- | --- | --- |
| `400` | `Missing X-Client-Id header` | JWKS 조회에 client id 누락 |
| `400` | `session_id requires unique_key` | session revoke 요청에 unique key 누락 |
| `401` | `Missing client authentication headers` | HMAC 인증 헤더 누락 |
| `401` | `Invalid request signature` | HMAC 서명 실패 |
| `401` | `Request timestamp is outside the allowed window` | timestamp 허용 범위 초과 |
| `401` | `Invalid refresh token` | refresh token 검증 실패 |
| `401` | `Invalid token` | access token 검증 실패 |
| `403` | `Client IP is not allowed` | 요청 서버 IP가 app allowed IP 목록에 없음 |
| `403` | `Admin permission required` | app 관리 권한 없음 |
| `404` | `App not found` | app 접근 권한 없음 또는 app 없음 |
