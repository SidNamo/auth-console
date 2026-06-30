import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
} from "crypto";

import { createLocalJWKSet, decodeJwt, errors, jwtVerify } from "jose";
import type { JWTPayload } from "jose";
import { NextRequest, NextResponse } from "next/server";

import type { AuthSession, ConsoleConfig, User } from "../../../types";
import { BackendError, BffAuthError } from "./errors";
import { sanitizeConsolePayload } from "./sanitize";

const SESSION_COOKIE = "auth_console_session";
const BACKEND_BASE = (
  process.env.BACKEND_INTERNAL_URL ||
  process.env.AUTH_API_URL ||
  "http://backend"
).replace(/\/$/, "");

type TokenResponse = {
  token_type: string;
  access_token: string;
  refresh_token: string;
  expires_in: number;
  refresh_expires_in: number;
  session_id: string;
};

type ConsoleAuthClient = {
  client_id: string;
  client_secret: string;
  jwks_url: string;
};

type SessionTokens = {
  accessToken?: string;
  refreshToken?: string;
  sessionId?: string;
};

type AccessContext = {
  accessToken: string;
  accessPayload: JWTPayload;
  refreshToken?: string;
  sessionId: string;
  refreshed?: TokenResponse;
  cookieUpdate?: TokenResponse;
};

const refreshFlights = new Map<string, Promise<AccessContext>>();
const REFRESH_FLIGHT_TTL_MS = 2000;

function unixTimestamp(): number {
  return Math.floor(Date.now() / 1000);
}

function generateSessionId(): string {
  return randomBytes(32).toString("base64url");
}

function cookiePath(): string {
  return process.env.FRONTEND_BASE_PATH || "/";
}

function cookieSecure(): boolean {
  return process.env.AUTH_COOKIE_SECURE === "true";
}

function authClientId(): string {
  const clientId = process.env.AUTH_CLIENT_ID || process.env.CLIENT_ID || process.env.client_id;
  if (!clientId) {
    throw new Error("AUTH_CLIENT_ID is not configured");
  }
  return clientId;
}

function authClientSecret(): string {
  const secret =
    process.env.AUTH_CLIENT_SECRET || process.env.CLIENT_SECRET || process.env.client_secret;
  if (!secret) {
    throw new Error("AUTH_CLIENT_SECRET is not configured");
  }
  return secret;
}

function encryptionKey(): Buffer {
  const secret = process.env.AUTH_COOKIE_SECRET || authClientSecret();
  return createHash("sha256").update(secret, "utf8").digest();
}

function base64urlEncode(value: Buffer): string {
  return value.toString("base64url");
}

function base64urlDecode(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function encryptSessionTokens(tokens: Required<SessionTokens>): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", encryptionKey(), iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(tokens), "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return [
    base64urlEncode(iv),
    base64urlEncode(tag),
    base64urlEncode(ciphertext),
  ].join(".");
}

function decryptSessionTokens(value: string | undefined): SessionTokens {
  if (!value) {
    return {};
  }
  try {
    const [ivValue, tagValue, ciphertextValue] = value.split(".");
    if (!ivValue || !tagValue || !ciphertextValue) {
      return {};
    }
    const decipher = createDecipheriv("aes-256-gcm", encryptionKey(), base64urlDecode(ivValue));
    decipher.setAuthTag(base64urlDecode(tagValue));
    const plaintext = Buffer.concat([
      decipher.update(base64urlDecode(ciphertextValue)),
      decipher.final(),
    ]).toString("utf8");
    const parsed = JSON.parse(plaintext) as SessionTokens;
    return {
      accessToken: typeof parsed.accessToken === "string" ? parsed.accessToken : undefined,
      refreshToken: typeof parsed.refreshToken === "string" ? parsed.refreshToken : undefined,
      sessionId: typeof parsed.sessionId === "string" ? parsed.sessionId : undefined,
    };
  } catch {
    return {};
  }
}

function backendUrl(path: string): string {
  return `${BACKEND_BASE}${path.startsWith("/") ? path : `/${path}`}`;
}

async function readBody(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function backendFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  return fetch(backendUrl(path), {
    ...init,
    cache: "no-store",
    headers,
  });
}

async function backendJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await backendFetch(path, init);
  const body = await readBody(response);
  if (!response.ok) {
    const detail =
      body && typeof body === "object" && "detail" in body
        ? (body as { detail: unknown }).detail
        : body;
    throw new BackendError(response.status, detail);
  }
  return body as T;
}

async function publicConfig(): Promise<ConsoleConfig> {
  return backendJson<ConsoleConfig>("/console/config");
}

function authClient(): ConsoleAuthClient {
  return {
    client_id: authClientId(),
    client_secret: authClientSecret(),
    jwks_url: process.env.AUTH_JWKS_URL || "/jwks.json",
  };
}

function signedHeaders(client: ConsoleAuthClient, body: string): Headers {
  const signature = createHmac("sha512", client.client_secret)
    .update(body, "utf8")
    .digest("hex");
  const headers = new Headers();
  headers.set("Content-Type", "application/json");
  headers.set("X-Client-Id", client.client_id);
  headers.set("X-Signature", `sha512=${signature}`);
  return headers;
}

async function signedAuthJson<T>(
  path: "/token" | "/refresh" | "/revoke",
  payload: Record<string, unknown>,
): Promise<T> {
  const client = authClient();
  const body = JSON.stringify(payload);
  return backendJson<T>(path, {
    method: "POST",
    headers: signedHeaders(client, body),
    body,
  });
}

async function verifyTokenWithJwks(
  token: string,
  expectedTyp: "access" | "refresh",
): Promise<JWTPayload> {
  const client = authClient();
  const jwksResponse = await backendFetch(client.jwks_url, {
    headers: {
      "X-Client-Id": client.client_id,
    },
  });
  if (!jwksResponse.ok) {
    throw new Error("JWKS request failed");
  }
  const jwks = await jwksResponse.json();
  const { payload } = await jwtVerify(token, createLocalJWKSet(jwks), {
    issuer: "auth-server",
    audience: client.client_id,
  });
  if (payload.typ !== expectedTyp) {
    throw new Error("Invalid token type");
  }
  return payload;
}

function isJwtExpiredError(error: unknown): boolean {
  return error instanceof errors.JWTExpired;
}

function numericClaim(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function stringClaim(value: unknown, fallback = ""): string {
  return typeof value === "string" && value ? value : fallback;
}

function requiredSessionId(payload: JWTPayload, label: string): string {
  const sessionId = stringClaim(payload.session_id);
  if (!sessionId) {
    throw new BffAuthError(`Invalid ${label} session`);
  }
  return sessionId;
}

function assertSameSession(
  actualSessionId: string,
  expectedSessionId: string,
  label: string,
): void {
  if (actualSessionId !== expectedSessionId) {
    throw new BffAuthError(`${label} session mismatch`);
  }
}

function assertSameUniqueKey(accessPayload: JWTPayload, refreshPayload: JWTPayload): void {
  const accessUniqueKey = stringClaim(accessPayload.unique_key);
  const refreshUniqueKey = stringClaim(refreshPayload.unique_key);
  if (!accessUniqueKey || !refreshUniqueKey || accessUniqueKey !== refreshUniqueKey) {
    throw new BffAuthError("Token user mismatch");
  }
}

function assertTokenPairSession(
  accessPayload: JWTPayload,
  refreshPayload: JWTPayload,
  expectedSessionId: string,
): void {
  assertSameSession(requiredSessionId(accessPayload, "access"), expectedSessionId, "Access");
  assertSameSession(requiredSessionId(refreshPayload, "refresh"), expectedSessionId, "Refresh");
  assertSameUniqueKey(accessPayload, refreshPayload);
}

function tokenClaims(token: string | undefined): JWTPayload | undefined {
  if (!token) {
    return undefined;
  }
  try {
    return decodeJwt(token);
  } catch {
    return undefined;
  }
}

function refreshFlightKey(refreshToken: string): string {
  return createHash("sha256").update(refreshToken, "utf8").digest("hex");
}

function copyAccessContext(context: AccessContext): AccessContext {
  return { ...context };
}

function uniqueKeyFromUser(user: User): string {
  return `user:${user.uid}`;
}

function sanitizedSession(
  tokenResponse: TokenResponse,
  user: User,
  accessPayload: JWTPayload,
  refreshPayload?: JWTPayload,
): AuthSession {
  const issuedAt = numericClaim(accessPayload.iat, unixTimestamp());
  const accessExpiresAt = numericClaim(accessPayload.exp, issuedAt + tokenResponse.expires_in);
  const refreshExpiresAt = numericClaim(
    refreshPayload?.exp,
    issuedAt + tokenResponse.refresh_expires_in,
  );
  return {
    expires_in: Math.max(0, accessExpiresAt - issuedAt),
    refresh_expires_in: Math.max(0, refreshExpiresAt - issuedAt),
    issued_at: issuedAt,
    access_expires_at: accessExpiresAt,
    refresh_expires_at: refreshExpiresAt,
    user,
  };
}

function setSessionCookie(response: NextResponse, tokenResponse: TokenResponse): void {
  response.cookies.set(
    SESSION_COOKIE,
    encryptSessionTokens({
      accessToken: tokenResponse.access_token,
      refreshToken: tokenResponse.refresh_token,
      sessionId: tokenResponse.session_id,
    }),
    {
      httpOnly: true,
      sameSite: "lax",
      secure: cookieSecure(),
      path: cookiePath(),
      maxAge: tokenResponse.refresh_expires_in,
    },
  );
}

function clearSessionCookies(response: NextResponse): void {
  response.cookies.set(SESSION_COOKIE, "", {
    httpOnly: true,
    sameSite: "lax",
    secure: cookieSecure(),
    path: cookiePath(),
    maxAge: 0,
  });
}

function sessionTokens(request: NextRequest): SessionTokens {
  return decryptSessionTokens(request.cookies.get(SESSION_COOKIE)?.value);
}

async function issueConsoleToken(user: User, sessionId: string): Promise<TokenResponse> {
  return signedAuthJson<TokenResponse>("/token", {
    unique_key: uniqueKeyFromUser(user),
    session_id: sessionId,
    timestamp: unixTimestamp(),
    meta: { actor: "console" },
  });
}

async function refreshWithToken(refreshToken: string): Promise<TokenResponse> {
  return signedAuthJson<TokenResponse>("/refresh", {
    refresh_token: refreshToken,
    timestamp: unixTimestamp(),
    meta: { actor: "console" },
  });
}

async function revokeByClaims(
  claims: JWTPayload | undefined,
  scope: "user" | "session",
): Promise<number> {
  const uniqueKey = stringClaim(claims?.unique_key);
  if (!uniqueKey) {
    return 0;
  }
  const sessionId = scope === "session" ? stringClaim(claims?.session_id) : "";
  try {
    const response = await signedAuthJson<{ revoked_count: number }>("/revoke", {
      unique_key: uniqueKey,
      session_id: sessionId || undefined,
      timestamp: unixTimestamp(),
    });
    return response.revoked_count || 0;
  } catch {
    return 0;
  }
}

async function revokeByToken(
  token: string | undefined,
  scope: "user" | "session",
): Promise<number> {
  return revokeByClaims(tokenClaims(token), scope);
}

async function verifiedTokenSession(
  tokenResponse: TokenResponse,
  user: User,
): Promise<{
  accessPayload: JWTPayload;
  refreshPayload: JWTPayload;
  session: AuthSession;
}> {
  try {
    const accessPayload = await verifyTokenWithJwks(tokenResponse.access_token, "access");
    const refreshPayload = await verifyTokenWithJwks(tokenResponse.refresh_token, "refresh");
    assertTokenPairSession(accessPayload, refreshPayload, tokenResponse.session_id);
    return {
      accessPayload,
      refreshPayload,
      session: sanitizedSession(tokenResponse, user, accessPayload, refreshPayload),
    };
  } catch (error) {
    await revokeByToken(tokenResponse.refresh_token, "user");
    throw error;
  }
}

function existingTokenResponse(
  tokens: SessionTokens,
  accessPayload: JWTPayload,
  refreshPayload: JWTPayload,
  sessionId: string,
): TokenResponse | undefined {
  if (!tokens.accessToken || !tokens.refreshToken) {
    return undefined;
  }
  const accessIat = numericClaim(accessPayload.iat, unixTimestamp());
  const accessExp = numericClaim(accessPayload.exp, accessIat);
  const refreshExp = numericClaim(refreshPayload.exp, accessIat);
  return {
    token_type: "Bearer",
    access_token: tokens.accessToken,
    refresh_token: tokens.refreshToken,
    expires_in: Math.max(0, accessExp - accessIat),
    refresh_expires_in: Math.max(0, refreshExp - accessIat),
    session_id: sessionId,
  };
}

async function refreshSessionWithToken(
  refreshToken: string,
  expectedSessionId?: string,
): Promise<AccessContext> {
  const refreshed = await refreshWithToken(refreshToken);
  const accessPayload = await verifyTokenWithJwks(refreshed.access_token, "access");
  const refreshPayload = await verifyTokenWithJwks(refreshed.refresh_token, "refresh");
  if (expectedSessionId) {
    assertSameSession(refreshed.session_id, expectedSessionId, "Refreshed token");
  }
  assertTokenPairSession(accessPayload, refreshPayload, refreshed.session_id);
  return {
    accessToken: refreshed.access_token,
    accessPayload,
    refreshToken: refreshed.refresh_token,
    sessionId: refreshed.session_id,
    refreshed,
  };
}

async function refreshSessionOnce(
  refreshToken: string,
  expectedSessionId?: string,
): Promise<AccessContext> {
  const key = refreshFlightKey(refreshToken);
  let flight = refreshFlights.get(key);
  if (!flight) {
    flight = refreshSessionWithToken(refreshToken, expectedSessionId)
      .then((context) => {
        setTimeout(() => {
          if (refreshFlights.get(key) === flight) {
            refreshFlights.delete(key);
          }
        }, REFRESH_FLIGHT_TTL_MS);
        return context;
      })
      .catch((error) => {
        refreshFlights.delete(key);
        throw error;
      });
    refreshFlights.set(key, flight);
  }

  const context = await flight;
  if (expectedSessionId) {
    assertSameSession(context.sessionId, expectedSessionId, "Refreshed token");
  }
  return copyAccessContext(context);
}

async function ensureAccessToken(request: NextRequest): Promise<AccessContext> {
  const tokens = sessionTokens(request);
  let sessionId = tokens.sessionId;
  let refreshPayload: JWTPayload | undefined;

  if (tokens.refreshToken) {
    try {
      refreshPayload = await verifyTokenWithJwks(tokens.refreshToken, "refresh");
      const refreshSessionId = requiredSessionId(refreshPayload, "refresh");
      if (sessionId) {
        assertSameSession(refreshSessionId, sessionId, "Refresh");
      } else {
        sessionId = refreshSessionId;
      }
    } catch (error) {
      if (!isJwtExpiredError(error)) {
        await revokeByToken(tokens.refreshToken, "user");
        throw new BffAuthError("Invalid refresh token");
      }
    }
  }

  if (tokens.accessToken) {
    try {
      const accessPayload = await verifyTokenWithJwks(tokens.accessToken, "access");
      const accessSessionId = requiredSessionId(accessPayload, "access");
      if (sessionId) {
        assertSameSession(accessSessionId, sessionId, "Access");
      } else {
        sessionId = accessSessionId;
      }
      if (refreshPayload) {
        assertTokenPairSession(accessPayload, refreshPayload, sessionId);
      }
      return {
        accessToken: tokens.accessToken,
        accessPayload,
        refreshToken: tokens.refreshToken,
        sessionId,
        cookieUpdate:
          !tokens.sessionId && refreshPayload
            ? existingTokenResponse(tokens, accessPayload, refreshPayload, sessionId)
            : undefined,
      };
    } catch (error) {
      if (!isJwtExpiredError(error)) {
        if (tokens.refreshToken && sessionId) {
          try {
            return await refreshSessionOnce(tokens.refreshToken, sessionId);
          } catch {
            await revokeByToken(tokens.refreshToken, "user");
          }
        } else {
          await revokeByToken(tokens.accessToken, "user");
        }
        throw new BffAuthError("Invalid access token");
      }
    }
  }

  if (!tokens.refreshToken) {
    throw new BffAuthError("Login required");
  }

  try {
    return await refreshSessionOnce(tokens.refreshToken, sessionId);
  } catch (error) {
    await revokeByToken(tokens.refreshToken, "user");
    throw new BffAuthError("Login required");
  }
}

function authHeaders(accessToken: string, request: NextRequest): Headers {
  const headers = new Headers();
  headers.set("Authorization", `Bearer ${accessToken}`);
  const contentType = request.headers.get("Content-Type");
  if (contentType) {
    headers.set("Content-Type", contentType);
  }
  return headers;
}

async function requestBody(request: NextRequest): Promise<string | undefined> {
  if (request.method === "GET" || request.method === "HEAD") {
    return undefined;
  }
  return request.text();
}

function jsonError(error: unknown): NextResponse {
  if (error instanceof BackendError) {
    return NextResponse.json({ detail: error.detail }, { status: error.status });
  }
  if (error instanceof BffAuthError) {
    const response = NextResponse.json({ detail: error.message }, { status: 401 });
    if (error.clearCookies) {
      clearSessionCookies(response);
    }
    return response;
  }
  const detail = error instanceof Error ? error.message : "Request failed";
  return NextResponse.json({ detail }, { status: 500 });
}

async function responseFromBackend(
  path: string,
  backendResponse: Response,
  cookieUpdate?: TokenResponse,
): Promise<NextResponse> {
  const contentType = backendResponse.headers.get("Content-Type") || "";
  const text = await backendResponse.text();
  let response: NextResponse;
  if (contentType.includes("application/json")) {
    const parsed = text ? JSON.parse(text) : null;
    response = NextResponse.json(sanitizeConsolePayload(path, parsed), {
      status: backendResponse.status,
    });
  } else {
    response = new NextResponse(text || null, {
      status: backendResponse.status,
      headers: {
        "Content-Type": contentType || "text/plain",
      },
    });
  }
  if (cookieUpdate) {
    setSessionCookie(response, cookieUpdate);
  }
  return response;
}

async function handleConfig(): Promise<NextResponse> {
  return NextResponse.json(await publicConfig());
}

async function handleAuth(request: NextRequest, mode: "login" | "signup"): Promise<NextResponse> {
  try {
    const user = await backendJson<User>(`/console/${mode}`, {
      method: "POST",
      body: await request.text(),
    });
    const sessionId = generateSessionId();
    const tokenResponse = await issueConsoleToken(user, sessionId);
    const verified = await verifiedTokenSession(tokenResponse, user);
    const response = NextResponse.json(verified.session);
    setSessionCookie(response, tokenResponse);
    return response;
  } catch (error) {
    const response = jsonError(error);
    clearSessionCookies(response);
    return response;
  }
}

async function handleSession(request: NextRequest): Promise<NextResponse> {
  try {
    const context = await ensureAccessToken(request);
    const user = await backendJson<User>("/console/me", {
      headers: {
        Authorization: `Bearer ${context.accessToken}`,
      },
    });
    const refreshPayload = context.refreshToken
      ? await verifyTokenWithJwks(context.refreshToken, "refresh").catch(() => undefined)
      : undefined;
    const accessExp = numericClaim(context.accessPayload.exp, unixTimestamp());
    const accessIat = numericClaim(context.accessPayload.iat, unixTimestamp());
    const refreshExp = numericClaim(refreshPayload?.exp, accessIat);
    const session = sanitizedSession(
      context.refreshed ??
        context.cookieUpdate ?? {
        token_type: "Bearer",
        access_token: context.accessToken,
        refresh_token: context.refreshToken ?? "",
        expires_in: Math.max(0, accessExp - accessIat),
        refresh_expires_in: Math.max(0, refreshExp - accessIat),
        session_id: context.sessionId,
      },
      user,
      context.accessPayload,
      refreshPayload,
    );
    const response = NextResponse.json(session);
    if (context.refreshed ?? context.cookieUpdate) {
      setSessionCookie(response, context.refreshed ?? context.cookieUpdate!);
    }
    return response;
  } catch (error) {
    return jsonError(error);
  }
}

async function handleLogout(request: NextRequest): Promise<NextResponse> {
  const tokens = sessionTokens(request);
  let revokedCount = 0;
  try {
    const context = await ensureAccessToken(request);
    revokedCount = await revokeByClaims(context.accessPayload, "session");
  } catch {
    revokedCount =
      (await revokeByToken(tokens.accessToken, "session")) ||
      (await revokeByToken(tokens.refreshToken, "session"));
  }
  const response = NextResponse.json({ revoked_count: revokedCount });
  clearSessionCookies(response);
  return response;
}

async function proxyConsole(request: NextRequest, path: string): Promise<NextResponse> {
  const context = await ensureAccessToken(request);
  const body = await requestBody(request);
  const init: RequestInit = {
    method: request.method,
    headers: authHeaders(context.accessToken, request),
    body,
  };
  let backendResponse = await backendFetch(`${path}${request.nextUrl.search}`, init);

  if (backendResponse.status === 401 && context.refreshToken) {
    try {
      const refreshedContext = await refreshSessionOnce(
        context.refreshToken,
        context.sessionId,
      );
      context.accessToken = refreshedContext.accessToken;
      context.accessPayload = refreshedContext.accessPayload;
      context.refreshToken = refreshedContext.refreshToken;
      context.sessionId = refreshedContext.sessionId;
      context.refreshed = refreshedContext.refreshed;
      context.cookieUpdate = refreshedContext.cookieUpdate;
      backendResponse = await backendFetch(`${path}${request.nextUrl.search}`, {
        method: request.method,
        headers: authHeaders(refreshedContext.accessToken, request),
        body,
      });
    } catch {
      await revokeByToken(context.refreshToken, "user");
      throw new BffAuthError("Login required");
    }
  }

  return responseFromBackend(path, backendResponse, context.refreshed ?? context.cookieUpdate);
}

function targetPath(pathParts: string[]): string {
  return `/${pathParts.map((part) => encodeURIComponent(part)).join("/")}`;
}

export async function handleBffRequest(
  request: NextRequest,
  pathParts: string[] = [],
): Promise<NextResponse> {
  const path = targetPath(pathParts);
  if (path === "/console/config" && request.method === "GET") {
    return handleConfig();
  }
  if (path === "/console/login" && request.method === "POST") {
    return handleAuth(request, "login");
  }
  if (path === "/console/signup" && request.method === "POST") {
    return handleAuth(request, "signup");
  }
  if (path === "/console/session" && request.method === "GET") {
    return handleSession(request);
  }
  if (path === "/console/logout" && request.method === "POST") {
    return handleLogout(request);
  }
  if (!path.startsWith("/console/")) {
    return NextResponse.json({ detail: "Not found" }, { status: 404 });
  }

  try {
    return await proxyConsole(request, path);
  } catch (error) {
    return jsonError(error);
  }
}
