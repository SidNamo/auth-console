function sanitizeApp(value: unknown, includeCredentials = false): unknown {
  if (!value || typeof value !== "object") {
    return value;
  }
  if (includeCredentials) {
    return value;
  }
  const { client_id: _clientId, client_secret: _clientSecret, ...rest } = value as Record<
    string,
    unknown
  >;
  return rest;
}

function sanitizeTokenRow(value: unknown): unknown {
  if (!value || typeof value !== "object") {
    return value;
  }
  const { jti: _jti, meta: _meta, ...rest } = value as Record<string, unknown>;
  return rest;
}

function sanitizeAppKey(value: unknown): unknown {
  if (!value || typeof value !== "object") {
    return value;
  }
  const { client_id: _clientId, ...rest } = value as Record<string, unknown>;
  return rest;
}

function sanitizeKeyAction(value: unknown): unknown {
  if (!value || typeof value !== "object") {
    return value;
  }
  const record = value as Record<string, unknown>;
  return {
    ...record,
    key: sanitizeAppKey(record.key),
  };
}

function sanitizeUsageItem(value: unknown): unknown {
  if (!value || typeof value !== "object") {
    return value;
  }
  const { client_id: _clientId, ...rest } = value as Record<string, unknown>;
  return rest;
}

export function sanitizeConsolePayload(path: string, payload: unknown): unknown {
  if (path === "/console/config") {
    return payload;
  }
  if (path === "/console/apps") {
    return Array.isArray(payload) ? payload.map((item) => sanitizeApp(item)) : sanitizeApp(payload);
  }
  if (/^\/console\/apps\/\d+$/.test(path)) {
    return sanitizeApp(payload, true);
  }
  if (/^\/console\/apps\/\d+\/keys$/.test(path)) {
    return Array.isArray(payload) ? payload.map(sanitizeAppKey) : sanitizeAppKey(payload);
  }
  if (/^\/console\/apps\/\d+\/keys\/(?:rotate|expire)$/.test(path)) {
    return sanitizeKeyAction(payload);
  }
  if (path === "/console/tokens" || /^\/console\/apps\/\d+\/tokens$/.test(path)) {
    if (!payload || typeof payload !== "object") {
      return payload;
    }
    const tokenList = payload as { items?: unknown[]; count?: unknown };
    return {
      ...tokenList,
      items: Array.isArray(tokenList.items) ? tokenList.items.map(sanitizeTokenRow) : [],
    };
  }
  if (path === "/console/usage") {
    if (!payload || typeof payload !== "object") {
      return payload;
    }
    const usage = payload as { items?: unknown[] };
    return {
      ...usage,
      items: Array.isArray(usage.items) ? usage.items.map(sanitizeUsageItem) : [],
    };
  }
  return payload;
}
