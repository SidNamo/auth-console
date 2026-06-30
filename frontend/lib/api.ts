export class ApiError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, detail: unknown) {
    super(typeof detail === "string" ? detail : "Request failed");
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

function currentFrontendBasePath(): string {
  const configured = process.env.NEXT_PUBLIC_FRONTEND_BASE_PATH;
  if (configured) {
    return configured.replace(/\/$/, "");
  }
  if (typeof window !== "undefined") {
    const pathname = window.location.pathname;
    if (pathname === "/web" || pathname.startsWith("/web/")) {
      return "/web";
    }
  }
  return "";
}

export const API_BASE = (
  process.env.NEXT_PUBLIC_BFF_BASE_PATH ||
  `${currentFrontendBasePath()}/api/bff`
).replace(/\/$/, "");

export function unixTimestamp(): number {
  return Math.floor(Date.now() / 1000);
}

async function readResponse(response: Response): Promise<unknown> {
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

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: "same-origin",
    headers,
  });
  const body = await readResponse(response);
  if (!response.ok) {
    const detail =
      body && typeof body === "object" && "detail" in body
        ? (body as { detail: unknown }).detail
        : body;
    throw new ApiError(response.status, detail);
  }
  return body as T;
}

export async function authedFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  return apiFetch<T>(path, init);
}
