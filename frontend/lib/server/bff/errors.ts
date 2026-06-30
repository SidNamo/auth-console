export class BackendError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, detail: unknown) {
    super(typeof detail === "string" ? detail : "Backend request failed");
    this.name = "BackendError";
    this.status = status;
    this.detail = detail;
  }
}

export class BffAuthError extends Error {
  clearCookies: boolean;

  constructor(message: string, clearCookies = true) {
    super(message);
    this.name = "BffAuthError";
    this.clearCookies = clearCookies;
  }
}
