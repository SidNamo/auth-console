"use client";

import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";

import { copyToClipboard } from "../../lib/client/clipboard";
import { formatDate, formatUtcClock, parseApiDate } from "../../lib/client/dates";
import { errorMessage } from "../../lib/client/errors";
import {
  invalidIpValue,
  ipInputRows,
  isValidIpOrCidr,
  normalizeIpInputs,
} from "../../lib/client/ip";
import { queryString } from "../../lib/client/query";
import { maskHalf, maskValue } from "../../lib/client/strings";
import { ApiError, apiFetch, authedFetch, unixTimestamp } from "../../lib/api";
import type {
  AppAdmin,
  AppInfo,
  AppKey,
  AuthSession,
  ConsoleConfig,
  KeyExpireResponse,
  KeyRotateResponse,
  TokenList,
  TokenRow,
  UsageBucket,
  UsageResponse,
} from "../../types";
import { UsageChart } from "./components/UsageChart";

const REMEMBER_EMAIL_KEY = "auth-console-remember-email";
const REMEMBER_PASSWORD_KEY = "auth-console-remember-password";
const DEFAULT_TIME_ZONE = process.env.NEXT_PUBLIC_TIMEZONE || "UTC";

const BUCKET_OPTIONS: { value: UsageBucket; label: string }[] = [
  { value: "month", label: "Month" },
  { value: "day", label: "Day" },
  { value: "hour", label: "Hour" },
  { value: "minute", label: "Minute" },
];

const USAGE_RANGE_LABELS: Record<UsageBucket, string> = {
  month: "last 12 months",
  day: "last 30 days",
  hour: "last 24 hours",
  minute: "last 1 hour",
};

type TokenStatusFilter = "all" | "active" | "inactive";
type TokenRevokeScope = "app" | "unique_key" | "session_id";

type ConsoleTokenRevokeResponse = {
  app_uid: number;
  unique_key: string | null;
  session_id: string | null;
  scope: string;
  revoked_count: number;
};

function activeStatus(row: { revoked: boolean; expired_at: string }): string {
  if (row.revoked) {
    return "revoked";
  }
  return parseApiDate(row.expired_at).getTime() > Date.now() ? "active" : "expired";
}

function tokenStatusClass(status: string): string {
  if (status === "active") {
    return "ok";
  }
  return status === "revoked" ? "danger" : "off";
}

function appKeyExpired(key: AppKey): boolean {
  if (!key.expired_at) {
    return false;
  }
  const expiresAt = parseApiDate(key.expired_at).getTime();
  return !Number.isNaN(expiresAt) && expiresAt <= Date.now();
}

function appKeyScheduled(key: AppKey): boolean {
  if (!key.expired_at) {
    return false;
  }
  const expiresAt = parseApiDate(key.expired_at).getTime();
  return !Number.isNaN(expiresAt) && expiresAt > Date.now();
}

function appKeyStatus(key: AppKey): "signing" | "scheduled" | "inactive" | "expired" {
  if (appKeyExpired(key)) {
    return "expired";
  }
  if (key.signing_enabled) {
    return "signing";
  }
  if (appKeyScheduled(key)) {
    return "scheduled";
  }
  return "inactive";
}

export default function ConsolePage() {
  const [config, setConfig] = useState<ConsoleConfig | null>(null);
  const [auth, setAuth] = useState<AuthSession | null>(null);
  const [booting, setBooting] = useState(true);
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [rememberEmail, setRememberEmail] = useState(false);
  const [rememberPassword, setRememberPassword] = useState(false);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [apps, setApps] = useState<AppInfo[]>([]);
  const [dashboardTokens, setDashboardTokens] = useState<TokenList>({ items: [], count: 0 });
  const [usage, setUsage] = useState<UsageResponse>({ bucket: "minute", items: [] });
  const [selectedAppUid, setSelectedAppUid] = useState<number | null>(null);
  const [currentUtcTime, setCurrentUtcTime] = useState(() => new Date());

  const [appFilter, setAppFilter] = useState("");
  const [tokenFilter, setTokenFilter] = useState("");
  const [tokenAppUid, setTokenAppUid] = useState("");
  const [tokenTyp, setTokenTyp] = useState("");
  const [tokenStatus, setTokenStatus] = useState<TokenStatusFilter>("active");
  const [usageBucket, setUsageBucket] = useState<UsageBucket>("minute");
  const [selectedToken, setSelectedToken] = useState<TokenRow | null>(null);
  const [tokenModalNotice, setTokenModalNotice] = useState<string | null>(null);
  const [tokenModalError, setTokenModalError] = useState<string | null>(null);

  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [manageModalOpen, setManageModalOpen] = useState(false);
  const [managedApp, setManagedApp] = useState<AppInfo | null>(null);
  const [managedAdmins, setManagedAdmins] = useState<AppAdmin[]>([]);
  const [managedKeys, setManagedKeys] = useState<AppKey[]>([]);
  const [managedAppName, setManagedAppName] = useState("");
  const [managedAllowedIps, setManagedAllowedIps] = useState<string[]>([""]);
  const [managedAccessMinutes, setManagedAccessMinutes] = useState("5");
  const [managedRefreshDays, setManagedRefreshDays] = useState("15");
  const [managedAdminEmail, setManagedAdminEmail] = useState("");
  const [showClientId, setShowClientId] = useState(false);
  const [showClientSecret, setShowClientSecret] = useState(false);
  const [manageNotice, setManageNotice] = useState<string | null>(null);
  const [manageError, setManageError] = useState<string | null>(null);
  const [appName, setAppName] = useState("");
  const [allowedIps, setAllowedIps] = useState<string[]>([""]);
  const [accessMinutes, setAccessMinutes] = useState("5");
  const [refreshDays, setRefreshDays] = useState("15");

  const timeZone = config?.timezone || DEFAULT_TIME_ZONE;
  const appsByUid = useMemo(() => new Map(apps.map((app) => [app.uid, app])), [apps]);

  useEffect(() => {
    void bootstrap();
  }, []);

  useEffect(() => {
    const timerId = window.setInterval(() => setCurrentUtcTime(new Date()), 1000);
    return () => window.clearInterval(timerId);
  }, []);

  useEffect(() => {
    const storedEmail = localStorage.getItem(REMEMBER_EMAIL_KEY);
    const storedPassword = localStorage.getItem(REMEMBER_PASSWORD_KEY);
    if (storedEmail) {
      setEmail(storedEmail);
      setRememberEmail(true);
    }
    if (storedPassword) {
      setPassword(storedPassword);
      setRememberPassword(true);
    }
  }, []);

  async function loadConfig(): Promise<ConsoleConfig> {
    const nextConfig = await apiFetch<ConsoleConfig>("/console/config");
    setConfig(nextConfig);
    return nextConfig;
  }

  function saveSession(nextAuth: AuthSession | null): void {
    setAuth(nextAuth);
  }

  async function ensureCurrentSession(): Promise<AuthSession> {
    const nextAuth = await apiFetch<AuthSession>("/console/session");
    saveSession(nextAuth);
    return nextAuth;
  }

  async function authed<T>(path: string, init: RequestInit = {}): Promise<T> {
    try {
      return await authedFetch<T>(path, init);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearSessionState();
      }
      throw err;
    }
  }

  function tokenQuery(appUid = tokenAppUid): string {
    return queryString({
      app_uid: appUid || undefined,
      q: tokenFilter.trim() || undefined,
      typ: tokenTyp || undefined,
      active_only:
        tokenStatus === "all" ? undefined : tokenStatus === "active" ? true : false,
      limit: 100,
    });
  }

  async function loadDashboard(options: { ensureSession?: boolean } = {}): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      if (options.ensureSession ?? true) {
        await ensureCurrentSession();
      }
      const [nextApps, nextTokens, nextUsage] = await Promise.all([
        authed<AppInfo[]>(
          `/console/apps${queryString({ q: appFilter.trim() || undefined, limit: 100 })}`,
        ),
        authed<TokenList>(`/console/tokens${tokenQuery()}`),
        authed<UsageResponse>(`/console/usage${queryString({ bucket: usageBucket })}`),
      ]);
      setApps(nextApps);
      setDashboardTokens(nextTokens);
      setUsage(nextUsage);
      setSelectedAppUid((current) =>
        current && nextApps.some((app) => app.uid === current) ? current : nextApps[0]?.uid ?? null,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function loadUsage(bucket: UsageBucket): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      const nextUsage = await authed<UsageResponse>(
        `/console/usage${queryString({ bucket })}`,
      );
      setUsage(nextUsage);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function bootstrap(): Promise<void> {
    setBooting(true);
    try {
      await loadConfig();
      try {
        await ensureCurrentSession();
        await loadDashboard({ ensureSession: false });
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 401)) {
          setError(errorMessage(err));
        }
        clearSessionState();
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBooting(false);
    }
  }

  async function submitAuth(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const body =
        mode === "signup"
          ? { email, password, name: name || null, timestamp: unixTimestamp() }
          : { email, password, timestamp: unixTimestamp() };
      const nextAuth = await apiFetch<AuthSession>(`/console/${mode}`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      if (mode === "login") {
        persistRememberedCredentials();
      }
      saveSession(nextAuth);
      await loadDashboard({ ensureSession: false });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function persistRememberedCredentials(): void {
    if (rememberEmail) {
      localStorage.setItem(REMEMBER_EMAIL_KEY, email);
    } else {
      localStorage.removeItem(REMEMBER_EMAIL_KEY);
    }

    if (rememberPassword) {
      localStorage.setItem(REMEMBER_PASSWORD_KEY, password);
    } else {
      localStorage.removeItem(REMEMBER_PASSWORD_KEY);
    }
  }

  function updateRememberEmail(checked: boolean): void {
    setRememberEmail(checked);
    if (!checked) {
      localStorage.removeItem(REMEMBER_EMAIL_KEY);
    }
  }

  function updateRememberPassword(checked: boolean): void {
    setRememberPassword(checked);
    if (!checked) {
      localStorage.removeItem(REMEMBER_PASSWORD_KEY);
    }
  }

  function updateIpInput(
    values: string[],
    setter: (nextValues: string[]) => void,
    index: number,
    value: string,
  ): void {
    setter(values.map((item, itemIndex) => (itemIndex === index ? value : item)));
  }

  function addIpInput(values: string[], setter: (nextValues: string[]) => void): void {
    setter([...values, ""]);
  }

  function removeIpInput(
    values: string[],
    setter: (nextValues: string[]) => void,
    index: number,
  ): void {
    const nextValues = values.filter((_, itemIndex) => itemIndex !== index);
    setter(nextValues.length ? nextValues : [""]);
  }

  async function createNewApp(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setNotice(null);
    const invalidIp = invalidIpValue(allowedIps);
    if (invalidIp) {
      setError(`Invalid allowed IP: ${invalidIp}`);
      return;
    }
    setBusy(true);
    try {
      const body = {
        name: appName,
        allowed_ips: normalizeIpInputs(allowedIps),
        access_token_expire_minutes: Number(accessMinutes) || null,
        refresh_token_expire_days: Number(refreshDays) || null,
        timestamp: unixTimestamp(),
      };
      const created = await authed<AppInfo>("/console/apps", {
        method: "POST",
        body: JSON.stringify(body),
      });
      setApps((current) => [created, ...current.filter((app) => app.uid !== created.uid)].slice(0, 100));
      setSelectedAppUid(created.uid);
      setTokenAppUid(String(created.uid));
      setAppFilter("");
      setUsage((current) => ({
        ...current,
        items: [
          {
            app_uid: created.uid,
            name: created.name,
            total: 0,
            points: [],
          },
          ...current.items.filter((item) => item.app_uid !== created.uid),
        ].slice(0, 100),
      }));
      setAppName("");
      setAllowedIps([""]);
      setCreateModalOpen(false);
      setNotice("App created");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitDashboardSearch(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    await loadDashboard();
  }

  function setManagedAppForm(app: AppInfo): void {
    setManagedApp(app);
    setManagedAppName(app.name);
    setManagedAllowedIps(ipInputRows(app.allowed_ips));
    setManagedAccessMinutes(String(app.access_token_expire_minutes));
    setManagedRefreshDays(String(app.refresh_token_expire_days));
  }

  async function selectApp(appUid: number): Promise<void> {
    setSelectedAppUid(appUid);
    setManageModalOpen(true);
    setBusy(true);
    setError(null);
    setManageNotice(null);
    setManageError(null);
    setManagedApp(null);
    setManagedAdmins([]);
    setManagedKeys([]);
    setManagedAdminEmail("");
    setShowClientId(false);
    setShowClientSecret(false);
    try {
      await ensureCurrentSession();
      const [nextApp, nextAdmins, nextKeys] = await Promise.all([
        authed<AppInfo>(`/console/apps/${appUid}`),
        authed<AppAdmin[]>(`/console/apps/${appUid}/admins`),
        authed<AppKey[]>(`/console/apps/${appUid}/keys`),
      ]);
      setManagedAppForm(nextApp);
      setManagedAdmins(nextAdmins);
      setManagedKeys(nextKeys);
    } catch (err) {
      setManageError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function updateManagedApp(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!managedApp) {
      return;
    }
    setManageError(null);
    setManageNotice(null);
    const invalidIp = invalidIpValue(managedAllowedIps);
    if (invalidIp) {
      setManageError(`Invalid allowed IP: ${invalidIp}`);
      return;
    }
    setBusy(true);
    try {
      const updated = await authed<AppInfo>(`/console/apps/${managedApp.uid}`, {
        method: "PATCH",
        body: JSON.stringify({
          name: managedAppName,
          allowed_ips: normalizeIpInputs(managedAllowedIps),
          access_token_expire_minutes: Number(managedAccessMinutes) || null,
          refresh_token_expire_days: Number(managedRefreshDays) || null,
          timestamp: unixTimestamp(),
        }),
      });
      setManagedAppForm(updated);
      setApps((current) =>
        current.map((app) => (app.uid === updated.uid ? { ...app, ...updated } : app)),
      );
      setUsage((current) => ({
        ...current,
        items: current.items.map((item) =>
          item.app_uid === updated.uid
            ? { ...item, name: updated.name }
            : item,
        ),
      }));
      setManageNotice("App updated");
    } catch (err) {
      setManageError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function removeManagedAdmin(admin: AppAdmin): Promise<void> {
    if (!managedApp || !managedApp.is_admin) {
      return;
    }
    setBusy(true);
    setManageError(null);
    setManageNotice(null);
    try {
      await authed(`/console/apps/${managedApp.uid}/admins/${admin.user_uid}/remove`, {
        method: "POST",
        body: JSON.stringify({ timestamp: unixTimestamp() }),
      });
      setManagedAdmins((current) =>
        current.filter((currentAdmin) => currentAdmin.user_uid !== admin.user_uid),
      );
      setManageNotice("Admin removed");
    } catch (err) {
      setManageError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function addManagedAdmin(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!managedApp) {
      return;
    }
    setBusy(true);
    setManageError(null);
    setManageNotice(null);
    try {
      const nextAdmin = await authed<AppAdmin>(`/console/apps/${managedApp.uid}/admins`, {
        method: "POST",
        body: JSON.stringify({
          email: managedAdminEmail,
          timestamp: unixTimestamp(),
        }),
      });
      setManagedAdmins((current) =>
        [nextAdmin, ...current.filter((admin) => admin.user_uid !== nextAdmin.user_uid)].sort(
          (a, b) => a.email.localeCompare(b.email),
        ),
      );
      setManagedAdminEmail("");
      setManageNotice("Admin added");
    } catch (err) {
      setManageError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function refreshManagedKeys(appUid: number): Promise<void> {
    const nextKeys = await authed<AppKey[]>(`/console/apps/${appUid}/keys`);
    setManagedKeys(nextKeys);
  }

  async function rotateManagedKey(): Promise<void> {
    if (!managedApp || !managedApp.is_admin) {
      return;
    }
    setBusy(true);
    setManageError(null);
    setManageNotice(null);
    try {
      const response = await authed<KeyRotateResponse>(
        `/console/apps/${managedApp.uid}/keys/rotate`,
        {
          method: "POST",
          body: JSON.stringify({ timestamp: unixTimestamp() }),
        },
      );
      await refreshManagedKeys(managedApp.uid);
      setManageNotice(
        `Key rotated: ${response.key.kid}. ${response.scheduled_old_key_count} old key(s) verify until ${formatDate(
          response.old_keys_expired_at,
          timeZone,
        )}`,
      );
    } catch (err) {
      setManageError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function expireManagedKey(key: AppKey): Promise<void> {
    if (!managedApp || !managedApp.is_admin || appKeyExpired(key)) {
      return;
    }
    setBusy(true);
    setManageError(null);
    setManageNotice(null);
    try {
      const response = await authed<KeyExpireResponse>(
        `/console/apps/${managedApp.uid}/keys/expire`,
        {
          method: "POST",
          body: JSON.stringify({ kid: key.kid, timestamp: unixTimestamp() }),
        },
      );
      await refreshManagedKeys(managedApp.uid);
      setManageNotice(`Key expired: ${response.key.kid}`);
    } catch (err) {
      setManageError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function changeUsageBucket(bucket: UsageBucket): Promise<void> {
    setUsageBucket(bucket);
    await loadUsage(bucket);
  }

  function clearSessionState(): void {
    saveSession(null);
    setApps([]);
    setDashboardTokens({ items: [], count: 0 });
    setUsage({ bucket: "minute", items: [] });
    setSelectedAppUid(null);
    closeTokenModal();
    setManageModalOpen(false);
    setManagedApp(null);
    setManagedAdmins([]);
    setManagedKeys([]);
    setManageNotice(null);
    setManageError(null);
  }

  function openTokenModal(token: TokenRow): void {
    setSelectedToken(token);
    setTokenModalNotice(null);
    setTokenModalError(null);
  }

  function closeTokenModal(): void {
    setSelectedToken(null);
    setTokenModalNotice(null);
    setTokenModalError(null);
  }

  async function logout(): Promise<void> {
    setBusy(true);
    setError(null);
    let logoutError: string | null = null;
    try {
      if (auth) {
        await authed<{ revoked_count: number }>("/console/logout", {
          method: "POST",
          body: JSON.stringify({ timestamp: unixTimestamp() }),
        });
      }
    } catch (err) {
      logoutError = errorMessage(err);
    } finally {
      clearSessionState();
      setBusy(false);
      if (logoutError) {
        setError(`Logout completed locally, but token revoke failed: ${logoutError}`);
      }
    }
  }

  function closeManageModal(): void {
    setManageModalOpen(false);
    setManageNotice(null);
    setManageError(null);
  }

  async function copyValue(
    value: string | null | undefined,
    successMessage: string,
    setSuccess: (message: string) => void,
    setFailure: (message: string) => void,
  ): Promise<void> {
    if (!value) {
      return;
    }
    try {
      await copyToClipboard(value);
      setFailure("");
      setSuccess(successMessage);
    } catch (err) {
      setFailure(errorMessage(err));
    }
  }

  function renderCopyButton(
    value: string | null | undefined,
    label: string,
    successMessage: string,
    onCopied: (message: string) => void,
    onCopyFailed: (message: string) => void,
  ) {
    return (
      <button
        aria-label={label}
        className="copy-button"
        disabled={!value}
        onClick={(event) => {
          event.stopPropagation();
          void copyValue(value, successMessage, onCopied, onCopyFailed);
        }}
        title={label}
        type="button"
      >
        <span aria-hidden="true" className="copy-icon" />
      </button>
    );
  }

  function renderSecretField(label: string, value: string | null | undefined, shown: boolean, onClick: () => void) {
    return (
      <label>
        {label}
        <div className="copyable-value">
          <button className="secret-toggle" onClick={onClick} type="button">
            <code>{shown ? value || "-" : maskValue(value)}</code>
          </button>
          {renderCopyButton(
            value,
            `Copy ${label}`,
            `${label} copied`,
            setManageNotice,
            setManageError,
          )}
        </div>
      </label>
    );
  }

  async function revokeSelectedToken(scope: TokenRevokeScope): Promise<void> {
    if (!selectedToken) {
      return;
    }
    const token = selectedToken;
    const body: { timestamp: number; unique_key?: string; session_id?: string } = {
      timestamp: unixTimestamp(),
    };
    if (scope === "unique_key" || scope === "session_id") {
      body.unique_key = token.unique_key;
    }
    if (scope === "session_id") {
      body.session_id = token.session_id;
    }

    setBusy(true);
    setTokenModalNotice(null);
    setTokenModalError(null);
    try {
      const response = await authed<ConsoleTokenRevokeResponse>(
        `/console/apps/${token.app_uid}/tokens/revoke`,
        {
          method: "POST",
          body: JSON.stringify(body),
        },
      );
      closeTokenModal();
      await loadDashboard({ ensureSession: false });
      setNotice(`Expired ${response.revoked_count} active token(s) by ${scope}`);
    } catch (err) {
      setTokenModalError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function renderTokenDetailValue(
    label: string,
    value: string,
    copyLabel?: string,
    successMessage?: string,
  ) {
    return (
      <div className="token-detail-field">
        <span>{label}</span>
        {copyLabel ? (
          <div className="copyable-value token-detail-value">
            <code>{value || "-"}</code>
            {renderCopyButton(
              value,
              copyLabel,
              successMessage || `${label} copied`,
              setTokenModalNotice,
              setTokenModalError,
            )}
          </div>
        ) : (
          <div className="token-detail-readonly">
            <code>{value || "-"}</code>
          </div>
        )}
      </div>
    );
  }

  function metadataValueText(value: unknown): string {
    if (value === null) {
      return "null";
    }
    if (typeof value === "string") {
      return value;
    }
    if (typeof value === "number" || typeof value === "boolean") {
      return String(value);
    }
    try {
      return JSON.stringify(value) ?? String(value);
    } catch {
      return String(value);
    }
  }

  function renderMetadataTable(meta: TokenRow["meta"]) {
    const rows = meta && typeof meta === "object" && !Array.isArray(meta) ? Object.entries(meta) : [];

    return (
      <section className="token-metadata-section">
        <div className="section-title">
          <h3>metadata(json)</h3>
        </div>
        {rows.length ? (
          <div className="table-wrap token-metadata-table">
            <table>
              <tbody>
                {rows.map(([key, value]) => (
                  <tr key={key}>
                    <th>{key}</th>
                    <td>
                      <code>{metadataValueText(value)}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty compact">No metadata</div>
        )}
      </section>
    );
  }

  function renderTokenModal() {
    if (!selectedToken) {
      return null;
    }

    const token = selectedToken;
    const app = appsByUid.get(token.app_uid);
    const statusValue = activeStatus(token);
    const canRevoke = app?.is_admin !== false;

    return (
      <div className="modal-backdrop" role="presentation" onMouseDown={closeTokenModal}>
        <section
          aria-modal="true"
          className="modal token-modal"
          role="dialog"
          onMouseDown={(event) => event.stopPropagation()}
        >
          <div className="modal-header">
            <div>
              <div className="token-modal-title">
                <h2>Token detail</h2>
                <span className={`status ${tokenStatusClass(statusValue)}`}>{statusValue}</span>
              </div>
              <span className="muted">{app?.name ?? `app ${token.app_uid}`} / {token.typ}</span>
            </div>
            <button className="ghost" onClick={closeTokenModal} type="button">
              Close
            </button>
          </div>
          {tokenModalNotice && <div className="alert">{tokenModalNotice}</div>}
          {tokenModalError && <div className="alert danger-text">{tokenModalError}</div>}
          {!canRevoke && (
            <div className="alert danger-text">Admin permission is required to expire tokens for this app.</div>
          )}
          <div className="token-detail-grid">
            {renderTokenDetailValue("App", `${app?.name ?? "unknown"} (uid ${token.app_uid})`)}
            {renderTokenDetailValue(
              "unique_key",
              token.unique_key,
              "Copy unique_key",
              "unique_key copied",
            )}
            {renderTokenDetailValue(
              "session_id",
              token.session_id,
              "Copy session_id",
              "session_id copied",
            )}
            {renderTokenDetailValue("Type", token.typ)}
            {renderTokenDetailValue("Created", formatDate(token.created_at, timeZone))}
            {renderTokenDetailValue("Expired", formatDate(token.expired_at, timeZone))}
          </div>
          <section className="token-expire-section">
            <div className="section-title">
              <h3>Expire tokens</h3>
            </div>
            <div className="action-row">
              <button
                className="danger"
                disabled={busy || !canRevoke}
                onClick={() => void revokeSelectedToken("app")}
                type="button"
              >
                Expire app
              </button>
              <button
                className="danger"
                disabled={busy || !canRevoke}
                onClick={() => void revokeSelectedToken("unique_key")}
                type="button"
              >
                Expire unique_key
              </button>
              <button
                className="danger"
                disabled={busy || !canRevoke}
                onClick={() => void revokeSelectedToken("session_id")}
                type="button"
              >
                Expire session_id
              </button>
            </div>
          </section>
          {renderMetadataTable(token.meta)}
        </section>
      </div>
    );
  }

  function renderAllowedIpInputs(
    label: string,
    values: string[],
    setter: (nextValues: string[]) => void,
  ) {
    return (
      <div className="ip-fieldset">
        <span>{label}</span>
        <div className="ip-input-list">
          {values.map((value, index) => {
            const trimmedValue = value.trim();
            const invalid = trimmedValue ? !isValidIpOrCidr(trimmedValue) : false;
            return (
              <div className="ip-input-row" key={index}>
                <input
                  aria-label={`${label} ${index + 1}`}
                  className={invalid ? "invalid" : ""}
                  placeholder="10.0.0.1 or 172.20.0.0/16"
                  value={value}
                  onChange={(event) =>
                    updateIpInput(values, setter, index, event.target.value)
                  }
                />
                <button
                  className="secondary icon-button"
                  disabled={busy || (values.length === 1 && !value)}
                  onClick={() => removeIpInput(values, setter, index)}
                  type="button"
                >
                  -
                </button>
              </div>
            );
          })}
        </div>
        <button
          className="secondary add-row-button"
          disabled={busy}
          onClick={() => addIpInput(values, setter)}
          type="button"
        >
          Add IP
        </button>
      </div>
    );
  }

  function renderUsageControls() {
    return (
      <div className="bucket-controls" role="group" aria-label="Usage period">
        {BUCKET_OPTIONS.map((option) => (
          <button
            className={usageBucket === option.value ? "active" : ""}
            disabled={busy}
            key={option.value}
            onClick={() => void changeUsageBucket(option.value)}
            type="button"
          >
            {option.label}
          </button>
        ))}
      </div>
    );
  }

  if (booting) {
    return (
      <main className="auth-shell">
        <div className="empty">Loading</div>
      </main>
    );
  }

  if (!auth) {
    return (
      <main className="auth-shell">
        <section className="auth-panel">
          <div className="auth-brand">
            <div>
              <div className="brand-mark">A</div>
              <h1>Auth Console</h1>
            </div>
          </div>
          <form className="auth-form" onSubmit={submitAuth}>
            <div>
              <h2>{mode === "login" ? "Login" : "Sign up"}</h2>
            </div>
            <div className="segmented">
              <button
                className={mode === "login" ? "active" : ""}
                type="button"
                onClick={() => setMode("login")}
              >
                Login
              </button>
              <button
                className={mode === "signup" ? "active" : ""}
                type="button"
                onClick={() => setMode("signup")}
              >
                Sign up
              </button>
            </div>
            <div className="form-grid">
              {mode === "signup" && (
                <label>
                  Name
                  <input value={name} onChange={(event) => setName(event.target.value)} />
                </label>
              )}
              <label>
                Email
                <input
                  autoComplete="email"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                  required
                  type="email"
                />
              </label>
              <label>
                Password
                <input
                  autoComplete={mode === "login" ? "current-password" : "new-password"}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  required
                  type="password"
                />
              </label>
              {mode === "login" && (
                <div className="remember-options">
                  <label className="remember-option">
                    <input
                      checked={rememberEmail}
                      onChange={(event) => updateRememberEmail(event.target.checked)}
                      type="checkbox"
                    />
                    Remember ID
                  </label>
                  <label className="remember-option">
                    <input
                      checked={rememberPassword}
                      onChange={(event) => updateRememberPassword(event.target.checked)}
                      type="checkbox"
                    />
                    Remember password
                  </label>
                </div>
              )}
            </div>
            {error && <div className="alert danger-text">{error}</div>}
            <button className="primary" disabled={busy} type="submit">
              {mode === "login" ? "Login" : "Create account"}
            </button>
          </form>
        </section>
      </main>
    );
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1>Auth Console</h1>
          <span className="muted timezone-clock">
            <span>timezone {timeZone}</span>
            <span>UTC {formatUtcClock(currentUtcTime)}</span>
          </span>
        </div>
        <div className="topbar-actions">
          <button
            className="primary"
            disabled={busy}
            onClick={() => setCreateModalOpen(true)}
            type="button"
          >
            Create app
          </button>
          <button className="secondary" disabled={busy} onClick={() => void loadDashboard()} type="button">
            Reload
          </button>
          <span className="user-chip">{auth.user.email}</span>
          <button className="secondary" disabled={busy} onClick={() => void logout()} type="button">
            Logout
          </button>
        </div>
      </header>

      <section className="content dashboard-content">
        {notice && <div className="alert">{notice}</div>}
        {error && <div className="alert danger-text">{error}</div>}
        <div className="dashboard-grid">
          <section className="panel dashboard-section">
            <div className="panel-header">
              <div>
                <h2>1. Apps</h2>
                <span className="muted">Latest {apps.length} of 100</span>
              </div>
            </div>
            <div className="panel-body">
              <form className="filter-row" onSubmit={submitDashboardSearch}>
                <input
                  aria-label="Filter apps"
                  placeholder="Filter by app name"
                  value={appFilter}
                  onChange={(event) => setAppFilter(event.target.value)}
                />
                <button className="secondary" disabled={busy} type="submit">
                  Search
                </button>
              </form>
              <div className="scroll-list">
                {apps.length ? (
                  apps.map((app) => (
                    <button
                      className={`app-item ${app.uid === selectedAppUid ? "active" : ""}`}
                      key={app.uid}
                      onClick={() => void selectApp(app.uid)}
                      type="button"
                    >
                      <strong>{app.name}</strong>
                      <small>{formatDate(app.created_at, timeZone)}</small>
                    </button>
                  ))
                ) : (
                  <div className="empty compact">No apps</div>
                )}
              </div>
            </div>
          </section>

          <section className="panel dashboard-section">
            <div className="panel-header">
              <div>
                <h2>2. Tokens</h2>
                <span className="muted">Latest {dashboardTokens.count} of 100</span>
              </div>
            </div>
            <div className="panel-body">
              <form className="filter-row token-filter-row" onSubmit={submitDashboardSearch}>
                <input
                  aria-label="Filter tokens"
                  placeholder="Filter tokens"
                  value={tokenFilter}
                  onChange={(event) => setTokenFilter(event.target.value)}
                />
                <select value={tokenAppUid} onChange={(event) => setTokenAppUid(event.target.value)}>
                  <option value="">all apps</option>
                  {apps.map((app) => (
                    <option key={app.uid} value={app.uid}>
                      {app.name}
                    </option>
                  ))}
                </select>
                <select value={tokenTyp} onChange={(event) => setTokenTyp(event.target.value)}>
                  <option value="">all types</option>
                  <option value="access">access</option>
                  <option value="refresh">refresh</option>
                </select>
                <select
                  value={tokenStatus}
                  onChange={(event) => setTokenStatus(event.target.value as TokenStatusFilter)}
                >
                  <option value="all">all status</option>
                  <option value="active">active</option>
                  <option value="inactive">revoked/expired</option>
                </select>
                <button className="secondary" disabled={busy} type="submit">
                  Search
                </button>
              </form>
              <div className="table-wrap scroll-table">
                <table>
                  <thead>
                    <tr>
                      <th>app</th>
                      <th>type</th>
                      <th>unique_key</th>
                      <th>session_id</th>
                      <th>status</th>
                      <th>created</th>
                      <th>expired</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dashboardTokens.items.map((token, index) => {
                      const statusValue = activeStatus(token);
                      return (
                        <tr
                          aria-label={`Open token details for ${token.unique_key}`}
                          className="token-row"
                          key={`${token.app_uid}-${token.typ}-${token.created_at}-${index}`}
                          onClick={() => openTokenModal(token)}
                          onKeyDown={(event) => {
                            if (event.key === "Enter" || event.key === " ") {
                              event.preventDefault();
                              openTokenModal(token);
                            }
                          }}
                          role="button"
                          tabIndex={0}
                        >
                          <td>{appsByUid.get(token.app_uid)?.name ?? token.app_uid}</td>
                          <td>{token.typ}</td>
                          <td>
                            <code>{token.unique_key}</code>
                          </td>
                          <td className="session-preview">
                            <code>{maskHalf(token.session_id)}</code>
                          </td>
                          <td>
                            <span className={`status ${tokenStatusClass(statusValue)}`}>
                              {statusValue}
                            </span>
                          </td>
                          <td>{formatDate(token.created_at, timeZone)}</td>
                          <td>{formatDate(token.expired_at, timeZone)}</td>
                        </tr>
                      );
                    })}
                    {!dashboardTokens.items.length && (
                      <tr>
                        <td colSpan={7}>No tokens</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          <section className="panel dashboard-section">
            <div className="panel-header">
              <div>
                <h2>3. Usage Graph</h2>
                <span className="muted">
                  {usage.bucket} / {USAGE_RANGE_LABELS[usage.bucket]} / top 6 apps
                </span>
              </div>
              {renderUsageControls()}
            </div>
            <div className="panel-body">
              <UsageChart usage={usage} />
            </div>
          </section>
        </div>
      </section>

      {renderTokenModal()}

      {createModalOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={() => setCreateModalOpen(false)}>
          <section
            aria-modal="true"
            className="modal"
            role="dialog"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Create app</h2>
              <button className="ghost" onClick={() => setCreateModalOpen(false)} type="button">
                Close
              </button>
            </div>
            <form className="form-grid" onSubmit={createNewApp}>
              <label>
                App name
                <input
                  value={appName}
                  onChange={(event) => setAppName(event.target.value)}
                  required
                />
              </label>
              {renderAllowedIpInputs("Allowed IPs", allowedIps, setAllowedIps)}
              <div className="two-grid">
                <label>
                  AT minutes
                  <input
                    min={1}
                    type="number"
                    value={accessMinutes}
                    onChange={(event) => setAccessMinutes(event.target.value)}
                  />
                </label>
                <label>
                  RT days
                  <input
                    min={1}
                    type="number"
                    value={refreshDays}
                    onChange={(event) => setRefreshDays(event.target.value)}
                  />
                </label>
              </div>
              <div className="modal-actions">
                <button className="secondary" onClick={() => setCreateModalOpen(false)} type="button">
                  Cancel
                </button>
                <button className="primary" disabled={busy} type="submit">
                  Create
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {manageModalOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={closeManageModal}>
          <section
            aria-modal="true"
            className="modal management-modal"
            role="dialog"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-header">
              <div>
                <h2>{managedApp?.name ?? "Manage app"}</h2>
                <span className="muted">uid {managedApp?.uid ?? selectedAppUid ?? "-"}</span>
              </div>
              <button className="ghost" onClick={closeManageModal} type="button">
                Close
              </button>
            </div>
            {manageNotice && <div className="alert">{manageNotice}</div>}
            {manageError && <div className="alert danger-text">{manageError}</div>}
            {!managedApp ? (
              <div className="empty compact">Loading</div>
            ) : (
              <div className="management-grid">
                <div className="secret-grid">
                  {renderSecretField("Client ID", managedApp.client_id, showClientId, () =>
                    setShowClientId((current) => !current),
                  )}
                  {renderSecretField(
                    "Client secret",
                    managedApp.client_secret,
                    showClientSecret,
                    () => setShowClientSecret((current) => !current),
                  )}
                </div>
                <form className="form-grid" onSubmit={updateManagedApp}>
                  <div className="dense-grid">
                    <label>
                      App name
                      <input
                        value={managedAppName}
                        onChange={(event) => setManagedAppName(event.target.value)}
                        required
                      />
                    </label>
                    <label>
                      AT minutes
                      <input
                        min={1}
                        type="number"
                        value={managedAccessMinutes}
                        onChange={(event) => setManagedAccessMinutes(event.target.value)}
                      />
                    </label>
                    <label>
                      RT days
                      <input
                        min={1}
                        type="number"
                        value={managedRefreshDays}
                        onChange={(event) => setManagedRefreshDays(event.target.value)}
                      />
                    </label>
                  </div>
                  {renderAllowedIpInputs(
                    "Allowed IPs",
                    managedAllowedIps,
                    setManagedAllowedIps,
                  )}
                  <div className="modal-actions">
                    <button className="primary" disabled={busy || !managedApp.is_admin} type="submit">
                      Save
                    </button>
                  </div>
                </form>

                <section className="admin-management">
                  <div className="section-title">
                    <h3>Admins</h3>
                    <span className={`status ${managedApp.is_admin ? "ok" : "off"}`}>
                      {managedApp.is_admin ? "admin" : "member"}
                    </span>
                  </div>
                  <form className="action-row" onSubmit={addManagedAdmin}>
                    <label>
                      Email
                      <input
                        type="email"
                        value={managedAdminEmail}
                        onChange={(event) => setManagedAdminEmail(event.target.value)}
                        required
                      />
                    </label>
                    <button className="primary" disabled={busy || !managedApp.is_admin} type="submit">
                      Add admin
                    </button>
                  </form>
                  <div className="admin-list">
                    {managedAdmins.length ? (
                      managedAdmins.map((admin) => (
                        <div className="admin-row" key={admin.user_uid}>
                          <div>
                            <strong>{admin.email}</strong>
                            <span>{admin.name || "-"}</span>
                          </div>
                          <div className="admin-row-actions">
                            <small>{formatDate(admin.created_at, timeZone)}</small>
                            <button
                              className="danger"
                              disabled={busy || !managedApp.is_admin || managedAdmins.length <= 1}
                              onClick={() => void removeManagedAdmin(admin)}
                              type="button"
                            >
                              Remove
                            </button>
                          </div>
                        </div>
                      ))
                    ) : (
                      <div className="empty compact">No admins</div>
                    )}
                  </div>
                </section>

                <section className="key-management">
                  <div className="section-title">
                    <h3>App keys</h3>
                    <button
                      className="primary"
                      disabled={busy || !managedApp.is_admin}
                      onClick={() => void rotateManagedKey()}
                      type="button"
                    >
                      Rotate key
                    </button>
                  </div>
                  <div className="key-list">
                    {managedKeys.length ? (
                      managedKeys.map((key) => {
                        const keyStatus = appKeyStatus(key);
                        const expired = keyStatus === "expired";
                        const expiryText = key.expired_at
                          ? `${expired ? "expired" : "verifies until"} ${formatDate(
                              key.expired_at,
                              timeZone,
                            )}`
                          : "expires -";
                        return (
                          <div className="key-row" key={key.kid}>
                            <div className="key-main">
                              <div className="key-id-row">
                                <code title={key.kid}>{key.kid}</code>
                                {renderCopyButton(
                                  key.kid,
                                  "Copy kid",
                                  "kid copied",
                                  setManageNotice,
                                  setManageError,
                                )}
                              </div>
                              <div className="key-meta">
                                <span>{key.alg}</span>
                                <span>{key.use}</span>
                                <span>created {formatDate(key.created_at, timeZone)}</span>
                                <span>{expiryText}</span>
                              </div>
                            </div>
                            <div className="key-actions">
                              <span
                                className={`status ${
                                  keyStatus === "signing"
                                    ? "ok"
                                    : keyStatus === "scheduled"
                                      ? "warn"
                                      : "off"
                                }`}
                              >
                                {keyStatus}
                              </span>
                              <button
                                className="danger"
                                disabled={busy || !managedApp.is_admin || expired}
                                onClick={() => void expireManagedKey(key)}
                                type="button"
                              >
                                Expire
                              </button>
                            </div>
                          </div>
                        );
                      })
                    ) : (
                      <div className="empty compact">No keys</div>
                    )}
                  </div>
                </section>
              </div>
            )}
          </section>
        </div>
      )}
    </main>
  );
}
