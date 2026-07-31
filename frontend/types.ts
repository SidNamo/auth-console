export type ConsoleConfig = {
  timezone: string;
};

export type User = {
  uid: number;
  email: string;
  name: string | null;
  created_at: string;
};

export type AuthSession = {
  expires_in: number;
  refresh_expires_in: number;
  issued_at: number;
  access_expires_at: number;
  refresh_expires_at: number;
  user: User;
};

export type AppInfo = {
  uid: number;
  name: string;
  client_id?: string;
  client_secret?: string | null;
  allowed_ips: string[] | null;
  access_token_expire_minutes: number;
  refresh_token_expire_days: number;
  created_at: string;
  updated_at: string;
  is_admin: boolean;
};

export type AppKey = {
  kid: string;
  alg: string;
  use: string;
  signing_enabled: boolean;
  created_at: string;
  expired_at: string | null;
};

export type KeyRotateResponse = {
  key: AppKey;
  old_keys_expired_at: string;
  scheduled_old_key_count: number;
  access_token_expire_minutes: number;
  refresh_token_expire_days: number;
};

export type KeyExpireResponse = {
  key: AppKey;
  expired_key_count: number;
};

export type AppAdmin = {
  user_uid: number;
  email: string;
  name: string | null;
  is_admin: boolean;
  created_at: string;
};

export type TokenRow = {
  app_uid: number;
  typ: string;
  unique_key: string;
  session_id: string;
  meta: Record<string, unknown> | null;
  revoked: boolean;
  created_at: string;
  expired_at: string;
};

export type TokenList = {
  items: TokenRow[];
  count: number;
};

export type UsageBucket = "month" | "day" | "hour" | "minute";

export type UsagePoint = {
  bucket: string;
  count: number;
};

export type AppUsage = {
  app_uid: number;
  name: string;
  total: number;
  points: UsagePoint[];
};

export type UsageResponse = {
  bucket: UsageBucket;
  items: AppUsage[];
};
