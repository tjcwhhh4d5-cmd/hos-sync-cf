export const APP_VERSION = '0.1.0';
export const PROTOCOL_VERSION = 1;
export const ADMIN_SESSION_COOKIE = 'hos_admin_sid';
export const ADMIN_SESSION_TTL_MS = 12 * 3600 * 1000;
export const LAST_SEEN_THROTTLE_MS = 15 * 60 * 1000;
export const RATE_LIMIT_WINDOW_MS = 60 * 1000;

function parseBool(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const lower = String(value).trim().toLowerCase();
  return lower === '1' || lower === 'true' || lower === 'yes' || lower === 'on';
}

function parseIntEnv(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const n = Number.parseInt(String(value).trim(), 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function clampInt(value, min, max, fallback) {
  const n = Number.parseInt(String(value ?? fallback), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

export function defaultRuntimeSettings(env = {}) {
  const mode = String(env.HOS_SYNC_MODE || 'single').trim().toLowerCase() === 'multi'
    ? 'multi'
    : 'single';
  const defaultQuotaMb = mode === 'multi' ? 16 : 64;
  return {
    mode,
    allow_register: parseBool(env.HOS_ALLOW_REGISTER, mode === 'single'),
    public_stats: parseBool(env.HOS_PUBLIC_STATS, false),
    trust_proxy: parseBool(env.HOS_TRUST_PROXY, false),
    cors_allowed_origin: String(env.HOS_CORS_ORIGIN || '').trim(),
    auth_rate_limit_per_min: clampInt(env.HOS_AUTH_RATE_LIMIT_PER_MIN, 0, 600, 15),
    max_user_quota_mb: clampInt(env.HOS_MAX_USER_QUOTA_MB, 0, 102_400, defaultQuotaMb),
    max_devices_per_user: clampInt(env.HOS_MAX_DEVICES_PER_USER, 0, 100, 10),
    tombstone_retention_days: clampInt(env.HOS_TOMBSTONE_RETENTION_DAYS, 7, 3650, 90),
  };
}

export function getPayloadLimits(env = {}, mode = 'single') {
  const defaultBlobBytes = mode === 'multi' ? 8 * 1024 * 1024 : 32 * 1024 * 1024;
  return {
    maxPayloadBytes: parseIntEnv(env.HOS_MAX_PAYLOAD_BYTES, 4 * 1024 * 1024),
    maxBlobBytes: parseIntEnv(env.HOS_MAX_BLOB_BYTES, defaultBlobBytes),
  };
}

export function normalizeRuntimeSettings(incoming, fallback = defaultRuntimeSettings()) {
  const mode = incoming?.mode === 'multi' ? 'multi' : 'single';
  return {
    mode,
    allow_register: Boolean(incoming?.allow_register),
    public_stats: Boolean(incoming?.public_stats),
    trust_proxy: Boolean(incoming?.trust_proxy),
    cors_allowed_origin: String(incoming?.cors_allowed_origin ?? '').trim(),
    auth_rate_limit_per_min: clampInt(
      incoming?.auth_rate_limit_per_min,
      0,
      600,
      fallback.auth_rate_limit_per_min,
    ),
    max_user_quota_mb: clampInt(
      incoming?.max_user_quota_mb,
      0,
      102_400,
      fallback.max_user_quota_mb,
    ),
    max_devices_per_user: clampInt(
      incoming?.max_devices_per_user,
      0,
      100,
      fallback.max_devices_per_user,
    ),
    tombstone_retention_days: clampInt(
      incoming?.tombstone_retention_days,
      7,
      3650,
      fallback.tombstone_retention_days,
    ),
  };
}

export function sanitizeLabel(raw, fallback) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return fallback;
  return Array.from(trimmed).slice(0, 64).join('');
}
