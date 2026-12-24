import {
  ADMIN_SESSION_TTL_MS,
  LAST_SEEN_THROTTLE_MS,
  RATE_LIMIT_WINDOW_MS,
  defaultRuntimeSettings,
  sanitizeLabel,
} from './config.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hashAdminPassword,
  isValidCollectionName,
  isValidSha256Hex,
  newDeviceToken,
  newShortPairCode,
  newUuidV4,
  randomBytes,
  sha256Hex,
} from './crypto.js';
import { Errors } from './errors.js';

const SETTING_RUNTIME_JSON = 'runtime_settings_json';
const SETTING_PRELOGIN_SECRET = 'prelogin_hmac_secret_b64';
const SETTING_ADMIN_HASH = 'admin_password_hash_hex';
const SETTING_ADMIN_SALT = 'admin_password_salt_hex';

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS server_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    auth_verifier_hex TEXT NOT NULL,
    verifier_salt_hex TEXT NOT NULL,
    kdf_salt_b64 TEXT NOT NULL,
    current_rev INTEGER NOT NULL DEFAULT 0,
    record_bytes INTEGER NOT NULL DEFAULT 0,
    blob_bytes INTEGER NOT NULL DEFAULT 0,
    min_retained_rev INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
  )`,
  'CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id)',
  `CREATE TABLE IF NOT EXISTS pairing_codes (
    code TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_key_b64 TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  'CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires ON pairing_codes(expires_at)',
  `CREATE TABLE IF NOT EXISTS sync_records (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    collection TEXT NOT NULL,
    record_id TEXT NOT NULL,
    rev INTEGER NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    client_updated_at INTEGER NOT NULL,
    updated_by_device TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    server_updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, collection, record_id)
  )`,
  'CREATE INDEX IF NOT EXISTS idx_sync_records_user_rev ON sync_records(user_id, rev)',
  'CREATE INDEX IF NOT EXISTS idx_sync_records_deleted_updated ON sync_records(server_updated_at) WHERE deleted = 1',
  `CREATE TABLE IF NOT EXISTS user_blobs (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, sha256)
  )`,
  'CREATE INDEX IF NOT EXISTS idx_user_blobs_sha256 ON user_blobs(sha256)',
  `CREATE TABLE IF NOT EXISTS user_rev_anchors (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rev INTEGER NOT NULL,
    anchor TEXT NOT NULL,
    PRIMARY KEY (user_id, rev)
  )`,
  `CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL
  )`,
];

const initializedDbs = new WeakMap();

export async function ensureInitialized(env) {
  const db = env?.DB;
  if (!db) {
    throw Errors.storage('D1 binding DB is not configured');
  }

  let promise = initializedDbs.get(db);
  if (!promise) {
    promise = (async () => {
      await db.batch(SCHEMA_STATEMENTS.map((sql) => db.prepare(sql)));
      const initialPassword = String(env.HOS_ADMIN_PASSWORD || '').trim();
      if (initialPassword.length >= 8) {
        const existing = await db
          .prepare('SELECT value FROM server_settings WHERE key = ?1')
          .bind(SETTING_ADMIN_HASH)
          .first();
        if (!existing?.value) {
          const { hashHex, saltHex } = await hashAdminPassword(initialPassword);
          const now = Date.now();
          await db.batch([
            db
              .prepare(
                `INSERT OR IGNORE INTO server_settings (key, value, updated_at)
                 VALUES (?1, ?2, ?3)`,
              )
              .bind(SETTING_ADMIN_HASH, hashHex, now),
            db
              .prepare(
                `INSERT OR IGNORE INTO server_settings (key, value, updated_at)
                 VALUES (?1, ?2, ?3)`,
              )
              .bind(SETTING_ADMIN_SALT, saltHex, now),
          ]);
        }
      }
    })().catch((err) => {
      initializedDbs.delete(db);
      throw err;
    });
    initializedDbs.set(db, promise);
  }

  await promise;
  return new SyncStore(db, env);
}

function isUniqueConstraintError(err) {
  const msg = String(err?.message || err || '');
  return msg.includes('UNIQUE constraint failed') || msg.includes('SQLITE_CONSTRAINT');
}

function recordKey(collection, recordId) {
  return `${collection}\0${recordId}`;
}

export class SyncStore {
  constructor(db, env = {}) {
    this.db = db;
    this.env = env;
  }

  async getRuntimeSettings() {
    const defaults = defaultRuntimeSettings(this.env);
    const row = await this.db
      .prepare('SELECT value FROM server_settings WHERE key = ?1')
      .bind(SETTING_RUNTIME_JSON)
      .first();

    if (row?.value) {
      try {
        const parsed = JSON.parse(row.value);
        if (parsed && typeof parsed === 'object') {
          return {
            mode: parsed.mode === 'multi' ? 'multi' : 'single',
            allow_register: Boolean(parsed.allow_register),
            public_stats: Boolean(parsed.public_stats),
            trust_proxy: Boolean(parsed.trust_proxy),
            cors_allowed_origin: String(parsed.cors_allowed_origin ?? ''),
            auth_rate_limit_per_min: Number.isFinite(Number(parsed.auth_rate_limit_per_min))
              ? Number(parsed.auth_rate_limit_per_min)
              : defaults.auth_rate_limit_per_min,
            max_user_quota_mb: Number.isFinite(Number(parsed.max_user_quota_mb))
              ? Number(parsed.max_user_quota_mb)
              : defaults.max_user_quota_mb,
            max_devices_per_user: Number.isFinite(Number(parsed.max_devices_per_user))
              ? Number(parsed.max_devices_per_user)
              : defaults.max_devices_per_user,
            tombstone_retention_days: Number.isFinite(Number(parsed.tombstone_retention_days))
              ? Number(parsed.tombstone_retention_days)
              : defaults.tombstone_retention_days,
          };
        }
      } catch {
        // Fall through to reinitialize defaults.
      }
    }

    await this.db
      .prepare(
        `INSERT OR IGNORE INTO server_settings (key, value, updated_at)
         VALUES (?1, ?2, ?3)`,
      )
      .bind(SETTING_RUNTIME_JSON, JSON.stringify(defaults), Date.now())
      .run();
    return defaults;
  }

  async saveRuntimeSettings(next) {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO server_settings (key, value, updated_at)
         VALUES (?1, ?2, ?3)`,
      )
      .bind(SETTING_RUNTIME_JSON, JSON.stringify(next), Date.now())
      .run();
    return next;
  }

  async getPreloginSecret() {
    const row = await this.db
      .prepare('SELECT value FROM server_settings WHERE key = ?1')
      .bind(SETTING_PRELOGIN_SECRET)
      .first();
    if (row?.value) {
      try {
        const bytes = base64ToBytes(row.value);
        if (bytes.length === 32) return bytes;
      } catch {
        // Regenerate if corrupted.
      }
    }
    const secret = randomBytes(32);
    await this.db
      .prepare(
        `INSERT OR IGNORE INTO server_settings (key, value, updated_at)
         VALUES (?1, ?2, ?3)`,
      )
      .bind(SETTING_PRELOGIN_SECRET, bytesToBase64(secret), Date.now())
      .run();

    const stored = await this.db
      .prepare('SELECT value FROM server_settings WHERE key = ?1')
      .bind(SETTING_PRELOGIN_SECRET)
      .first();
    if (stored?.value) {
      const bytes = base64ToBytes(stored.value);
      if (bytes.length === 32) return bytes;
    }
    return secret;
  }

  async checkRateLimit(bucketKey, maxRequests, now = Date.now()) {
    if (!maxRequests || maxRequests <= 0) return;

    const row = await this.db
      .prepare(
        `INSERT INTO rate_limits (bucket_key, window_start, count)
         VALUES (?1, ?2, 1)
         ON CONFLICT(bucket_key) DO UPDATE SET
           window_start = CASE
             WHEN (?2 - rate_limits.window_start) >= ?3 THEN ?2
             ELSE rate_limits.window_start
           END,
           count = CASE
             WHEN (?2 - rate_limits.window_start) >= ?3 THEN 1
             ELSE rate_limits.count + 1
           END
         RETURNING count`,
      )
      .bind(bucketKey, now, RATE_LIMIT_WINDOW_MS)
      .first();

    if (row && Number(row.count) > maxRequests) {
      throw Errors.rateLimited(
        `请求过于频繁，请 1 分钟后再试（上限 ${maxRequests} 次/分钟）`,
      );
    }
  }

  // ==================== Admin ====================

  async isAdminConfigured() {
    const row = await this.db
      .prepare('SELECT value FROM server_settings WHERE key = ?1')
      .bind(SETTING_ADMIN_HASH)
      .first();
    return Boolean(row?.value);
  }

  async getAdminPasswordRecord() {
    const { results } = await this.db
      .prepare('SELECT key, value FROM server_settings WHERE key IN (?1, ?2)')
      .bind(SETTING_ADMIN_HASH, SETTING_ADMIN_SALT)
      .all();
    let hash = '';
    let salt = '';
    for (const row of results || []) {
      if (row.key === SETTING_ADMIN_HASH) hash = row.value || '';
      if (row.key === SETTING_ADMIN_SALT) salt = row.value || '';
    }
    if (!hash || !salt) return null;
    return { hashHex: hash, saltHex: salt };
  }

  async saveAdminPasswordHash(hashHex, saltHex, onlyIfUnset = false) {
    if (onlyIfUnset && (await this.isAdminConfigured())) {
      throw Errors.forbidden('管理员密码已初始化，请直接登录');
    }
    const now = Date.now();
    await this.db.batch([
      this.db
        .prepare(
          `INSERT OR REPLACE INTO server_settings (key, value, updated_at)
           VALUES (?1, ?2, ?3)`,
        )
        .bind(SETTING_ADMIN_HASH, hashHex, now),
      this.db
        .prepare(
          `INSERT OR REPLACE INTO server_settings (key, value, updated_at)
           VALUES (?1, ?2, ?3)`,
        )
        .bind(SETTING_ADMIN_SALT, saltHex, now),
    ]);
  }

  async createAdminSession() {
    const raw = bytesToHex(randomBytes(32));
    const hash = await sha256Hex(raw);
    const now = Date.now();
    const expires = now + ADMIN_SESSION_TTL_MS;
    await this.db.batch([
      this.db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?1').bind(now),
      this.db
        .prepare(
          `INSERT INTO admin_sessions (token_hash, created_at, expires_at)
           VALUES (?1, ?2, ?3)`,
        )
        .bind(hash, now, expires),
    ]);
    return raw;
  }

  async validateAdminSession(rawToken) {
    if (!rawToken) return false;
    const hash = await sha256Hex(rawToken);
    const row = await this.db
      .prepare('SELECT expires_at FROM admin_sessions WHERE token_hash = ?1')
      .bind(hash)
      .first();
    return Boolean(row && Number(row.expires_at) > Date.now());
  }

  async deleteAdminSession(rawToken) {
    if (!rawToken) return;
    const hash = await sha256Hex(rawToken);
    await this.db
      .prepare('DELETE FROM admin_sessions WHERE token_hash = ?1')
      .bind(hash)
      .run();
  }

  async revokeOtherAdminSessions(keepRawToken) {
    const keepHash = await sha256Hex(keepRawToken);
    await this.db
      .prepare('DELETE FROM admin_sessions WHERE token_hash != ?1')
      .bind(keepHash)
      .run();
  }

  async adminOverviewStats() {
    const [u, d, r, b] = await this.db.batch([
      this.db.prepare('SELECT COUNT(*) AS c FROM users'),
      this.db.prepare('SELECT COUNT(*) AS c FROM devices'),
      this.db.prepare('SELECT COUNT(*) AS c FROM sync_records'),
      this.db.prepare('SELECT COALESCE(SUM(record_bytes + blob_bytes), 0) AS s FROM users'),
    ]);
    return {
      user_count: Number(u.results?.[0]?.c || 0),
      device_count: Number(d.results?.[0]?.c || 0),
      record_count: Number(r.results?.[0]?.c || 0),
      total_storage_bytes: Math.max(0, Number(b.results?.[0]?.s || 0)),
    };
  }

  async adminListUsers() {
    const [usersRes, devicesRes] = await this.db.batch([
      this.db.prepare(
        `SELECT u.id, u.username, u.current_rev, u.created_at,
                (SELECT COUNT(*) FROM sync_records sr WHERE sr.user_id = u.id) AS record_count,
                (u.record_bytes + u.blob_bytes) AS storage_bytes
         FROM users u
         ORDER BY u.created_at ASC`,
      ),
      this.db.prepare(
        `SELECT id, user_id, name, platform, created_at, last_seen_at
         FROM devices
         ORDER BY last_seen_at DESC`,
      ),
    ]);

    const devicesByUser = new Map();
    for (const dev of devicesRes.results || []) {
      const list = devicesByUser.get(dev.user_id) || [];
      list.push({
        device_id: dev.id,
        device_name: dev.name,
        platform: dev.platform,
        created_at: Number(dev.created_at),
        last_seen_at: Number(dev.last_seen_at),
      });
      devicesByUser.set(dev.user_id, list);
    }

    return (usersRes.results || []).map((u) => ({
      user_id: u.id,
      username: u.username,
      current_rev: Number(u.current_rev),
      created_at: Number(u.created_at),
      record_count: Number(u.record_count || 0),
      storage_bytes: Math.max(0, Number(u.storage_bytes || 0)),
      devices: devicesByUser.get(u.id) || [],
    }));
  }

  async adminDeleteUser(userId) {
    const blobRes = await this.db
      .prepare('SELECT sha256 FROM user_blobs WHERE user_id = ?1')
      .bind(userId)
      .all();
    const hashes = (blobRes.results || []).map((r) => r.sha256);
    const del = await this.db
      .prepare('DELETE FROM users WHERE id = ?1')
      .bind(userId)
      .run();
    if (!del.meta?.changes) {
      throw Errors.notFound('用户不存在');
    }
    return hashes;
  }

  async adminRevokeAnyDevice(deviceId) {
    const del = await this.db
      .prepare('DELETE FROM devices WHERE id = ?1')
      .bind(deviceId)
      .run();
    if (!del.meta?.changes) {
      throw Errors.notFound('设备不存在');
    }
  }

  // ==================== Auth & Devices ====================

  async userCount() {
    const row = await this.db.prepare('SELECT COUNT(*) AS c FROM users').first();
    return Number(row?.c || 0);
  }

  async recordCount() {
    const row = await this.db.prepare('SELECT COUNT(*) AS c FROM sync_records').first();
    return Number(row?.c || 0);
  }

  async createUserAndDevice({
    username,
    verifierHex,
    verifierSaltHex,
    kdfSaltB64,
    deviceName,
    platform,
    singleUserOnly,
  }) {
    const cleanUser = String(username ?? '').trim();
    if (cleanUser.length < 2 || cleanUser.length > 64) {
      throw Errors.invalidInput('username must be 2..=64 characters');
    }

    const userId = newUuidV4();
    const deviceId = newUuidV4();
    const rawToken = newDeviceToken();
    const tokenHash = await sha256Hex(rawToken);
    const now = Date.now();
    const safeDeviceName = sanitizeLabel(deviceName, 'HosPlayer Device');
    const safePlatform = sanitizeLabel(platform, 'unknown');

    try {
      const insertUserStmt = singleUserOnly
        ? this.db
            .prepare(
              `INSERT INTO users (
                 id, username, auth_verifier_hex, verifier_salt_hex, kdf_salt_b64,
                 current_rev, record_bytes, blob_bytes, min_retained_rev, created_at
               )
               SELECT ?1, ?2, ?3, ?4, ?5, 0, 0, 0, 0, ?6
               WHERE NOT EXISTS (SELECT 1 FROM users)`,
            )
            .bind(userId, cleanUser, verifierHex, verifierSaltHex, kdfSaltB64, now)
        : this.db
            .prepare(
              `INSERT INTO users (
                 id, username, auth_verifier_hex, verifier_salt_hex, kdf_salt_b64,
                 current_rev, record_bytes, blob_bytes, min_retained_rev, created_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0, 0, ?6)`,
            )
            .bind(userId, cleanUser, verifierHex, verifierSaltHex, kdfSaltB64, now);

      const insertDeviceStmt = this.db
        .prepare(
          `INSERT INTO devices (id, user_id, name, platform, token_hash, created_at, last_seen_at)
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6
           WHERE EXISTS (SELECT 1 FROM users WHERE id = ?2)`,
        )
        .bind(deviceId, userId, safeDeviceName, safePlatform, tokenHash, now);

      const [userRes] = await this.db.batch([insertUserStmt, insertDeviceStmt]);
      if (!userRes.meta?.changes) {
        if (singleUserOnly) {
          throw Errors.forbidden('server is in single-user mode and already has an owner account');
        }
        throw Errors.conflict('username already exists');
      }
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        throw Errors.conflict('username already exists');
      }
      throw err;
    }

    return {
      user_id: userId,
      username: cleanUser,
      device_id: deviceId,
      device_token: rawToken,
      kdf_salt_b64: kdfSaltB64,
      current_rev: 0,
    };
  }

  async findPrelogin(username) {
    const clean = String(username ?? '').trim();
    const row = await this.db
      .prepare('SELECT username, kdf_salt_b64 FROM users WHERE username = ?1')
      .bind(clean)
      .first();
    if (!row) return null;
    return {
      username: row.username,
      kdf_salt_b64: row.kdf_salt_b64,
    };
  }

  async findUserForLogin(username) {
    const clean = String(username ?? '').trim();
    const row = await this.db
      .prepare(
        `SELECT id, username, auth_verifier_hex, verifier_salt_hex, kdf_salt_b64, current_rev
         FROM users WHERE username = ?1`,
      )
      .bind(clean)
      .first();
    if (!row) return null;
    return {
      user_id: row.id,
      username: row.username,
      auth_verifier_hex: row.auth_verifier_hex,
      verifier_salt_hex: row.verifier_salt_hex,
      kdf_salt_b64: row.kdf_salt_b64,
      current_rev: Number(row.current_rev),
    };
  }

  async buildEvictionStatements(userId, maxDevicesPerUser) {
    const cap = Number(maxDevicesPerUser || 0);
    if (cap <= 0) return [];
    const { results } = await this.db
      .prepare(
        `SELECT id FROM devices
         WHERE user_id = ?1
         ORDER BY last_seen_at ASC, created_at ASC`,
      )
      .bind(userId)
      .all();
    const existing = results || [];
    if (existing.length < cap) return [];
    const toRemove = existing.length + 1 - cap;
    return existing
      .slice(0, toRemove)
      .map((row) =>
        this.db.prepare('DELETE FROM devices WHERE id = ?1 AND user_id = ?2').bind(row.id, userId),
      );
  }

  async registerDeviceForUser(user, deviceName, platform, maxDevicesPerUser) {
    const deviceId = newUuidV4();
    const rawToken = newDeviceToken();
    const tokenHash = await sha256Hex(rawToken);
    const now = Date.now();
    const safeDeviceName = sanitizeLabel(deviceName, 'HosPlayer Device');
    const safePlatform = sanitizeLabel(platform, 'unknown');

    const evictions = await this.buildEvictionStatements(user.user_id, maxDevicesPerUser);
    await this.db.batch([
      ...evictions,
      this.db
        .prepare(
          `INSERT INTO devices (id, user_id, name, platform, token_hash, created_at, last_seen_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)`,
        )
        .bind(deviceId, user.user_id, safeDeviceName, safePlatform, tokenHash, now),
    ]);

    return {
      user_id: user.user_id,
      username: user.username,
      device_id: deviceId,
      device_token: rawToken,
      kdf_salt_b64: user.kdf_salt_b64,
      current_rev: user.current_rev,
    };
  }

  async authenticateDeviceToken(tokenHash) {
    const row = await this.db
      .prepare(
        `SELECT d.user_id, u.username, d.id AS device_id, d.last_seen_at
         FROM devices d
         JOIN users u ON u.id = d.user_id
         WHERE d.token_hash = ?1`,
      )
      .bind(tokenHash)
      .first();
    if (!row) {
      throw Errors.unauthorized('invalid or revoked device token');
    }
    return {
      user_id: row.user_id,
      username: row.username,
      device_id: row.device_id,
      last_seen_at: Number(row.last_seen_at || 0),
    };
  }

  async touchDeviceLastSeenIfStale(deviceId, lastSeenAt, now = Date.now()) {
    if (now - Number(lastSeenAt || 0) < LAST_SEEN_THROTTLE_MS) {
      return false;
    }
    await this.db
      .prepare(
        `UPDATE devices
         SET last_seen_at = MAX(last_seen_at, ?1)
         WHERE id = ?2 AND last_seen_at < ?3`,
      )
      .bind(now, deviceId, now - LAST_SEEN_THROTTLE_MS)
      .run();
    return true;
  }

  async listDevices(userId, currentDeviceId) {
    const { results } = await this.db
      .prepare(
        `SELECT id, name, platform, created_at, last_seen_at
         FROM devices WHERE user_id = ?1
         ORDER BY last_seen_at DESC`,
      )
      .bind(userId)
      .all();
    return (results || []).map((r) => ({
      device_id: r.id,
      device_name: r.name,
      platform: r.platform,
      created_at: Number(r.created_at),
      last_seen_at: Number(r.last_seen_at),
      is_current: r.id === currentDeviceId,
    }));
  }

  async revokeDevice(userId, targetDeviceId) {
    const del = await this.db
      .prepare('DELETE FROM devices WHERE id = ?1 AND user_id = ?2')
      .bind(targetDeviceId, userId)
      .run();
    if (!del.meta?.changes) {
      throw Errors.notFound('device not found');
    }
  }

  async createPairingCode(userId, wrappedKeyB64, ttlSeconds = 300) {
    if (typeof wrappedKeyB64 !== 'string' || wrappedKeyB64.trim().length === 0) {
      throw Errors.invalidInput('wrapped_key_b64 is required');
    }
    const rawTtl = Number(ttlSeconds);
    const ttl = Number.isFinite(rawTtl) ? Math.min(900, Math.max(30, Math.floor(rawTtl))) : 300;
    const now = Date.now();
    const expiresAt = now + ttl * 1000;
    const code = newShortPairCode();

    await this.db.batch([
      this.db.prepare('DELETE FROM pairing_codes WHERE expires_at <= ?1').bind(now),
      this.db
        .prepare(
          `INSERT INTO pairing_codes (code, user_id, wrapped_key_b64, expires_at, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5)`,
        )
        .bind(code, userId, wrappedKeyB64, expiresAt, now),
    ]);

    return { pair_code: code, expires_at: expiresAt };
  }

  async claimPairingCode(pairCode, deviceName, platform, maxDevicesPerUser) {
    const normalized = String(pairCode ?? '').trim().toUpperCase();
    if (!normalized) {
      throw Errors.unauthorized('invalid or already-used pairing code');
    }
    const now = Date.now();

    const row = await this.db
      .prepare(
        `SELECT p.user_id, p.wrapped_key_b64, p.expires_at,
                u.username, u.kdf_salt_b64, u.current_rev
         FROM pairing_codes p
         JOIN users u ON u.id = p.user_id
         WHERE p.code = ?1`,
      )
      .bind(normalized)
      .first();

    if (!row) {
      throw Errors.unauthorized('invalid or already-used pairing code');
    }

    // Consume atomically so concurrent claims cannot redeem the same code twice.
    const consumed = await this.db
      .prepare('DELETE FROM pairing_codes WHERE code = ?1')
      .bind(normalized)
      .run();
    if (!consumed.meta?.changes) {
      throw Errors.unauthorized('invalid or already-used pairing code');
    }

    if (Number(row.expires_at) <= now) {
      throw Errors.unauthorized('pairing code has expired');
    }

    const deviceId = newUuidV4();
    const rawToken = newDeviceToken();
    const tokenHash = await sha256Hex(rawToken);
    const safeDeviceName = sanitizeLabel(deviceName, 'Paired HosPlayer Device');
    const safePlatform = sanitizeLabel(platform, 'unknown');

    const evictions = await this.buildEvictionStatements(row.user_id, maxDevicesPerUser);
    await this.db.batch([
      ...evictions,
      this.db
        .prepare(
          `INSERT INTO devices (id, user_id, name, platform, token_hash, created_at, last_seen_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)`,
        )
        .bind(deviceId, row.user_id, safeDeviceName, safePlatform, tokenHash, now),
    ]);

    return {
      user_id: row.user_id,
      username: row.username,
      device_id: deviceId,
      device_token: rawToken,
      kdf_salt_b64: row.kdf_salt_b64,
      wrapped_key_b64: row.wrapped_key_b64,
      current_rev: Number(row.current_rev),
    };
  }

  // ==================== Delta Sync ====================

  async pullChanges(userId, sinceRev = 0, sinceAnchor = null, limit = 250) {
    const cleanSinceRev = Number.isFinite(Number(sinceRev)) ? Math.floor(Number(sinceRev)) : 0;
    const cleanAnchor =
      typeof sinceAnchor === 'string' && sinceAnchor.trim().length > 0
        ? sinceAnchor.trim()
        : null;
    const clampedLimit = Math.min(
      1000,
      Math.max(1, Number.isFinite(Number(limit)) ? Math.floor(Number(limit)) : 250),
    );
    const fetchLimit = clampedLimit + 1;

    const userRow = await this.db
      .prepare('SELECT current_rev, min_retained_rev FROM users WHERE id = ?1')
      .bind(userId)
      .first();
    if (!userRow) {
      throw Errors.unauthorized('user not found');
    }

    const latestRev = Number(userRow.current_rev || 0);
    const minRetainedRev = Number(userRow.min_retained_rev || 0);

    const stmts = [
      this.db
        .prepare(
          `SELECT collection, record_id, rev, schema_version, deleted,
                  client_updated_at, updated_by_device, nonce_b64, ciphertext_b64
           FROM sync_records
           WHERE user_id = ?1 AND rev > ?2
           ORDER BY rev ASC
           LIMIT ?3`,
        )
        .bind(userId, cleanSinceRev, fetchLimit),
    ];

    if (latestRev > 0) {
      stmts.push(
        this.db
          .prepare('SELECT anchor FROM user_rev_anchors WHERE user_id = ?1 AND rev = ?2')
          .bind(userId, latestRev),
      );
    }

    const checkAnchor = cleanSinceRev > 0 && cleanSinceRev <= latestRev && Boolean(cleanAnchor);
    if (checkAnchor) {
      stmts.push(
        this.db
          .prepare('SELECT anchor FROM user_rev_anchors WHERE user_id = ?1 AND rev = ?2')
          .bind(userId, cleanSinceRev),
      );
      stmts.push(
        this.db
          .prepare('SELECT MIN(rev) AS min_rev FROM user_rev_anchors WHERE user_id = ?1')
          .bind(userId),
      );
    }

    const batchRes = await this.db.batch(stmts);
    let idx = 0;
    const rows = batchRes[idx++].results || [];
    const latestAnchor = latestRev > 0 ? String(batchRes[idx++].results?.[0]?.anchor || '') : '';

    let rollbackDetected = false;
    if (cleanSinceRev > latestRev) {
      rollbackDetected = true;
    } else if (checkAnchor) {
      const actualAnchor = batchRes[idx++].results?.[0]?.anchor;
      const minAnchorRevRaw = batchRes[idx++].results?.[0]?.min_rev;
      if (actualAnchor !== undefined && actualAnchor !== null) {
        rollbackDetected = String(actualAnchor) !== cleanAnchor;
      } else if (minAnchorRevRaw !== undefined && minAnchorRevRaw !== null) {
        rollbackDetected = Number(minAnchorRevRaw) <= cleanSinceRev;
      }
    }

    const hasMore = rows.length > clampedLimit;
    const sliced = hasMore ? rows.slice(0, clampedLimit) : rows;

    return {
      latest_rev: latestRev,
      min_retained_rev: minRetainedRev,
      latest_anchor: latestAnchor,
      rollback_detected: rollbackDetected,
      has_more: hasMore,
      records: sliced.map((r) => ({
        collection: r.collection,
        record_id: r.record_id,
        rev: Number(r.rev),
        schema_version: Number(r.schema_version),
        deleted: Number(r.deleted) !== 0,
        client_updated_at: Number(r.client_updated_at),
        updated_by_device: r.updated_by_device,
        nonce_b64: r.nonce_b64,
        ciphertext_b64: r.ciphertext_b64,
      })),
    };
  }

  async fetchExistingRecords(userId, mutations) {
    const uniqueKeys = [];
    const seen = new Set();
    for (const m of mutations) {
      const k = recordKey(m.collection, m.record_id);
      if (!seen.has(k)) {
        seen.add(k);
        uniqueKeys.push([m.collection, m.record_id]);
      }
    }

    const map = new Map();
    // Stay well below D1's 100 bound parameters per SQL statement (25 pairs * 2 + 1 = 51).
    const CHUNK_SIZE = 25;
    for (let i = 0; i < uniqueKeys.length; i += CHUNK_SIZE) {
      const chunk = uniqueKeys.slice(i, i + CHUNK_SIZE);
      const clauses = [];
      const params = [userId];
      for (const [col, recId] of chunk) {
        params.push(col, recId);
        const p1 = params.length - 1;
        const p2 = params.length;
        clauses.push(`(collection = ?${p1} AND record_id = ?${p2})`);
      }
      const sql = `SELECT collection, record_id, rev, schema_version, deleted,
                          client_updated_at, updated_by_device, nonce_b64, ciphertext_b64
                   FROM sync_records
                   WHERE user_id = ?1 AND (${clauses.join(' OR ')})`;
      const { results } = await this.db.prepare(sql).bind(...params).all();
      for (const r of results || []) {
        map.set(recordKey(r.collection, r.record_id), {
          collection: r.collection,
          record_id: r.record_id,
          rev: Number(r.rev),
          schema_version: Number(r.schema_version),
          deleted: Number(r.deleted) !== 0,
          client_updated_at: Number(r.client_updated_at),
          updated_by_device: r.updated_by_device,
          nonce_b64: r.nonce_b64,
          ciphertext_b64: r.ciphertext_b64,
        });
      }
    }
    return map;
  }

  async pushMutations(userId, deviceId, mutations, maxUserQuotaBytes) {
    if (!Array.isArray(mutations)) {
      throw Errors.invalidInput('mutations must be an array');
    }
    if (mutations.length > 1000) {
      throw Errors.invalidInput('batch size cannot exceed 1000 mutations');
    }
    for (const m of mutations) {
      if (!m || typeof m !== 'object') {
        throw Errors.invalidInput('mutation must be an object');
      }
      if (typeof m.record_id !== 'string' || m.record_id.trim().length === 0 || m.record_id.length > 256) {
        throw Errors.invalidInput('invalid record_id length');
      }
      if (!isValidCollectionName(m.collection)) {
        throw Errors.invalidInput('invalid collection name');
      }
      if (typeof m.nonce_b64 !== 'string' || typeof m.ciphertext_b64 !== 'string') {
        throw Errors.invalidInput('nonce_b64 and ciphertext_b64 must be strings');
      }
    }

    const MAX_ATTEMPTS = 5;
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const now = Date.now();
      const userRow = await this.db
        .prepare('SELECT current_rev, record_bytes, blob_bytes FROM users WHERE id = ?1')
        .bind(userId)
        .first();
      if (!userRow) {
        throw Errors.unauthorized('user not found');
      }

      let currentRev = Number(userRow.current_rev || 0);
      const currentRecordBytes = Number(userRow.record_bytes || 0);
      const currentBlobBytes = Number(userRow.blob_bytes || 0);

      const stateMap = mutations.length > 0
        ? await this.fetchExistingRecords(userId, mutations)
        : new Map();

      const seedHex = bytesToHex(randomBytes(16));
      const applied = [];
      const conflicts = [];
      const anchorWrites = [];
      const recordWrites = [];
      let appliedRecordDelta = 0;
      let latestAnchor = '';

      for (const m of mutations) {
        const key = recordKey(m.collection, m.record_id);
        const existing = stateMap.get(key) || null;
        const serverRev = existing ? existing.rev : 0;
        const baseRev = Number.isFinite(Number(m.base_rev)) ? Math.floor(Number(m.base_rev)) : 0;

        if (serverRev !== baseRev && existing) {
          conflicts.push({
            collection: m.collection,
            record_id: m.record_id,
            server_record: existing,
          });
          continue;
        }

        const oldBytes = existing
          ? existing.ciphertext_b64.length + existing.nonce_b64.length
          : 0;
        const newBytes = m.ciphertext_b64.length + m.nonce_b64.length;
        appliedRecordDelta += newBytes - oldBytes;

        currentRev += 1;
        const schemaVersion = Number.isFinite(Number(m.schema_version))
          ? Math.max(0, Math.floor(Number(m.schema_version)))
          : 1;
        const deletedInt = m.deleted ? 1 : 0;
        const clientUpdatedAt = Number.isFinite(Number(m.client_updated_at))
          ? Math.floor(Number(m.client_updated_at))
          : now;

        const nextRecord = {
          collection: m.collection,
          record_id: m.record_id,
          rev: currentRev,
          schema_version: schemaVersion,
          deleted: Boolean(m.deleted),
          client_updated_at: clientUpdatedAt,
          updated_by_device: deviceId,
          nonce_b64: m.nonce_b64,
          ciphertext_b64: m.ciphertext_b64,
        };
        stateMap.set(key, nextRecord);

        const anchor = (await sha256Hex(`${seedHex}:${userId}:${currentRev}`)).slice(0, 16);
        latestAnchor = anchor;
        anchorWrites.push(
          this.db
            .prepare('INSERT INTO user_rev_anchors (user_id, rev, anchor) VALUES (?1, ?2, ?3)')
            .bind(userId, currentRev, anchor),
        );
        recordWrites.push(
          this.db
            .prepare(
              `INSERT INTO sync_records (
                 user_id, collection, record_id, rev, schema_version, deleted,
                 client_updated_at, updated_by_device, nonce_b64, ciphertext_b64, server_updated_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
               ON CONFLICT(user_id, collection, record_id) DO UPDATE SET
                 rev = excluded.rev,
                 schema_version = excluded.schema_version,
                 deleted = excluded.deleted,
                 client_updated_at = excluded.client_updated_at,
                 updated_by_device = excluded.updated_by_device,
                 nonce_b64 = excluded.nonce_b64,
                 ciphertext_b64 = excluded.ciphertext_b64,
                 server_updated_at = excluded.server_updated_at`,
            )
            .bind(
              userId,
              m.collection,
              m.record_id,
              currentRev,
              schemaVersion,
              deletedInt,
              clientUpdatedAt,
              deviceId,
              m.nonce_b64,
              m.ciphertext_b64,
              now,
            ),
        );
        applied.push({
          collection: m.collection,
          record_id: m.record_id,
          new_rev: currentRev,
        });
      }

      if (maxUserQuotaBytes > 0 && appliedRecordDelta > 0) {
        const nextRecordBytes = Math.max(0, currentRecordBytes + appliedRecordDelta);
        const nextTotal = nextRecordBytes + Math.max(0, currentBlobBytes);
        if (nextTotal > maxUserQuotaBytes) {
          throw Errors.quotaExceeded(
            `已超过单用户存储配额上限（${Math.floor(maxUserQuotaBytes / (1024 * 1024))} MB）`,
          );
        }
      }

      if (applied.length === 0) {
        if (currentRev > 0) {
          const anchorRow = await this.db
            .prepare('SELECT anchor FROM user_rev_anchors WHERE user_id = ?1 AND rev = ?2')
            .bind(userId, currentRev)
            .first();
          latestAnchor = String(anchorRow?.anchor || '');
        }
        return {
          latest_rev: currentRev,
          latest_anchor: latestAnchor,
          applied,
          conflicts,
        };
      }

      // Anchor INSERTs (without OR REPLACE) act as an optimistic CAS lock:
      // if a concurrent push claimed the same rev, the entire D1 batch rolls back and retries.
      const batch = [
        ...anchorWrites,
        ...recordWrites,
        this.db
          .prepare(
            `UPDATE users
             SET current_rev = ?1,
                 record_bytes = MAX(0, record_bytes + ?2)
             WHERE id = ?3`,
          )
          .bind(currentRev, appliedRecordDelta, userId),
        this.db
          .prepare(
            `UPDATE devices
             SET last_seen_at = MAX(last_seen_at, ?1)
             WHERE id = ?2`,
          )
          .bind(now, deviceId),
      ];
      if (currentRev > 8192) {
        batch.push(
          this.db
            .prepare('DELETE FROM user_rev_anchors WHERE user_id = ?1 AND rev <= ?2')
            .bind(userId, currentRev - 8192),
        );
      }

      try {
        await this.db.batch(batch);
        return {
          latest_rev: currentRev,
          latest_anchor: latestAnchor,
          applied,
          conflicts,
        };
      } catch (err) {
        if (isUniqueConstraintError(err) && attempt < MAX_ATTEMPTS) {
          continue;
        }
        throw err;
      }
    }

    throw Errors.conflict('concurrent push conflict, please retry');
  }

  // ==================== Blob Ledger ====================

  async getUserQuotaUsage(userId) {
    const row = await this.db
      .prepare('SELECT record_bytes + blob_bytes AS total FROM users WHERE id = ?1')
      .bind(userId)
      .first();
    return Math.max(0, Number(row?.total || 0));
  }

  async hasUserBlob(userId, sha256) {
    const lower = String(sha256 ?? '').toLowerCase();
    if (!isValidSha256Hex(lower)) return false;
    const row = await this.db
      .prepare('SELECT 1 AS ok FROM user_blobs WHERE user_id = ?1 AND sha256 = ?2')
      .bind(userId, lower)
      .first();
    return Boolean(row);
  }

  async registerUserBlob(userId, sha256, sizeBytes, maxUserQuotaBytes) {
    const lower = String(sha256 ?? '').toLowerCase();
    if (!isValidSha256Hex(lower)) {
      throw Errors.invalidInput('blob ID must be a 64-char hex SHA-256');
    }
    const existing = await this.hasUserBlob(userId, lower);
    if (existing) return false;

    if (maxUserQuotaBytes > 0) {
      const used = await this.getUserQuotaUsage(userId);
      if (used + sizeBytes > maxUserQuotaBytes) {
        throw Errors.quotaExceeded(
          `附件上传超出单用户存储配额上限（${Math.floor(maxUserQuotaBytes / (1024 * 1024))} MB）`,
        );
      }
    }

    const inserted = await this.db
      .prepare(
        `INSERT OR IGNORE INTO user_blobs (user_id, sha256, size_bytes, created_at)
         VALUES (?1, ?2, ?3, ?4)`,
      )
      .bind(userId, lower, sizeBytes, Date.now())
      .run();
    if (inserted.meta?.changes) {
      await this.db
        .prepare('UPDATE users SET blob_bytes = blob_bytes + ?1 WHERE id = ?2')
        .bind(sizeBytes, userId)
        .run();
      return true;
    }
    return false;
  }

  async isBlobReferenced(sha256) {
    const lower = String(sha256 ?? '').toLowerCase();
    if (!isValidSha256Hex(lower)) return false;
    const row = await this.db
      .prepare('SELECT 1 AS ok FROM user_blobs WHERE sha256 = ?1 LIMIT 1')
      .bind(lower)
      .first();
    return Boolean(row);
  }

  // ==================== Maintenance ====================

  async pruneMaintenance(tombstoneRetentionDays = 90, r2Bucket = null) {
    const now = Date.now();
    const cutoff = now - Number(tombstoneRetentionDays) * 86_400_000;
    const rateCutoff = now - RATE_LIMIT_WINDOW_MS * 2;

    const perUserRes = await this.db
      .prepare(
        `SELECT user_id,
                COALESCE(SUM(LENGTH(ciphertext_b64) + LENGTH(nonce_b64)), 0) AS freed_bytes,
                MAX(rev) AS max_rev
         FROM sync_records
         WHERE deleted = 1 AND server_updated_at < ?1
         GROUP BY user_id`,
      )
      .bind(cutoff)
      .all();
    const perUserPruned = perUserRes.results || [];

    const batch = [
      this.db.prepare('DELETE FROM pairing_codes WHERE expires_at <= ?1').bind(now),
      this.db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?1').bind(now),
      this.db.prepare('DELETE FROM rate_limits WHERE window_start < ?1').bind(rateCutoff),
      this.db
        .prepare('DELETE FROM sync_records WHERE deleted = 1 AND server_updated_at < ?1')
        .bind(cutoff),
    ];

    for (const row of perUserPruned) {
      batch.push(
        this.db
          .prepare(
            `UPDATE users
             SET record_bytes = MAX(0, record_bytes - ?1),
                 min_retained_rev = MAX(min_retained_rev, ?2)
             WHERE id = ?3`,
          )
          .bind(Math.max(0, Number(row.freed_bytes || 0)), Number(row.max_rev || 0), row.user_id),
      );
    }

    const results = await this.db.batch(batch);
    const expiredPairCodes = Number(results[0]?.meta?.changes || 0);
    const prunedTombstones = Number(results[3]?.meta?.changes || 0);

    let orphanBlobsRemoved = 0;
    let orphanBlobBytesFreed = 0;
    if (r2Bucket && typeof r2Bucket.list === 'function') {
      const listed = await r2Bucket.list({ prefix: 'blobs/', limit: 100 });
      const minAgeMs = 15 * 60 * 1000;
      for (const obj of listed?.objects || []) {
        const key = String(obj.key || '');
        const sha = key.startsWith('blobs/') ? key.slice('blobs/'.length) : '';
        if (!isValidSha256Hex(sha)) continue;
        const uploadedMs = obj.uploaded ? new Date(obj.uploaded).getTime() : 0;
        if (uploadedMs && now - uploadedMs < minAgeMs) continue;
        const referenced = await this.isBlobReferenced(sha);
        if (!referenced) {
          await r2Bucket.delete(key);
          orphanBlobsRemoved += 1;
          orphanBlobBytesFreed += Number(obj.size || 0);
        }
      }
    }

    return {
      expired_pair_codes: expiredPairCodes,
      pruned_tombstones: prunedTombstones,
      orphan_blobs_removed: orphanBlobsRemoved,
      orphan_blob_bytes_freed: orphanBlobBytesFreed,
    };
  }
}
