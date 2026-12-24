import assert from 'node:assert/strict';
import test from 'node:test';

import worker from '../src/index.js';
import { bytesToBase64, randomBytes, sha256Hex } from '../src/crypto.js';
import { MemoryR2Bucket, SqliteD1Shim } from './d1-shim.js';

function createHarness(envOverrides = {}) {
  const db = new SqliteD1Shim();
  const env = {
    DB: db,
    HOS_ADMIN_PASSWORD: 'Admin-Strong-Password-2026',
    HOS_SYNC_MODE: 'single',
    HOS_AUTH_RATE_LIMIT_PER_MIN: '60',
    HOS_MAX_USER_QUOTA_MB: '64',
    HOS_MAX_DEVICES_PER_USER: '10',
    HOS_TOMBSTONE_RETENTION_DAYS: '90',
    ...envOverrides,
  };
  const pending = [];
  const ctx = {
    waitUntil(promise) {
      pending.push(Promise.resolve(promise));
    },
  };

  async function req(method, path, { body, headers = {}, baseUrl = 'https://sync.example.com', ip = '203.0.113.10' } = {}) {
    const hdrs = new Headers(headers);
    if (ip && !hdrs.has('cf-connecting-ip')) {
      hdrs.set('cf-connecting-ip', ip);
    }
    let payload = undefined;
    if (body !== undefined) {
      if (body instanceof Uint8Array || body instanceof ArrayBuffer || typeof body === 'string') {
        payload = body;
      } else {
        payload = JSON.stringify(body);
        if (!hdrs.has('content-type')) hdrs.set('content-type', 'application/json');
      }
    }
    const request = new Request(`${baseUrl}${path}`, {
      method,
      headers: hdrs,
      body: payload,
    });
    const res = await worker.fetch(request, env, ctx);
    await Promise.all(pending.splice(0));
    return res;
  }

  async function reqJson(method, path, opts) {
    const res = await req(method, path, opts);
    const text = await res.text();
    const json = text ? JSON.parse(text) : null;
    return { status: res.status, headers: res.headers, json };
  }

  return { db, env, ctx, req, reqJson };
}

function makeAuthKeyB64() {
  return bytesToBase64(randomBytes(32));
}

function makeSaltB64() {
  return bytesToBase64(randomBytes(16));
}

test('auto-initializes schema, hides stats by default, and rejects /admin/api/setup', async () => {
  const h = createHarness({ HOS_ADMIN_PASSWORD: '' });

  const info = await h.reqJson('GET', '/v1/info');
  assert.equal(info.status, 200);
  assert.equal(info.json.service, 'hosplayer-sync-server');
  assert.equal(info.json.protocol_version, 1);
  assert.equal(info.json.mode, 'single');
  assert.equal(info.json.initialized, false);
  assert.equal(info.json.registration_open, true);
  assert.deepEqual(Object.keys(info.json).sort(), [
    'initialized',
    'max_payload_bytes',
    'mode',
    'protocol_version',
    'registration_open',
    'service',
    'version',
  ]);

  const health = await h.reqJson('GET', '/healthz');
  assert.equal(health.status, 200);
  assert.deepEqual(health.json, { ok: true });
  assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(health.headers.get('x-frame-options'), 'DENY');
  assert.equal(health.headers.get('referrer-policy'), 'no-referrer');

  const status = await h.reqJson('GET', '/admin/api/status');
  assert.equal(status.status, 200);
  assert.equal(status.json.configured, false);
  assert.equal(status.json.authenticated, false);

  const setup = await h.reqJson('POST', '/admin/api/setup', {
    body: { password: 'should-not-work-1234' },
  });
  assert.equal(setup.status, 404);

  const loginWithoutSetup = await h.reqJson('POST', '/admin/api/login', {
    body: { password: 'anything-password' },
  });
  assert.equal(loginWithoutSetup.status, 403);
});

test('single-user registration lock, login, anti-enum prelogin, device listing, and revocation', async () => {
  const h = createHarness({ HOS_MAX_DEVICES_PER_USER: '2' });
  const authKey = makeAuthKeyB64();
  const kdfSalt = makeSaltB64();

  // First owner registers
  const reg = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'owner',
      auth_key_b64: authKey,
      kdf_salt_b64: kdfSalt,
      device_name: 'Mate 70 Pro',
      platform: 'harmonyos',
    },
  });
  assert.equal(reg.status, 200);
  assert.equal(reg.json.username, 'owner');
  assert.equal(reg.json.kdf_salt_b64, kdfSalt);
  assert.equal(reg.json.current_rev, 0);
  assert.ok(reg.json.device_token.startsWith('hst_'));

  // Stranger is rejected in single-user mode
  const intruder = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'stranger',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Evil',
      platform: 'android',
    },
  });
  assert.equal(intruder.status, 403);

  // /v1/info now reports closed registration
  const info = await h.reqJson('GET', '/v1/info');
  assert.equal(info.json.initialized, true);
  assert.equal(info.json.registration_open, false);

  // Anti-enumeration prelogin
  const ghost1 = await h.reqJson('GET', '/v1/auth/prelogin?username=ghost_user');
  const ghost2 = await h.reqJson('GET', '/v1/auth/prelogin?username=GHOST_USER');
  assert.equal(ghost1.status, 200);
  assert.equal(ghost1.json.kdf_salt_b64, ghost2.json.kdf_salt_b64);
  assert.notEqual(ghost1.json.kdf_salt_b64, kdfSalt);

  const realPre = await h.reqJson('GET', '/v1/auth/prelogin?username=OWNER');
  assert.equal(realPre.status, 200);
  assert.equal(realPre.json.username, 'owner');
  assert.equal(realPre.json.kdf_salt_b64, kdfSalt);

  // Wrong passphrase rejected
  const badLogin = await h.reqJson('POST', '/v1/auth/login', {
    body: {
      username: 'owner',
      auth_key_b64: makeAuthKeyB64(),
      device_name: 'Wrong',
      platform: 'android',
    },
  });
  assert.equal(badLogin.status, 401);

  // Second and third devices login -> oldest evicted when max_devices_per_user=2
  const dev2 = await h.reqJson('POST', '/v1/auth/login', {
    body: {
      username: 'owner',
      auth_key_b64: authKey,
      device_name: 'Tablet',
      platform: 'android',
    },
  });
  assert.equal(dev2.status, 200);

  // Make device 1 clearly older so eviction is deterministic
  h.db.db.prepare('UPDATE devices SET last_seen_at = 1000, created_at = 1000 WHERE id = ?').run(reg.json.device_id);

  const dev3 = await h.reqJson('POST', '/v1/auth/login', {
    body: {
      username: 'owner',
      auth_key_b64: authKey,
      device_name: 'TV',
      platform: 'android',
    },
  });
  assert.equal(dev3.status, 200);

  // Evicted dev1 gets 401
  const dev1List = await h.reqJson('GET', '/v1/devices', {
    headers: { Authorization: `Bearer ${reg.json.device_token}` },
  });
  assert.equal(dev1List.status, 401);

  const dev3List = await h.reqJson('GET', '/v1/devices', {
    headers: { Authorization: `Bearer ${dev3.json.device_token}` },
  });
  assert.equal(dev3List.status, 200);
  assert.equal(dev3List.json.length, 2);
  assert.equal(dev3List.json.find((d) => d.device_id === dev3.json.device_id).is_current, true);

  // Remote revoke dev2
  const rev = await h.req('DELETE', `/v1/devices/${dev2.json.device_id}`, {
    headers: { Authorization: `Bearer ${dev3.json.device_token}` },
  });
  assert.equal(rev.status, 204);

  const dev2After = await h.reqJson('GET', '/v1/devices', {
    headers: { Authorization: `Bearer ${dev2.json.device_token}` },
  });
  assert.equal(dev2After.status, 401);
});

test('QR pairing code is single-use, case-insensitive, and rejects expired codes', async () => {
  const h = createHarness();
  const reg = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'pair_owner',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Primary',
      platform: 'harmonyos',
    },
  });
  const token = reg.json.device_token;

  const created = await h.reqJson('POST', '/v1/auth/pair/create', {
    headers: { Authorization: `Bearer ${token}` },
    body: { wrapped_key_b64: 'd3JhcHBlZF9rZXlfZGF0YQ==', ttl_seconds: 5 },
  });
  assert.equal(created.status, 200);
  assert.match(created.json.pair_code, /^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
  // ttl_seconds clamped to >= 30s
  assert.ok(created.json.expires_at >= Date.now() + 25_000);

  // Concurrent claims -> only one succeeds
  const [c1, c2] = await Promise.all([
    h.reqJson('POST', '/v1/auth/pair/claim', {
      body: { pair_code: created.json.pair_code.toLowerCase(), device_name: 'Tab A', platform: 'android' },
    }),
    h.reqJson('POST', '/v1/auth/pair/claim', {
      body: { pair_code: created.json.pair_code, device_name: 'Tab B', platform: 'android' },
    }),
  ]);
  const statuses = [c1.status, c2.status].sort();
  assert.deepEqual(statuses, [200, 401]);
  const okClaim = c1.status === 200 ? c1 : c2;
  assert.equal(okClaim.json.wrapped_key_b64, 'd3JhcHBlZF9rZXlfZGF0YQ==');
  assert.equal(okClaim.json.user_id, reg.json.user_id);

  // Expired code rejected and deleted
  const created2 = await h.reqJson('POST', '/v1/auth/pair/create', {
    headers: { Authorization: `Bearer ${token}` },
    body: { wrapped_key_b64: 'YWJj' },
  });
  h.db.db.prepare('UPDATE pairing_codes SET expires_at = ? WHERE code = ?').run(Date.now() - 1000, created2.json.pair_code);
  const expired = await h.reqJson('POST', '/v1/auth/pair/claim', {
    body: { pair_code: created2.json.pair_code, device_name: 'Late', platform: 'android' },
  });
  assert.equal(expired.status, 401);
});

test('delta push/pull, pagination, conflict detection, duplicate keys, anchors, rollback, and quota', async () => {
  const h = createHarness({ HOS_MAX_USER_QUOTA_MB: '1' });
  const reg = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'syncer',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Phone',
      platform: 'android',
    },
  });
  const auth = { Authorization: `Bearer ${reg.json.device_token}` };

  // Push 3 records including unknown collection & duplicate record_id in one batch
  const push1 = await h.reqJson('POST', '/v1/sync/push', {
    headers: auth,
    body: {
      mutations: [
        {
          collection: 'media_sources',
          record_id: 'emby_1',
          base_rev: 0,
          schema_version: 1,
          deleted: false,
          client_updated_at: 100,
          nonce_b64: 'bm9uY2Ux',
          ciphertext_b64: 'Y2lwaGVyMQ==',
        },
        {
          collection: 'media_sources',
          record_id: 'emby_1',
          base_rev: 1,
          schema_version: 1,
          deleted: false,
          client_updated_at: 101,
          nonce_b64: 'bm9uY2Uy',
          ciphertext_b64: 'Y2lwaGVyMg==',
        },
        {
          collection: 'future_collection_v2',
          record_id: 'f1',
          base_rev: 0,
          schema_version: 2,
          deleted: true,
          client_updated_at: 102,
          nonce_b64: '',
          ciphertext_b64: '',
        },
      ],
    },
  });
  assert.equal(push1.status, 200);
  assert.equal(push1.json.latest_rev, 3);
  assert.equal(push1.json.applied.length, 3);
  assert.equal(push1.json.conflicts.length, 0);
  assert.ok(push1.json.latest_anchor.length === 16);
  const anchor3 = push1.json.latest_anchor;

  // Conflict when pushing with stale base_rev
  const conflictPush = await h.reqJson('POST', '/v1/sync/push', {
    headers: auth,
    body: {
      mutations: [
        {
          collection: 'media_sources',
          record_id: 'emby_1',
          base_rev: 1,
          schema_version: 1,
          deleted: false,
          client_updated_at: 200,
          nonce_b64: 'bm9uY2Uz',
          ciphertext_b64: 'Y2lwaGVyMw==',
        },
      ],
    },
  });
  assert.equal(conflictPush.status, 200);
  assert.equal(conflictPush.json.applied.length, 0);
  assert.equal(conflictPush.json.conflicts.length, 1);
  assert.equal(conflictPush.json.conflicts[0].server_record.rev, 2);
  assert.equal(conflictPush.json.conflicts[0].server_record.deleted, false);
  assert.equal(conflictPush.json.latest_anchor, anchor3);

  // Pull with pagination (limit=1)
  const pull1 = await h.reqJson('GET', '/v1/sync/changes?since_rev=0&limit=1', { headers: auth });
  assert.equal(pull1.status, 200);
  assert.equal(pull1.json.has_more, true);
  assert.equal(pull1.json.records.length, 1);
  assert.equal(pull1.json.records[0].rev, 2);
  assert.equal(pull1.json.records[0].deleted, false);
  assert.equal(pull1.json.rollback_detected, false);

  const pull2 = await h.reqJson(
    'GET',
    `/v1/sync/changes?since_rev=2&limit=10`,
    { headers: auth },
  );
  assert.equal(pull2.status, 200);
  assert.equal(pull2.json.has_more, false);
  assert.equal(pull2.json.records.length, 1);
  assert.equal(pull2.json.records[0].collection, 'future_collection_v2');
  assert.equal(pull2.json.records[0].deleted, true);

  // Anchor mismatch triggers rollback_detected
  const rollback1 = await h.reqJson(
    'GET',
    '/v1/sync/changes?since_rev=3&since_anchor=0000000000000000',
    { headers: auth },
  );
  assert.equal(rollback1.json.rollback_detected, true);

  const noRollback = await h.reqJson(
    'GET',
    `/v1/sync/changes?since_rev=3&since_anchor=${anchor3}`,
    { headers: auth },
  );
  assert.equal(noRollback.json.rollback_detected, false);

  // Chunked lookup test: >25 records in one push (>50 bound params)
  const manyMutations = [];
  for (let i = 0; i < 40; i++) {
    manyMutations.push({
      collection: 'playback_resume',
      record_id: `item_${i}`,
      base_rev: 0,
      schema_version: 1,
      deleted: false,
      client_updated_at: 300 + i,
      nonce_b64: 'bm9uY2U=',
      ciphertext_b64: 'ZGF0YQ==',
    });
  }
  const bulk = await h.reqJson('POST', '/v1/sync/push', {
    headers: auth,
    body: { mutations: manyMutations },
  });
  assert.equal(bulk.status, 200);
  assert.equal(bulk.json.applied.length, 40);

  // Quota exceeded returns 413
  const huge = await h.reqJson('POST', '/v1/sync/push', {
    headers: auth,
    body: {
      mutations: [
        {
          collection: 'settings_group',
          record_id: 'big',
          base_rev: 0,
          schema_version: 1,
          deleted: false,
          client_updated_at: 500,
          nonce_b64: 'bm9uY2U=',
          ciphertext_b64: 'A'.repeat(1_200_000),
        },
      ],
    },
  });
  assert.equal(huge.status, 413);
  assert.equal(huge.json.error.code, 'quota_exceeded');

  // Invalid collection name rejected with 400
  const badCol = await h.reqJson('POST', '/v1/sync/push', {
    headers: auth,
    body: {
      mutations: [
        {
          collection: '../Escape',
          record_id: 'x',
          base_rev: 0,
          schema_version: 1,
          deleted: false,
          client_updated_at: 1,
          nonce_b64: '',
          ciphertext_b64: '',
        },
      ],
    },
  });
  assert.equal(badCol.status, 400);
});

test('concurrent push triggers CAS retry on user_rev_anchors unique conflict', async () => {
  const h = createHarness();
  const reg = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'racer',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Device A',
      platform: 'android',
    },
  });
  const auth = { Authorization: `Bearer ${reg.json.device_token}` };

  // Inject one competing writer right before the first push batch executes.
  let injected = false;
  h.db.beforeBatchHook = async (stmts) => {
    const hasAnchorInsert = stmts.some((s) => s.sql.includes('INSERT INTO user_rev_anchors'));
    if (!injected && hasAnchorInsert) {
      injected = true;
      h.db.db
        .prepare('INSERT INTO user_rev_anchors (user_id, rev, anchor) VALUES (?, ?, ?)')
        .run(reg.json.user_id, 1, 'competing_anchor');
      h.db.db
        .prepare('UPDATE users SET current_rev = 1 WHERE id = ?')
        .run(reg.json.user_id);
    }
  };

  const res = await h.reqJson('POST', '/v1/sync/push', {
    headers: auth,
    body: {
      mutations: [
        {
          collection: 'media_sources',
          record_id: 'r1',
          base_rev: 0,
          schema_version: 1,
          deleted: false,
          client_updated_at: 1000,
          nonce_b64: 'bnI=',
          ciphertext_b64: 'Y3I=',
        },
      ],
    },
  });
  assert.equal(injected, true);
  assert.equal(res.status, 200);
  assert.equal(res.json.latest_rev, 2);
  assert.equal(res.json.applied[0].new_rev, 2);
});

test('last_seen_at writes are throttled and /v1/sync/events performs 0 D1 writes', async () => {
  const h = createHarness();
  const reg = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'throttled',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Phone',
      platform: 'harmonyos',
    },
  });
  const auth = { Authorization: `Bearer ${reg.json.device_token}` };

  // Immediate pull should NOT update devices.last_seen_at
  h.db.resetStats();
  const p1 = await h.reqJson('GET', '/v1/sync/changes?since_rev=0', { headers: auth });
  assert.equal(p1.status, 200);
  assert.equal(h.db.stats.writes, 0);

  // /v1/sync/events returns 401 for bad token and 501 for valid token with 0 writes
  const sseBad = await h.reqJson('GET', '/v1/sync/events', {
    headers: { Authorization: 'Bearer hst_invalid' },
  });
  assert.equal(sseBad.status, 401);

  const oldTs = Date.now() - 20 * 60 * 1000;
  h.db.db.prepare('UPDATE devices SET last_seen_at = ? WHERE id = ?').run(oldTs, reg.json.device_id);

  h.db.resetStats();
  const sseOk = await h.reqJson('GET', '/v1/sync/events', { headers: auth });
  assert.equal(sseOk.status, 501);
  assert.equal(sseOk.headers.get('cache-control'), 'no-store');
  assert.equal(h.db.stats.writes, 0);

  // Normal pull when stale (> 15 min) DOES refresh last_seen_at
  h.db.resetStats();
  const p2 = await h.reqJson('GET', '/v1/sync/changes?since_rev=0', { headers: auth });
  assert.equal(p2.status, 200);
  assert.equal(h.db.stats.writes, 1);
  const refreshed = h.db.db
    .prepare('SELECT last_seen_at FROM devices WHERE id = ?')
    .get(reg.json.device_id);
  assert.ok(refreshed.last_seen_at > oldTs);
});

test('rate limiting, CORS preflight, and admin console lifecycle', async () => {
  const h = createHarness({ HOS_AUTH_RATE_LIMIT_PER_MIN: '3' });

  for (let i = 0; i < 3; i++) {
    const r = await h.reqJson('GET', `/v1/auth/prelogin?username=u${i}`);
    assert.equal(r.status, 200);
  }
  const limited = await h.reqJson('GET', '/v1/auth/prelogin?username=u4');
  assert.equal(limited.status, 429);

  // Admin login over HTTP omits Secure flag; over HTTPS includes Secure flag
  const httpLogin = await h.reqJson('POST', '/admin/api/login', {
    baseUrl: 'http://127.0.0.1:8787',
    ip: '198.51.100.1',
    body: { password: 'Admin-Strong-Password-2026' },
  });
  assert.equal(httpLogin.status, 200);
  const httpCookie = httpLogin.headers.get('set-cookie');
  assert.ok(httpCookie.includes('HttpOnly'));
  assert.ok(httpCookie.includes('SameSite=Strict'));
  assert.ok(!httpCookie.includes('Secure'));

  const httpsLogin = await h.reqJson('POST', '/admin/api/login', {
    baseUrl: 'https://sync.example.com',
    ip: '198.51.100.2',
    body: { password: 'Admin-Strong-Password-2026' },
  });
  assert.equal(httpsLogin.status, 200);
  const httpsCookie = httpsLogin.headers.get('set-cookie');
  assert.ok(httpsCookie.includes('Secure'));
  const adminCookie = httpsCookie.split(';')[0];

  // Update settings live
  const saved = await h.reqJson('PUT', '/admin/api/settings', {
    headers: { Cookie: adminCookie },
    body: {
      mode: 'multi',
      allow_register: true,
      public_stats: true,
      trust_proxy: false,
      cors_allowed_origin: 'https://panel.example.com',
      auth_rate_limit_per_min: 9999, // clamped to 600
      max_user_quota_mb: 128,
      max_devices_per_user: 5,
      tombstone_retention_days: 30,
    },
  });
  assert.equal(saved.status, 200);
  assert.equal(saved.json.auth_rate_limit_per_min, 600);

  // CORS preflight matches allowed origin only
  const preOk = await h.req('OPTIONS', '/v1/info', {
    headers: { Origin: 'https://panel.example.com' },
  });
  assert.equal(preOk.status, 204);
  assert.equal(preOk.headers.get('access-control-allow-origin'), 'https://panel.example.com');

  const preNo = await h.req('GET', '/v1/info', {
    headers: { Origin: 'https://evil.example.com' },
  });
  assert.equal(preNo.headers.get('access-control-allow-origin'), null);

  // /healthz reflects public_stats immediately
  const health = await h.reqJson('GET', '/healthz');
  assert.equal(health.json.users, 0);
  assert.equal(health.json.encrypted_records, 0);

  // Change password revokes other sessions while keeping current session valid
  const chpw = await h.reqJson('POST', '/admin/api/password', {
    headers: { Cookie: adminCookie },
    body: {
      current_password: 'Admin-Strong-Password-2026',
      new_password: 'New-Admin-Password-2026!',
    },
  });
  assert.equal(chpw.status, 200);

  const oldSessCheck = await h.reqJson('GET', '/admin/api/overview', {
    headers: { Cookie: httpCookie.split(';')[0] },
  });
  assert.equal(oldSessCheck.status, 401);

  const curSessCheck = await h.reqJson('GET', '/admin/api/overview', {
    headers: { Cookie: adminCookie },
  });
  assert.equal(curSessCheck.status, 200);

  // Create user, push old tombstone, run scheduled GC
  const u = await h.reqJson('POST', '/v1/auth/register', {
    ip: '198.51.100.3',
    body: {
      username: 'gc_user',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Phone',
      platform: 'android',
    },
  });
  await h.reqJson('POST', '/v1/sync/push', {
    headers: { Authorization: `Bearer ${u.json.device_token}` },
    body: {
      mutations: [
        {
          collection: 'media_sources',
          record_id: 'old_del',
          base_rev: 0,
          schema_version: 1,
          deleted: true,
          client_updated_at: 1,
          nonce_b64: 'bm9uY2U=',
          ciphertext_b64: 'ZGVscGF5bG9hZA==',
        },
      ],
    },
  });
  const expiredTs = Date.now() - 40 * 86_400_000;
  h.db.db.prepare('UPDATE sync_records SET server_updated_at = ? WHERE record_id = ?').run(expiredTs, 'old_del');

  await worker.scheduled({}, h.env, h.ctx);
  const afterGc = await h.reqJson('GET', '/v1/sync/changes?since_rev=0', {
    headers: { Authorization: `Bearer ${u.json.device_token}` },
  });
  assert.equal(afterGc.json.records.length, 0);
  assert.equal(afterGc.json.min_retained_rev, 1);

  // Delete user cascades
  const delUser = await h.req('DELETE', `/admin/api/users/${u.json.user_id}`, {
    headers: { Cookie: adminCookie },
  });
  assert.equal(delUser.status, 204);
  const overviewAfter = await h.reqJson('GET', '/admin/api/overview', {
    headers: { Cookie: adminCookie },
  });
  assert.equal(overviewAfter.json.stats.user_count, 0);
});

test('optional R2 blob storage returns 501 when unbound and works when bound', async () => {
  // Unbound -> 501
  const hNoR2 = createHarness();
  const u1 = await hNoR2.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'blob_user',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Phone',
      platform: 'android',
    },
  });
  const payload = new TextEncoder().encode('hello encrypted font blob');
  const sha = await sha256Hex(payload);
  const disabled = await hNoR2.reqJson('PUT', `/v1/blobs/${sha}`, {
    headers: { Authorization: `Bearer ${u1.json.device_token}` },
    body: payload,
  });
  assert.equal(disabled.status, 501);

  // Bound -> PUT / HEAD / GET / mismatch / isolation
  const bucket = new MemoryR2Bucket();
  const h = createHarness({ HOS_SYNC_MODE: 'multi', HOS_ALLOW_REGISTER: 'true', BLOBS: bucket });
  const a = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'alice',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Alice Phone',
      platform: 'android',
    },
  });
  const b = await h.reqJson('POST', '/v1/auth/register', {
    body: {
      username: 'bob',
      auth_key_b64: makeAuthKeyB64(),
      kdf_salt_b64: makeSaltB64(),
      device_name: 'Bob Phone',
      platform: 'harmonyos',
    },
  });
  const authA = { Authorization: `Bearer ${a.json.device_token}` };
  const authB = { Authorization: `Bearer ${b.json.device_token}` };

  const badSha = await h.reqJson('PUT', `/v1/blobs/${'0'.repeat(64)}`, {
    headers: authA,
    body: payload,
  });
  assert.equal(badSha.status, 400);

  const put1 = await h.reqJson('PUT', `/v1/blobs/${sha}`, {
    headers: authA,
    body: payload,
  });
  assert.equal(put1.status, 200);
  assert.equal(put1.json.already_existed, false);
  assert.equal(put1.json.size_bytes, payload.byteLength);

  const headA = await h.req('HEAD', `/v1/blobs/${sha}`, { headers: authA });
  assert.equal(headA.status, 200);

  const getA = await h.req('GET', `/v1/blobs/${sha}`, { headers: authA });
  assert.equal(getA.status, 200);
  assert.deepEqual(new Uint8Array(await getA.arrayBuffer()), payload);

  // Bob cannot read Alice's blob until Bob also registers ownership
  const getB = await h.req('GET', `/v1/blobs/${sha}`, { headers: authB });
  assert.equal(getB.status, 404);
});
